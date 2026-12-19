"""STREAM-003 and STREAM-007 lab endpoint. Only the supervisor opens network devices."""

import base64
import hashlib
import hmac
import json
import os
import resource
import select
import socket
import struct
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


CHUNK = 1280
BATCH = 8 * CHUNK
DATA, ACK = 1, 2
HEADER = struct.Struct(">4sBBH32sQQQ")
PATTERN = bytes(range(251)) * (1 + BATCH // 251 + 1)
FILE = "/tmp/received.bin"


def require(condition):
    if not condition:
        raise ValueError("invalid stream endpoint input or state")


def octets(value, size):
    require(type(value) is str and len(value) == 2 * size)
    raw = bytes.fromhex(value)
    require(value == raw.hex())
    return raw


def key(value):
    raw = octets(value, 32)
    require(any(raw))
    return raw


def pattern(position, length):
    start = position % 251
    return PATTERN[start:start + length]


def source_batch(total, first, seed):
    length = min(BATCH, total - first)
    if seed is None:
        return pattern(first, length)
    return hashlib.shake_256(seed + first.to_bytes(4, "big")).digest(length)


def source_digest(total, seed=None):
    digest = hashlib.sha256()
    for first in range(0, total, BATCH):
        digest.update(source_batch(total, first, seed))
    return digest.digest()


def shape(total, kind, first, position):
    require(0 <= first < total and first % BATCH == 0)
    end = min(first + BATCH, total)
    count = (end - first + CHUNK - 1) // CHUNK
    if kind == DATA:
        require(first <= position < end and position % CHUNK == 0)
        return count, min(CHUNK, end - position)
    require(kind == ACK and position == end)
    return count, 32 if end == total else 0


class Direction:
    """One local direction of one admitted link. Counters start afresh per lane."""

    def __init__(self, src, dst, kind, hop, context, link_key, cipher):
        self.ethernet = struct.pack(">5sB5sBH", b"\x02", dst, b"\x02", src, 0x88B6)
        self.kind, self.hop = kind, hop
        self.context, self.link_key, self.cipher = context, link_key, cipher
        self.frames = self.octets = 0
        self.digest = hashlib.sha256()

    def record(self, raw):
        self.digest.update(len(raw).to_bytes(2, "big"))
        self.digest.update(raw)
        self.frames += 1
        self.octets += len(raw)

    def seal(self, total, first, position, data):
        count, length = shape(total, self.kind, first, position)
        require(len(data) == length)
        header = HEADER.pack(b"IXB2", self.kind, self.hop, count, self.context,
                             first, position, self.frames + 1)
        nonce = os.urandom(12)
        sealed = self.cipher.encrypt(nonce, data, header[:5] + header[6:56])
        body = self.ethernet + header + nonce + sealed
        return body + hmac.digest(self.link_key, body, "sha256")

    def unseal(self, total, raw):
        require(138 <= len(raw) <= 138 + CHUNK and raw[:14] == self.ethernet)
        require(hmac.compare_digest(raw[-32:], hmac.digest(self.link_key, raw[:-32], "sha256")))
        header = raw[14:78]
        magic, kind, hop, count, context, first, position, sequence = HEADER.unpack(header)
        require((magic, kind, hop) == (b"IXB2", self.kind, self.hop))
        require(context == self.context and sequence == self.frames + 1)
        require(shape(total, kind, first, position) == (count, len(raw) - 138))
        data = self.cipher.decrypt(raw[78:90], raw[90:-32], header[:5] + header[6:56])
        return first, position, data


class Lane:
    def __init__(self, item, source, node):
        self.id = item["ID"]
        paths = [[1, 3, 4, 7, 13, 19, 22, 2], [1, 23, 24, 27, 33, 39, 42, 2]]
        expected = paths[self.id][::1 if source == 1 else -1]
        require(item["Nodes"] == expected and all(type(n) is int for n in item["Nodes"]))
        port, = item["Ports"]
        self.peer = expected[1] if node == source else expected[-2]
        require(type(port["Peer"]) is int and port["Peer"] == self.peer)
        self.fd = port["FD"]
        require(type(self.fd) is int and self.fd >= 3)
        context = key(item["Context"])
        enc, dec = AESGCM(key(item["Data"])), AESGCM(key(item["Ack"]))
        outgoing, incoming = (DATA, ACK) if node == source else (ACK, DATA)
        if node != source:
            enc, dec = dec, enc
        self.tx = Direction(node, self.peer, outgoing, 0, context, key(port["Send"]), enc)
        self.rx = Direction(self.peer, node, incoming, 6, context, key(port["Read"]), dec)
        self.until = 0

    def grant(self, until, now):
        require(type(until) is int and 0 <= now < until <= min(now + 4_500_000, 190_000_000))
        require(not self.until or now < self.until < until)
        self.until = until

    def report(self):
        return dict(peer=self.peer, tx=self.tx.frames, rx=self.rx.frames,
                    tx_bytes=self.tx.octets, rx_bytes=self.rx.octets,
                    tx_sha256=self.tx.digest.hexdigest(), rx_sha256=self.rx.digest.hexdigest())


class OpaqueReceiver:
    """Store authenticated DATA for a known length and whole-file digest.

    Start with an empty private file. Discard the transfer on any error.
    The STREAM-003 worker also requires the test pattern in Receiver.
    """

    def __init__(self, file, total, digest):
        self.file, self.total, self.digest = file, total, digest
        self.lane = self.first = self.position = self.frontier = self.duplicates = 0
        self.events = {}
        self.verified = False

    def _append(self, data):
        require(self.file.write(data) == len(data))
        self.frontier += len(data)

    def accept(self, lane, us, first, position, data):
        _, length = shape(self.total, DATA, first, position)
        require(len(data) == length)
        if lane != self.lane:
            require(self.lane == 0 and lane == 1 and position == first)
            # If no batch is in progress, the preceding ACK may have been lost.
            previous = ((self.frontier - 1) // BATCH) * BATCH
            require(first == self.first or (self.position == self.first and first == previous))
            self.events = dict(switch_us=us, frontier=self.frontier, first=first)
            self.lane, self.first, self.position = lane, first, position
        require((first, position) == (self.first, self.position))
        if position < self.frontier:
            self.file.seek(position)
            require(self.file.read(length) == data)
            self.duplicates += 1
        else:
            require(position == self.frontier)
            self._append(data)
        self.position += length
        if self.position != min(first + BATCH, self.total):
            return None
        self.first = self.position
        if self.position < self.total:
            return b""
        if not self.verified:
            self.file.flush()
            os.fsync(self.file.fileno())
            with open(self.file.name, "rb") as check:
                require(check.seek(0, os.SEEK_END) == self.total)
                check.seek(0)
                require(hashlib.file_digest(check, "sha256").digest() == self.digest)
            self.verified = True
        return self.digest


class Receiver(OpaqueReceiver):
    """The lab's IXO2 profile checks each new chunk against its fixed source."""

    def _append(self, data):
        require(data == pattern(self.frontier, len(data)))
        super()._append(data)


def config_lanes(config):
    for name in ("Node", "Source", "Total", "Origin"):
        require(type(config[name]) is int)
    require(config["Node"] in (1, 2) and config["Source"] in (1, 2))
    require(config["Total"] in (40961, 1_000_000_000))
    items = config["Lanes"]
    require(len(items) == 2 and all(type(x["ID"]) is int and x["ID"] == i
                                    for i, x in enumerate(items)))
    require(len({x["Context"] for x in items}) == 2)
    require(len({x[k] for x in items for k in ("Data", "Ack")}) == 4)
    lanes = [Lane(x, config["Source"], config["Node"]) for x in items]
    require(lanes[0].fd != lanes[1].fd)
    return lanes


def messages():
    """Read only complete JSON lines. Never block waiting for the rest of a grant."""
    pending = b""
    while True:
        chunk = os.read(0, 16384)
        require(chunk)
        lines = (pending + chunk).split(b"\n")
        pending = lines.pop()
        require(len(pending) < 16384)
        yield [json.loads(line) for line in lines]


class Endpoint:
    seed = None
    receiver = Receiver
    initial_wait = 5

    def __init__(self, config, controls):
        self.lanes = config_lanes(config)
        self.controls = controls
        self.node = config["Node"]
        self.total, self.origin = config["Total"], config["Origin"]
        if config.get("Profile") == "STREAM-007":
            require(self.node == 2 and "Fault" not in config)
            self.digest = octets(config.get("Hash"), 32)
            if self.node == config["Source"]:
                self.seed = octets(config.get("Seed"), 16)
            else:
                require("Seed" not in config)
                self.receiver = OpaqueReceiver
                # The other endpoint may hash the entire object before READY.
                self.initial_wait = 12
        else:
            require(config.get("Profile", "") in ("", "STREAM-003") and "Seed" not in config)
            self.digest = key(config["Hash"])
        self.samples, self.events = [], {}
        self.duplicates = 0
        cut = self.total // (2 * BATCH) * BATCH
        self.capture = {0, cut - BATCH, cut, (self.total - 1) // BATCH * BATCH}
        for lane in self.lanes:
            lane.sock = socket.socket(fileno=lane.fd)
            require(lane.sock.family == socket.AF_PACKET and lane.sock.type == socket.SOCK_RAW)
            lane.sock.setblocking(False)

    def now(self):
        return time.monotonic_ns() // 1000 - self.origin

    def control(self):
        for msg in next(self.controls):
            require(set(msg) == {"ID", "Until"})
            index = msg["ID"]
            require(type(index) is int and index in (0, 1))
            require(index == 0 or self.lanes[0].until)
            self.lanes[index].grant(msg["Until"], self.now())

    def start(self):
        print("READY", flush=True)
        while not self.lanes[1].until:
            require(select.select([0], [], [], self.initial_wait)[0])
            self.control()
        self.start_us = self.now()
        require(all(0 <= self.start_us < lane.until for lane in self.lanes))

    def send(self, index, first, position, data, *, deadline=None):
        lane = self.lanes[index]
        raw = lane.tx.seal(self.total, first, position, data)
        now = self.now()
        require(now < lane.until and (deadline is None or now < deadline))
        require(lane.sock.send(raw) == len(raw))
        lane.tx.record(raw)

    def receive(self, deadline):
        while (now := self.now()) < deadline:
            # Even while waiting for a missing primary batch, consume renewals.
            live = [lane for lane in self.lanes if now < lane.until]
            require(live)
            read = [0] + [lane.fd for lane in live]
            ready = select.select(read, [], [], (deadline - now) / 1e6)[0]
            if 0 in ready:
                self.control()
            for lane in live:
                if lane.fd not in ready:
                    continue
                require(self.now() < lane.until)
                raw = lane.sock.recv(1515)
                first, position, data = lane.rx.unseal(self.total, raw)
                us = self.now()
                require(us < min(deadline, lane.until))
                lane.rx.record(raw)
                if self.total == 40961 or first in self.capture:
                    self.samples.append(dict(us=us, raw=base64.b64encode(raw).decode("ascii")))
                return lane.id, us, first, position, data
        return None

    def transmit(self):
        index = 0
        for first in range(0, self.total, BATCH):
            end = min(first + BATCH, self.total)
            timeout = 5_000_000 if end == self.total else 1_000_000
            attempt = self.now()
            deadline = attempt + timeout
            data = source_batch(self.total, first, self.seed)
            while True:
                for pos in range(first, end, CHUNK):
                    offset = pos - first
                    self.send(index, first, pos, data[offset:offset + CHUNK], deadline=deadline)
                packet = self.receive(deadline)
                if packet is not None:
                    lane, _, start, next_byte, body = packet
                    require((index, first, end) == (lane, start, next_byte))
                    require(body == (self.digest if end == self.total else b""))
                    # Ingress can precede the deadline even when validation does not.
                    accepted = self.now()
                    require(accepted < min(deadline, self.lanes[index].until))
                    if self.events.get("offset") == first:
                        self.events["recovered"] = accepted
                    break
                require(index == 0)
                retry = self.now()
                deadline = attempt + timeout + (2_000_000 if end == self.total else 1_000_000)
                require(attempt + timeout <= retry < min(deadline, self.lanes[1].until))
                self.events = dict(attempt=attempt, offset=first, retry=retry)
                index = 1

    def store(self, file):
        state = self.receiver(file, self.total, self.digest)
        while True:
            waiting = state.verified
            packet = self.receive(self.now() + (6_000_000 if waiting else 7_000_000))
            if packet is None:
                require(waiting and state.lane == 0)
                break
            lane, us, first, position, data = packet
            body = state.accept(lane, us, first, position, data)
            if body is not None:
                self.send(lane, first, state.position, body)
                if state.verified and lane == 1:
                    break
        self.events = state.events
        self.duplicates = state.duplicates

    def run(self, source):
        if self.node == source:
            require(source_digest(self.total, self.seed) == self.digest)
            self.start()
            self.transmit()
            status = "sent"
        else:
            with open(FILE, "x+b", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
                self.start()
                self.store(file)
            status = "received"
        end_us = self.now()
        usage = resource.getrusage(resource.RUSAGE_SELF)
        report = dict(node=self.node, status=status, start_us=self.start_us, end_us=end_us,
                      user_us=int(usage.ru_utime * 1e6), system_us=int(usage.ru_stime * 1e6),
                      rss_kib=usage.ru_maxrss, digest=self.digest.hex(), bytes=self.total,
                      duplicates=self.duplicates, events=self.events,
                      ports=[lane.report() for lane in self.lanes], samples=self.samples)
        for lane in self.lanes:
            lane.sock.close()
        with open(f"/tmp/node-{self.node}.json", "x", encoding="utf-8") as file:
            json.dump(report, file, separators=(",", ":"))
        print(status, flush=True)


def main():
    require(os.getuid() == 0)
    with open("/proc/self/status", encoding="ascii") as status:
        fields = dict(line.split(":", 1) for line in status if ":" in line)
    require(all(int(fields[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh")))
    require(int(fields["NoNewPrivs"]) == 1)
    controls = messages()
    while not (initial := next(controls)):
        pass
    config, = initial
    Endpoint(config, controls).run(config["Source"])


if __name__ == "__main__":
    main()
