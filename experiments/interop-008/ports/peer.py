"""Python endpoint 2. Carry complete IXB2 frames through a local test driver."""
from contextlib import ExitStack
from copy import copy
from hashlib import sha256, shake_256
import json
import os
from pathlib import Path
import select
import stat
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "stream-003"))
from endpoint import ACK, BATCH, CHUNK, DATA, Direction, OpaqueReceiver, key, require


TOTAL = 40_961
LINE_LIMIT = 65_536
NEIGHBOURS = (22, 42)
RENEW_AT, INITIAL_UNTIL, RENEW_UNTIL = 2_500_000, 4_000_000, 6_700_000
FIELDS = {"send": set(), "timeout": set(), "finish": set(), "grant": {"lane", "until"},
          "data": {"lane", "frames"}, "ack": {"lane", "frame"}}


def unique(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs))
    return value


def command(line=None):
    if line is None:
        line = sys.stdin.buffer.readline(LINE_LIMIT + 1)
    require(len(line) <= LINE_LIMIT and line.endswith(b"\n"))
    value = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict and type(value["op"]) is str)
    return value


def reply(value, *, control=None, deadline=None):
    line = json.dumps(value, separators=(",", ":"))
    if control is not None:
        # Include serialization in the time budget for submitting frames.
        require(value["at"] <= control.now() < deadline)
    print(line, flush=True)


class AutoInput:
    """Keep one bounded buffer from init onward, including across a timeout."""

    def __init__(self):
        self.pending = bytearray()

    def start(self):
        require(self.read() == {"op": "start"})
        self.origin = time.monotonic_ns()

    def now(self):
        return (time.monotonic_ns() - self.origin) // 1000

    def read(self, deadline=None):
        line = self.line(deadline)
        return command(line) if line is not None else None

    def line(self, deadline):
        # A readable pipe may contain only part of a line. Recompute the wait
        # after each read, and leave any next command buffered for its turn.
        while (end := self.pending.find(b"\n")) < 0:
            require(len(self.pending) < LINE_LIMIT)
            if deadline is not None:
                remaining = deadline - self.now()
                if remaining <= 0:
                    return None
                if not select.select([0], [], [], remaining / 1_000_000)[0]:
                    continue
            chunk = os.read(0, LINE_LIMIT - len(self.pending))
            if not chunk:
                return b""
            self.pending.extend(chunk)
        line = self.pending[:end+1]
        del self.pending[:end+1]
        return line


def decode(value, size=None):
    raw = bytes.fromhex(value)
    require(value == raw.hex() and (size is None or len(raw) == size))
    return raw


class Port:
    def __init__(self, config, peer, sending, total, *, hard_until=190_000_000):
        require(config.keys() == {"peer", "until", "data", "ack", "context", "send", "read"})
        require(type(config["peer"]) is int and config["peer"] == peer)
        require(type(hard_until) is int and 1 <= hard_until <= 190_000_000)
        self.hard_until = hard_until
        self.total = total
        self.until = None
        self.grant(0, config["until"])
        context = key(config["context"])
        tx, rx = (DATA, ACK) if sending else (ACK, DATA)
        cipher = {DATA: AESGCM(key(config["data"])), ACK: AESGCM(key(config["ack"]))}
        self.tx = Direction(2, peer, tx, 0, context, key(config["send"]), cipher[tx])
        self.rx = Direction(peer, 2, rx, 6, context, key(config["read"]), cipher[rx])

    def grant(self, now, until):
        require(type(until) is int and now < until <= min(now + 4_500_000, self.hard_until))
        require(self.until is None or now < self.until < until)
        self.until = until

    def seal(self, first, position, data):
        raw = self.tx.seal(self.total, first, position, data)
        self.tx.record(raw)
        return raw.hex()

    def unseal(self, frame):
        raw = decode(frame)
        result = self.rx.unseal(self.total, raw)
        self.rx.record(raw)
        return result


class LateAck(ValueError):
    """A valid ACK finished verification too late to commit."""


class Sender:
    def __init__(self, seed, digest, *, fd=None, total=TOTAL):
        self.seed, self.digest = seed, digest
        self.fd, self.total = fd, total
        self.pins = bytearray()
        if fd is not None:
            self.check_input()
        h = sha256()
        for first in range(0, total, BATCH):
            data = self.read_batch(first)
            h.update(data)
            if fd is not None:
                # At most 97,657 digests, including the final short batch.
                self.pins.extend(sha256(data).digest())
        if fd is not None:
            self.check_input()
        require(h.digest() == digest)
        self.lane = self.first = 0
        self.waiting = False
        self.deadline = None

    def check_input(self):
        info = os.fstat(self.fd)
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077)
        require(info.st_size == self.total and os.path.samestat(info, os.lstat("input")))

    def read_batch(self, first):
        length = min(BATCH, self.total-first)
        if self.fd is None:
            return shake_256(self.seed + first.to_bytes(4, "big")).digest(length)
        data = os.pread(self.fd, length, first)
        require(len(data) == length)
        return data

    def batch(self, first):
        data = self.read_batch(first)
        if self.fd is not None:
            self.check_input()
            index = first // BATCH * 32
            require(sha256(data).digest() == self.pins[index:index+32])
        return data

    def process(self, op, now, ports, message, *, clock=None):
        final = self.first + BATCH >= self.total
        if op == "timeout":
            require(self.lane == 0 and self.waiting and now >= self.deadline)
            require(now < ports[1].until)
            # Keep the recovery deadline relative to the original send.
            self.deadline += 2_000_000 if final else 1_000_000
            require(now < self.deadline)
            self.lane, self.waiting = 1, False
            return dict(lane=1)

        port = ports[self.lane]
        require(now < port.until and self.first < self.total)
        if op == "send":
            require(not self.waiting)
            if self.deadline is None:
                self.deadline = now + (5_000_000 if final else 1_000_000)
            require(now < self.deadline)
            data = self.batch(self.first)
            if clock is not None:
                require(now <= clock() < min(self.deadline, port.until))
            self.waiting = True
            frames = [port.seal(self.first, self.first+i, data[i:i+CHUNK])
                      for i in range(0, len(data), CHUNK)]
            return dict(lane=self.lane, frames=frames)

        require(op == "ack" and self.waiting and now < self.deadline and message["lane"] == self.lane)
        if clock is None:
            first, end, body = port.unseal(message["frame"])
        else:
            # Defer even the receive sequence update until the decision.
            raw = decode(message["frame"])
            first, end, body = port.rx.unseal(port.total, raw)
        require(first == self.first and end == min(first+BATCH, self.total))
        require(body == (self.digest if end == self.total else b""))
        accepted = dict(end=end, digest=body.hex())
        if clock is not None:
            # Time spent authenticating and checking the digest counts.
            at = clock()
            require(now <= at)
            if at >= min(self.deadline, port.until):
                raise LateAck(at)
            accepted["at"] = at
            port.rx.record(raw)
        self.first, self.waiting, self.deadline = end, False, None
        return accepted

    def finish(self):
        require(self.first == self.total and not self.waiting)


def submit_file_batch(sender, ports, control, at):
    """Commit the wait and transmit counters only after submitting a verified batch."""
    pending = copy(sender)
    outgoing = list(ports)
    lane = sender.lane
    port = outgoing[lane] = copy(ports[lane])
    port.tx = copy(port.tx)
    port.tx.digest = port.tx.digest.copy()
    batch = pending.process("send", at, outgoing, {}, clock=control.now)
    reply(dict(op="batch", first=sender.first, at=at, deadline=pending.deadline, **batch),
          control=control, deadline=min(pending.deadline, port.until))
    ports[lane].tx = port.tx
    sender.waiting, sender.deadline = pending.waiting, pending.deadline


def renewal_input(control):
    """Wait for a final ACK or one solicited grant, with two absolute alarms."""
    requested = None
    while True:
        line = control.line(INITIAL_UNTIL if requested is not None else RENEW_AT)
        at = control.now()
        if at >= INITIAL_UNTIL:
            break
        if line is not None:
            message = command(line)
            at = control.now()
            if at >= INITIAL_UNTIL:
                break
            if message["op"] == "grant":
                require(requested is not None and requested <= at)
                require(message["lane"] == 1 and message["until"] == RENEW_UNTIL)
            return message, at

        require(requested is None and at >= RENEW_AT)
        event = dict(op="renew", lane=1, at=at, until=RENEW_UNTIL)
        output = json.dumps(event, separators=(",", ":"))
        requested = control.now()
        require(at <= requested)
        if requested >= INITIAL_UNTIL:
            at = requested
            break
        print(output, flush=True)

    reply(dict(op="expired", lane=1, at=at))
    return None, at


def final_retry_ack(sender, ports, control):
    """Allow just one ACK and give the earlier absolute cutoff priority."""
    cutoff = min(sender.deadline, ports[1].until)
    line = control.line(cutoff)
    at = control.now()
    if at < cutoff:
        require(line is not None)
        message = command(line)
        require(message["op"] == "ack" and message.keys() == {"op", "lane", "frame"})
        require(type(message["lane"]) is int and message["lane"] == 1)
        try:
            return sender.process("ack", at, ports, message, clock=control.now)
        except LateAck as late:
            at, = late.args
    reply(dict(op="unconfirmed", lane=1, at=at, first=sender.first))
    return None


def auto_send(sender, ports, control, *, renew=False):
    control.start()
    while sender.first < sender.total:
        at = control.now()
        # A retry inherits the deadline from the previous send. Lane 1 may
        # also carry a first attempt after an earlier batch's failover.
        final = renew and sender.first + BATCH >= sender.total
        retry = final and sender.lane == 1 and sender.deadline is not None
        if sender.fd is None:
            batch = sender.process("send", at, ports, {})
            reply(dict(op="batch", first=sender.first, at=at, deadline=sender.deadline, **batch))
        else:
            submit_file_batch(sender, ports, control, at)
        if retry:
            accepted = final_retry_ack(sender, ports, control)
            if accepted is None:
                return
            reply(dict(op="accepted", **accepted))
            break
        awaiting = final and sender.lane == 0
        while True:
            if awaiting:
                message, at = renewal_input(control)
                if message is None:
                    return
            else:
                message = control.read(sender.deadline)
                at = control.now()
            if message is None:
                sender.process("timeout", at, ports, {})
                break
            # A complete command may have arrived just as the wait expired.
            require(at < sender.deadline)
            op = message["op"]
            require(op in ("ack", "grant") and message.keys() == {"op"} | FIELDS[op])
            lane = message["lane"]
            require(type(lane) is int and lane in (0, 1))
            if op == "grant":
                require(not renew or awaiting)
                awaiting = False
                require(lane >= sender.lane)
                ports[lane].grant(at, message["until"])
                reply(dict(op="granted", lane=lane, until=message["until"], at=at))
                continue
            accepted = sender.process("ack", at, ports, message, clock=control.now)
            reply(dict(op="accepted", **accepted))
            break
    sender.finish()
    reply(dict(done=True))


class Receiver:
    def __init__(self, file, total, digest, *, receive7=False):
        self.rx = OpaqueReceiver(file, total, digest)
        self.receive7 = receive7
        self.repeat_until = None

    def check_retention(self, op, now, ports):
        # STREAM-008 evaluates each command at one logical instant, before
        # any grant change. A partial retry can never pass finish().
        if self.receive7 and self.rx.verified:
            alternate_done = self.rx.lane == 1 and self.rx.position == self.rx.total
            closed = alternate_done or now >= min(self.repeat_until, ports[1].until)
            require((op == "finish") == closed)

    def process(self, op, now, ports, message, *, clock=None):
        require(op == "data")
        require(self.repeat_until is None or now < self.repeat_until)
        lane, frames = message["lane"], message["frames"]
        port = ports[lane]
        require(now < port.until and type(frames) is list and 1 <= len(frames) <= 8)
        previous = self.rx.duplicates
        for index, frame in enumerate(frames):
            first, pos, data = port.unseal(frame)
            if clock is not None:
                # Authentication can consume the rest of the comparison window.
                now = clock()
                require(now < port.until and (self.repeat_until is None or now < self.repeat_until))
            body = self.rx.accept(lane, now, first, pos, data)
            # A command cannot cross a batch boundary.
            require(body is None or index == len(frames)-1)
        ack = "" if body is None else port.seal(first, self.rx.position, body)
        if clock is None and lane == 0 and self.rx.verified:
            self.repeat_until = now + (7_000_000 if self.receive7 else 6_000_000)
        return dict(p=self.rx.position, f=self.rx.frontier,
                    matches=self.rx.duplicates-previous, ack=ack)

    def finish(self):
        require(self.rx.verified and self.rx.first == self.rx.position == self.rx.frontier == self.rx.total)


def auto_receive(worker, ports, control):
    """Run STREAM-011 with a fixed local cutoff after primary ACK submission."""
    control.start()
    rx = worker.rx
    while True:
        limit = worker.repeat_until
        deadline = (max(port.until for port in ports) if limit is None
                    else min(limit, ports[1].until))
        line = control.line(deadline)
        at = control.now()
        # Give expiry priority even if a whole line was already buffered.
        if at >= deadline:
            require(limit is not None)
            reason = "limit" if deadline == limit else "grant"
            break
        require(line is not None)
        message = command(line)
        op = message["op"]
        require(op in ("data", "grant") and message.keys() == {"op"} | FIELDS[op])
        lane = message["lane"]
        require(type(lane) is int and lane in (0, 1))
        at = control.now()
        require(at < deadline)
        if op == "grant":
            require(lane == 1)
            ports[lane].grant(at, message["until"])
            reply(dict(op="granted", lane=lane, until=message["until"], at=at))
            continue

        require(limit is None or lane == 1)
        require(type(message["frames"]) is list and len(message["frames"]) == 1)
        result = worker.process(op, at, ports, message, clock=control.now)
        at = control.now()
        bound = min(deadline, ports[lane].until)
        require(at < bound)
        reply(dict(op="data", lane=lane, at=at, **result), control=control, deadline=bound)
        if result["ack"] and rx.verified:
            at = control.now()
            if lane == 1:
                reason = "retry"
                break
            worker.repeat_until = at + 7_000_000
            reply(dict(op="sealed", at=at, limit=worker.repeat_until))

    reply(dict(op="closed", reason=reason, at=at, partial=rx.position != rx.total))
    # finish() rejects a partial comparison even when the file is sealed.
    worker.finish()
    reply(dict(done=True))


def run():
    require(len(sys.argv) == 2)
    mode = sys.argv[1]
    window = mode in ("window-send", "window-receive")
    file_mode = window or mode in ("file-send", "file-receive", "renew-send")
    require(file_mode or mode in ("send", "receive", "receive7", "auto", "auto7"))
    sending = mode in ("send", "auto", "file-send", "renew-send", "window-send")
    receive7 = mode in ("receive7", "auto7", "file-receive", "window-receive")
    control = AutoInput() if not window and (file_mode or mode in ("auto", "auto7")) else None
    init = control.read() if control else command()
    fields = {"op", "source", "total", "sha256", "lanes"}
    if window:
        fields.add("hard_until")
    if sending and not file_mode:
        fields.add("seed")
    require(init["op"] == "init" and init.keys() == fields)
    total = init["total"]
    require(type(total) is int)
    if file_mode:
        require(1 <= total <= 1_000_000_000 and not os.stat(".").st_mode & 0o077)
    else:
        require(total == TOTAL or receive7 and total == 43_520)
    require(type(init["source"]) is int and init["source"] == (2 if sending else 1))
    digest = decode(init["sha256"], 32)
    lanes = init["lanes"]
    require(type(lanes) is list and len(lanes) == 2 and all(type(x) is dict for x in lanes))
    peers = tuple(x["peer"] for x in lanes)
    require(peers == NEIGHBOURS or file_mode and peers == NEIGHBOURS[::-1])
    ports = [Port(config, peer, sending, total, hard_until=init.get("hard_until", 190_000_000))
             for config, peer in zip(lanes, peers, strict=True)]
    if mode == "renew-send":
        require(all(port.until == INITIAL_UNTIL for port in ports))
    require(len({x[k] for x in lanes for k in ("data", "ack", "context", "send", "read")}) == 10)
    with ExitStack() as stack:
        if file_mode and sending:
            fd = os.open("input", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            worker = Sender(None, digest, fd=fd, total=total)
        elif sending:
            worker = Sender(decode(init["seed"], 16), digest)
        else:
            file = stack.enter_context(open("received", "xb+",
                                            opener=lambda path, flags: os.open(path, flags, 0o600)))
            worker = Receiver(file, total, digest, receive7=receive7)
        reply(dict(ready=True))
        if control:
            if receive7:
                return auto_receive(worker, ports, control)
            return auto_send(worker, ports, control, renew=mode == "renew-send")
        clock = 0
        while True:
            message = command()
            op, now = message["op"], message["now"]
            require(message.keys() == {"op", "now"} | FIELDS[op])
            require(type(now) is int and clock <= now < 2**64)
            clock = now
            if "lane" in message:
                require(type(message["lane"]) is int and message["lane"] in (0, 1))
            if not sending:
                worker.check_retention(op, now, ports)
            if op == "grant":
                ports[message["lane"]].grant(now, message["until"])
                reply(dict(granted=True))
                continue
            if op == "finish":
                worker.finish()
                break
            reply(worker.process(op, now, ports, message))
    reply(dict(done=True))


if __name__ == "__main__":
    try:
        run()
    except (InvalidTag, KeyError, OSError, RecursionError, TypeError, ValueError):
        reply(dict(error="STOP"))
        sys.exit(1)
