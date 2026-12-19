"""Python endpoint 2. Carry complete IXB2 frames through a local test driver."""
from contextlib import ExitStack
from hashlib import sha256, shake_256
import json
import os
from pathlib import Path
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "stream-003"))
from endpoint import ACK, BATCH, CHUNK, DATA, Direction, OpaqueReceiver, key, require


TOTAL = 40_961
NEIGHBOURS = (22, 42)
FIELDS = {"send": set(), "timeout": set(), "finish": set(), "grant": {"lane", "until"},
          "data": {"lane", "frames"}, "ack": {"lane", "frame"}}


def unique(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs))
    return value


def command():
    line = sys.stdin.buffer.readline(65537)
    require(len(line) <= 65536 and line.endswith(b"\n"))
    value = json.loads(line.decode("utf-8"), object_pairs_hook=unique)
    require(type(value) is dict and type(value["op"]) is str)
    return value


def reply(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def decode(value, size=None):
    raw = bytes.fromhex(value)
    require(value == raw.hex() and (size is None or len(raw) == size))
    return raw


class Port:
    def __init__(self, config, peer, sending):
        require(config.keys() == {"peer", "until", "data", "ack", "context", "send", "read"})
        require(type(config["peer"]) is int and config["peer"] == peer)
        self.until = None
        self.grant(0, config["until"])
        context = key(config["context"])
        tx, rx = (DATA, ACK) if sending else (ACK, DATA)
        cipher = {DATA: AESGCM(key(config["data"])), ACK: AESGCM(key(config["ack"]))}
        self.tx = Direction(2, peer, tx, 0, context, key(config["send"]), cipher[tx])
        self.rx = Direction(peer, 2, rx, 6, context, key(config["read"]), cipher[rx])

    def grant(self, now, until):
        require(type(until) is int and now < until <= min(now + 4_500_000, 190_000_000))
        require(self.until is None or now < self.until < until)
        self.until = until

    def seal(self, first, position, data):
        raw = self.tx.seal(TOTAL, first, position, data)
        self.tx.record(raw)
        return raw.hex()

    def unseal(self, frame):
        raw = decode(frame)
        result = self.rx.unseal(TOTAL, raw)
        self.rx.record(raw)
        return result


class Sender:
    def __init__(self, seed, digest):
        self.seed, self.digest = seed, digest
        h = sha256()
        for first in range(0, TOTAL, BATCH):
            h.update(self.batch(first))
        require(h.digest() == digest)
        self.lane = self.first = 0
        self.waiting = False
        self.deadline = None

    def batch(self, first):
        return shake_256(self.seed + first.to_bytes(4, "big")).digest(min(BATCH, TOTAL-first))

    def process(self, op, now, ports, message):
        final = self.first + BATCH >= TOTAL
        if op == "timeout":
            require(self.lane == 0 and self.waiting and now >= self.deadline)
            require(now < ports[1].until)
            # Keep the recovery deadline relative to the original send.
            self.deadline += 2_000_000 if final else 1_000_000
            require(now < self.deadline)
            self.lane, self.waiting = 1, False
            return dict(lane=1)

        port = ports[self.lane]
        require(now < port.until and self.first < TOTAL)
        if op == "send":
            require(not self.waiting)
            if self.deadline is None:
                self.deadline = now + (5_000_000 if final else 1_000_000)
            require(now < self.deadline)
            self.waiting = True
            data = self.batch(self.first)
            frames = [port.seal(self.first, self.first+i, data[i:i+CHUNK])
                      for i in range(0, len(data), CHUNK)]
            return dict(lane=self.lane, frames=frames)

        require(op == "ack" and self.waiting and now < self.deadline and message["lane"] == self.lane)
        first, end, body = port.unseal(message["frame"])
        require(first == self.first and end == min(first+BATCH, TOTAL))
        require(body == (self.digest if end == TOTAL else b""))
        self.first, self.waiting, self.deadline = end, False, None
        return dict(end=end, digest=body.hex())

    def finish(self):
        require(self.first == TOTAL and not self.waiting)


class Receiver:
    def __init__(self, file, digest):
        self.rx = OpaqueReceiver(file, TOTAL, digest)
        self.repeat_until = None

    def process(self, op, now, ports, message):
        require(op == "data")
        require(self.repeat_until is None or now < self.repeat_until)
        lane, frames = message["lane"], message["frames"]
        port = ports[lane]
        require(now < port.until and type(frames) is list and 1 <= len(frames) <= 8)
        previous = self.rx.duplicates
        for index, frame in enumerate(frames):
            first, pos, data = port.unseal(frame)
            body = self.rx.accept(lane, now, first, pos, data)
            # A command cannot cross a batch boundary.
            require(body is None or index == len(frames)-1)
        ack = "" if body is None else port.seal(first, self.rx.position, body)
        if lane == 0 and self.rx.verified:
            self.repeat_until = now + 6_000_000
        return dict(p=self.rx.position, f=self.rx.frontier,
                    matches=self.rx.duplicates-previous, ack=ack)

    def finish(self):
        require(self.rx.verified and self.rx.first == self.rx.position == self.rx.frontier == TOTAL)


def run():
    require(sys.argv[1:] in (["send"], ["receive"]))
    sending = sys.argv[1] == "send"
    init = command()
    fields = {"op", "source", "total", "sha256", "lanes"}
    require(init["op"] == "init" and init.keys() == (fields | {"seed"} if sending else fields))
    require(type(init["total"]) is int and init["total"] == TOTAL)
    require(type(init["source"]) is int and init["source"] == (2 if sending else 1))
    digest = decode(init["sha256"], 32)
    lanes = init["lanes"]
    require(type(lanes) is list and len(lanes) == 2 and all(type(x) is dict for x in lanes))
    ports = [Port(config, peer, sending) for config, peer in zip(lanes, NEIGHBOURS, strict=True)]
    require(len({x[k] for x in lanes for k in ("data", "ack", "context", "send", "read")}) == 10)
    with ExitStack() as stack:
        if sending:
            worker = Sender(decode(init["seed"], 16), digest)
        else:
            file = stack.enter_context(open("received", "xb+",
                                            opener=lambda path, flags: os.open(path, flags, 0o600)))
            worker = Receiver(file, digest)
        reply(dict(ready=True))
        clock = 0
        while True:
            message = command()
            op, now = message["op"], message["now"]
            require(message.keys() == {"op", "now"} | FIELDS[op])
            require(type(now) is int and clock <= now < 2**64)
            clock = now
            if "lane" in message:
                require(type(message["lane"]) is int and message["lane"] in (0, 1))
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
