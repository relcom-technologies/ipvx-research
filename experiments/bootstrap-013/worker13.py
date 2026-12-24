"""Local eligibility process. The driver supplies elapsed ticks, never UTC."""
from itertools import combinations
import json
from pathlib import Path
from secrets import token_bytes
from struct import pack, unpack
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ledger13 import Ledger, require


def evaluate(raw: bytes) -> bytes:
    """One offline time estimate. No knowledge of the registry or previous requests."""
    require(type(raw) is bytes and len(raw) >= 208 and raw[:4] == b"IXT3", "input")
    keys = [raw[i:i+32] for i in range(4, 132, 32)]
    require(len(set(keys)) == 4 and all(map(any, keys)), "pins")
    q = raw[132:201]
    require(q[:4] == b"IQT3" and any(q[4:36]) and q[36] in (3, 4) and any(q[37:]), "request")
    rtt, age, floor, n = unpack(">HHHB", raw[201:208])
    require(n in (3, 4) and len(raw) == 208+102*n and rtt <= 250 and age <= 5000
            and floor <= 30000, "timing or count")
    intervals = {}
    head = raw[209:242]
    for i in range(208, len(raw), 102):
        body = raw[i:i+38]
        slot, h, identity, low, high = unpack(">BB32sHH", body)
        require(1 <= slot <= 4 and slot not in intervals and body[1:34] == head
                and 1 <= h <= 8 and any(identity) and low <= high <= min(low+100, 30000), "reply")
        try:
            Ed25519PublicKey.from_public_bytes(keys[slot-1]).verify(
                raw[i+38:i+102], b"IPvX/BOOTSTRAP-013/time\0"+q+body)
        except InvalidSignature:
            raise ValueError("signature") from None
        intervals[slot] = (low, high+rtt)
    bounds = []
    for group in combinations(intervals.values(), n-1):
        left, right = zip(*group)
        if max(left) <= min(right):
            bounds.append((max(left), min(right)))
    require(bounds, "no overlap")
    left, right = zip(*bounds)
    low, high = min(left)+age, max(right)+age
    require(floor <= low <= high <= 30000, "range")
    return head+pack(">HH", low, high)


class Worker:
    def __init__(self, path, local, relay, keys, create):
        self.ledger = Ledger(path, local, relay, keys, create=create)
        self.prefix = b"IQT3"+self.ledger.pins.profile+bytes([relay])
        self.keys = keys
        self.pending = self.anchor = None
        self.tick = 0

    def step(self, tick):
        if type(tick) is not int or not self.tick <= tick <= 30000:
            self.anchor = self.pending = None
            raise ValueError("monotonic clock")
        self.tick = tick

    def begin(self):
        self.anchor = None
        q = self.prefix+token_bytes(32)
        self.pending = q, self.tick
        return q

    def finish(self, replies):
        pending, self.pending, self.anchor = self.pending, None, None
        if pending is None:
            return "NO_REQUEST"
        q, start = pending
        floor = self.ledger.state()["floor"]
        try:
            require(type(replies) is list and len(replies) <= 4 and
                    all(type(r) is bytes and len(r) == 102 for r in replies), "replies")
            timing = pack(">HHHB", self.tick-start, 0, floor, len(replies))
            result = evaluate(b"IXT3"+self.keys+q+timing+b"".join(replies))
        except ValueError:
            return "REJECT"
        h, identity, low, high = unpack(">B32sHH", result)
        try:
            self.ledger.attest(low, h, identity)
        except ValueError:
            return "HEAD_REGRESSION"
        self.anchor = self.tick, low, high
        return "ACCEPT"

    def check(self):
        interval = None
        code = "UNAVAILABLE"
        if self.anchor is not None:
            at, low, high = self.anchor
            age = self.tick-at
            if age > 5000 or high+age > 30000:
                self.anchor = None
            else:
                interval = [low+age, high+age]
                self.ledger.advance(interval[0])
        state = self.ledger.state()
        if (interval and state["installed"] == state["target"] == state["attested"] > 0
                and state["identity"] == state["attested_id"] and interval[0] >= state["timestamp"]):
            code = "ACTIVE" if interval[1] < state["timestamp"]+4500 else "EXPIRED"
        return dict(guard=code, interval=interval, ledger=state)

    def call(self, cmd):
        self.step(cmd["tick"])
        op = cmd["op"]
        if op == "put":
            self.ledger.put(bytes.fromhex(cmd["frame"]))
        elif op == "begin":
            return self.begin().hex()
        elif op == "finish":
            return self.finish([bytes.fromhex(r) for r in cmd["replies"]])
        elif op == "check":
            return self.check()
        else:
            raise ValueError("command")


if __name__ == "__main__":
    _, path, local, slot, public, mode = sys.argv
    require(mode in ("new", "open"), "boot mode")
    worker = Worker(Path(path), bytes.fromhex(local), int(slot), bytes.fromhex(public), mode == "new")
    try:
        # Private trusted pipe. Framing, storage and clock errors stop the worker.
        while line := sys.stdin.buffer.readline(4097):
            require(len(line) <= 4096 and line.endswith(b"\n"), "pipe record")
            print(json.dumps(worker.call(json.loads(line))), flush=True)
    finally:
        worker.ledger.close()
