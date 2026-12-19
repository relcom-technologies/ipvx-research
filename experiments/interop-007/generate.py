"""Generate the INTEROP-007 synthetic transit histories and separate answers.

Everything in this fixture is public. Opaque octets stand in for the sealed
region. Only the two link MACs are real, as seen by a provisioned relay.
No implementation under test, control-plane package or network is needed.
"""
from base64 import b64encode
from hashlib import sha256, shake_256
import hmac
from itertools import combinations
import json
from pathlib import Path
from struct import pack
import sys


PATHS = ((1, 3, 4, 7, 13, 19, 22, 2), (1, 23, 24, 27, 33, 39, 42, 2))
MAX_JSON = 2**53 - 1
MAX_U64 = 2**64 - 1
MAX_U32 = 2**32 - 1
CHUNK = 1280
BATCH = 8 * CHUNK


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def mac(node):
    return bytes([2, 0, 0, 0, 0, node])


def tagged(key, body):
    return body + hmac.digest(key, body, "sha256")


class History:
    """Encode prescribed operations and decisions without parsing the input frames."""

    def __init__(self, corpus, *, lane=0, index=3, total=1, reverse=False, created=1):
        self.id = len(corpus.cases) + 1
        self.index = index
        path = PATHS[lane]
        self.nodes = list(reversed(path) if reverse else path)
        self.total = total
        label = f"IPvX/INTEROP-007/{corpus.seed}/{self.id}/".encode("utf-8")
        self.context = sha256(label + b"context").digest()
        self.keys = [sha256(label + bytes([i])).digest() for i in range(4)]
        self.ops, self.results = [], []
        self.config = dict(id=self.id, lane=lane, index=index, total=total,
                           nodes=self.nodes, context=self.context.hex(),
                           keys=b"".join(self.keys).hex(), ops=self.ops)
        corpus.cases.append(self.config)
        corpus.answers.append(dict(id=self.id, created=created, results=self.results))

    def event(self, expected, *args):
        self.ops.append(list(args))
        self.results.append(expected)

    def grant(self, now=10, until=1000, ok=1):
        self.event(ok, "grant", now, until)
        return self

    def current(self, now, ok):
        self.event(ok, "current", now)

    def closed(self):
        # Even a new grant that would be timely cannot revive the instance.
        self.current(100, 0)
        self.grant(100, 3000, 0)
        self.current(100, 0)

    def frame(self, side, *, now=11, first=0, offset=None, count=None, seq=1,
              changes=None, wrong_key=None, corrupt=False, length=None,
              trim=None, port=None, capacity=1514, ok=True):
        """Make a fresh MAC *after* applying structural faults to the body."""
        count = count if count is not None else min(8, (self.total - first + CHUNK - 1) // CHUNK)
        end = min(first + count * CHUNK, self.total)
        if offset is None:
            offset = end if side else first
        if length is None:
            length = (32 if end == self.total else 0) if side else min(CHUNK, self.total - offset)
        step = 1 if side else -1
        local = self.nodes[self.index]
        sender, target = self.nodes[self.index + step], self.nodes[self.index - step]
        hop = 6 - self.index if side else self.index - 1
        header = pack(">4sBBH32sQQQ", b"IXB2", side + 1, hop, count, self.context, first, offset, seq)
        opaque = shake_256(self.context + pack(">I", len(self.ops))).digest(28 + length)
        body = bytearray(mac(local) + mac(sender) + b"\x88\xb6" + header + opaque)
        for pos, value in (changes or {}).items():
            body[pos:pos + len(value)] = value
        key = self.keys[side * 2 if wrong_key is None else wrong_key]
        raw = tagged(key, bytes(body))
        if corrupt:
            raw = raw[:-1] + bytes([raw[-1] ^ 1])
        if trim is not None:
            raw = raw[:trim]
        result = 0
        if ok:
            # The output path and protected bytes are known by construction.
            # No drops occur before the first error, so both sequences agree.
            out = mac(target) + mac(local) + b"\x88\xb6" + header[:5] + bytes([hop+1]) + header[6:]
            result = sha256(tagged(self.keys[side * 2 + 1], out + opaque)).hexdigest()
        self.event(result, "frame", now, side if port is None else port,
                   b64encode(raw).decode("ascii"), capacity)

    def batch(self, start=0, data=1, ack=1, *, finish=True):
        for i in range(8):
            pos = start + i * CHUNK
            if pos >= self.total:
                break
            self.frame(0, first=start, offset=pos, seq=data+i)
        if finish:
            self.frame(1, first=start, seq=ack)


class Corpus:
    def __init__(self, seed):
        self.seed = seed
        self.cases, self.answers = [], []

    def config_cases(self):
        History(self)
        History(self, lane=1, index=6, total=1_000_000_000, reverse=True)
        for field, values in (
                ("lane", (2, MAX_U32)), ("index", (0, 7, MAX_U32)),
                ("total", (0, 1_000_000_001, MAX_JSON)), ("context", ("00" * 32,))):
            for value in values:
                History(self, created=0).config[field] = value
        for position, number in ((0, 8), (7, 4), (7, 1), (2, 0), (1, 43), (6, 255), (3, 19), (2, 2)):
            History(self, created=0).nodes[position] = number
        for a, b in [(i, None) for i in range(4)] + list(combinations(range(4), 2)):
            r = History(self, created=0)
            r.keys[a] = bytes(32) if b is None else r.keys[b]
            r.config["keys"] = b"".join(r.keys).hex()

    def timing_cases(self):
        r = History(self)
        r.current(0, 0)
        r.grant(0, 4_500_000)
        r.current(4_499_999, 1)
        r.current(4_500_000, 0)
        r.grant(4_499_999, 8_999_999)
        r.current(4_499_998, 0)
        r.current(4_499_999, 1)
        r.current(8_999_999, 0)
        r = History(self).grant(185_500_000, 190_000_000)
        r.current(189_999_999, 1)
        r.current(190_000_000, 0)
        r.current(MAX_JSON, 0)
        for now, until in [(0, 0), (1, 0), (0, 4_500_001), (1, MAX_JSON),
                           (189_999_999, 190_000_001), (MAX_JSON, MAX_JSON)]:
            History(self).grant(now, until, 0).closed()
        for now, until in [(9, 2000), (10, 999), (11, 1000), (1000, 2000),
                           (1001, 2000), (100, 4_500_101)]:
            History(self).grant().grant(now, until, 0).closed()
        r = History(self).grant(10, 11)
        r.frame(0, now=10, capacity=139)
        r.current(10, 1)
        r.current(11, 0)  # Egress may have lost the grant after successful ingress.
        r.frame(1, now=11, ok=False)
        r = History(self)
        r.frame(0, ok=False)
        r.closed()
        for when in (9, 1000, 1001, MAX_JSON):
            r = History(self).grant()
            r.frame(0, now=when, ok=False)
            r.closed()
        r = History(self).grant()
        r.frame(0, now=50)
        r.grant(49, 2000, 0).closed()
        r = History(self).grant()
        r.frame(0, now=50)
        r.current(49, 0)
        r.current(50, 1)
        r.frame(1, now=49, ok=False)
        r.closed()

    def transfers(self):
        for lane in (0, 1):
            for reverse in (False, True):
                for index in range(1, 7):
                    first = lane * BATCH
                    r = History(self, lane=lane, index=index, reverse=reverse, total=first+37)
                    r.grant().batch(first)
                    r.grant(12, 2000)
                    r.current(12, 1)
        for total in (1, CHUNK-1, CHUNK, CHUNK+1, BATCH-1, BATCH, BATCH+1):
            for lane in (0, 1):
                r = History(self, lane=lane, total=total).grant()
                r.batch()
                if total > BATCH:
                    r.batch(BATCH, 9, 2)
        r = History(self, lane=1, total=1_000_000_000, reverse=True).grant()
        r.batch((r.total-1) // BATCH * BATCH)
        for lane in (0, 1):
            start = 2 * lane * BATCH
            r = History(self, lane=lane, total=start+BATCH+1).grant()
            r.frame(0, first=start)
            r.grant(11, 2000)
            for i in range(1, 8):
                r.frame(0, first=start, offset=start+i*CHUNK, seq=i+1, capacity=1418)
            r.frame(1, first=start, capacity=138)
            r.grant(11, 3000)
            r.frame(0, first=start+BATCH, seq=9, capacity=139)
            r.frame(1, first=start+BATCH, seq=2, capacity=170)

    def malformed(self):
        for side in (0, 1):
            # Byte offsets start with the destination MAC. Each mutation is
            # authenticated with the expected ingress key unless stated.
            edits = [(0, b"\x03"), (5, b"\x01"), (6, b"\x03"), (11, b"\x02"),
                     (12, b"\x88\xb5"), (14, b"IXR4"), (18, b"\x00"),
                     (18, bytes([2-side])), (19, bytes([3 if not side else 4])),
                     (19, b"\xff"), (20, b"\x00\x00"), (20, b"\x00\x02"),
                     (20, b"\x00\x09"), (20, b"\xff\xff"), (22, bytes(32))]
            for pos, values in ((54, (1, CHUNK, BATCH, MAX_U64)),
                                (62, (side+1, CHUNK, MAX_U64)), (70, (0, 2, MAX_U64))):
                edits.extend((pos, pack(">Q", v)) for v in values)
            if side:
                edits.append((62, bytes(8)))
            variants = [dict(changes={pos: value}) for pos, value in edits]
            variants.extend(dict(wrong_key=k) for k in range(4) if k != 2 * side)
            variants.extend(dict(port=p) for p in (1-side, 2, MAX_U32))
            variants.extend(dict(trim=k) for k in (0, 1, 13, 77, 137))
            variants.extend(dict(length=n) for n in ((0, 2, 1281) if side == 0 else (0, 31, 33)))
            variants.extend([dict(corrupt=True), dict(capacity=0), dict(capacity=169 if side else 138)])
            for variant in variants:
                r = History(self).grant()
                if side:
                    r.frame(0)
                r.frame(side, ok=False, **variant)
                r.closed()
            r = History(self).grant()
            if side:
                r.frame(0)
            r.frame(side, changes={22: sha256(r.context).digest()}, ok=False)
            r.closed()

    def ordering(self):
        # Early receipts, a valid-looking last digest and fresh sequences
        # must all respect the single-batch window.
        r = History(self).grant()
        r.frame(1, ok=False)
        r.closed()
        for side in (0, 1):
            r = History(self).grant()
            r.batch()
            r.frame(side, seq=2, ok=False)
            r.closed()
        for fault in (dict(seq=1), dict(seq=3), dict(seq=2, offset=0),
                      dict(seq=2, offset=CHUNK, count=1), dict(seq=2, offset=2*CHUNK)):
            r = History(self, total=3*CHUNK).grant()
            r.frame(0)
            fault.setdefault("offset", CHUNK)
            r.frame(0, ok=False, **fault)
            r.closed()
        r = History(self, total=2*CHUNK).grant()
        r.frame(0)
        r.frame(1, ok=False)
        r.closed()
        r = History(self, total=BATCH+1).grant()
        r.batch(finish=False)
        r.frame(0, first=BATCH, seq=9, ok=False)
        r.closed()
        for count in (1, 7):
            r = History(self, total=BATCH).grant()
            r.frame(0, count=count, ok=False)
            r.closed()
        for lane, start in ((0, BATCH), (1, CHUNK), (1, BATCH+CHUNK)):
            r = History(self, lane=lane, total=start+1).grant()
            r.frame(0, first=start, ok=False)
            r.closed()
        for side in (0, 1):
            r = History(self, total=BATCH+1).grant()
            r.batch()
            if side:
                r.frame(1, seq=2, ok=False)
            else:
                r.frame(0, seq=9, ok=False)
            r.closed()
        r = History(self, total=BATCH+1).grant()
        r.batch(finish=False)
        r.frame(1, length=32, ok=False)
        r.closed()
        r = History(self, lane=1, total=3*BATCH+1).grant()
        r.batch(BATCH)
        r.frame(0, first=3*BATCH, seq=9, ok=False)
        r.closed()


def generate(seed="published"):
    c = Corpus(seed)
    c.config_cases()
    c.timing_cases()
    c.transfers()
    c.malformed()
    c.ordering()
    raw = encode(dict(schema="INTEROP-007/cases/1", cases=c.cases))
    answers = dict(schema="INTEROP-007/answers/1", cases_sha256=sha256(raw).hexdigest(),
                   answers=c.answers)
    return raw, encode(answers)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("usage: generate.py NEW_DIRECTORY [PUBLIC_SEED]")
    cases, oracle = generate(*sys.argv[2:])
    directory = Path(sys.argv[1])
    directory.mkdir(mode=0o700)
    for name, raw in [("cases.json", cases), ("oracle.json", oracle)]:
        with (directory/name).open("xb") as out:
            out.write(raw)
        print(name, len(raw), sha256(raw).hexdigest())
