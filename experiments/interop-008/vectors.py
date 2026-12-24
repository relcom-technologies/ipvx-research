"""Reproduce the fixed INTEROP-008 histories and their planned outcomes."""
from hashlib import sha256
import json
from pathlib import Path


SIZE = 1280
BATCH = 8 * SIZE
ROOT = Path(__file__).resolve().parent


def encode(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode()


def vectors():
    # Supply literal octets in the handout. Producers never run this generator.
    raw = b"".join(sha256(f"IPvX INTEROP-008 {i}".encode()).digest() for i in range(721))
    raw = raw[:18*SIZE+17]
    chunks = [raw[i:i+SIZE] for i in range(0, len(raw), SIZE)]
    chunks += [b"\x00", raw[:SIZE-1], raw[:SIZE+1], b""]
    cases, answers = [], []

    def data(i, lane=0, chunk=None, first=None, offset=None):
        return dict(lane=lane, first=i//8*BATCH if first is None else first,
                    offset=i*SIZE if offset is None else offset, chunk=i if chunk is None else chunk)

    def series(start, end=19, lane=0):
        return [data(i, lane) for i in range(start, end)]

    def plan(records, *, content=raw, expected=None, stop=None):
        # The designer fixes the first failing step, independent of receiver
        # validation logic. Derive only successful offsets and ACKs here.
        ident = len(cases)+1
        total = len(content)
        digest = sha256(content if expected is None else expected).hexdigest()
        cases.append(dict(id=ident, total=total, sha256=digest, records=records))
        steps = []
        f = 0
        for n, r in enumerate(records, 1):
            if stop is not None and n >= stop:
                steps.append(dict(code="STOP", p=None, f=None, ack=None, digest=None))
                continue
            start = r["offset"]
            payload = chunks[r["chunk"]]
            p = start + len(payload)
            assert content[start:p] == payload and start <= f
            code = "MATCH" if start < f else "STORE"
            f = max(f, p)
            steps.append(dict(code=code, p=p, f=f, ack=p if p == total or p % BATCH == 0 else None,
                              digest=digest if p == total else None))
        assert (f == total and steps[-1]["digest"] == digest if stop is None
                else 0 < stop < len(steps))
        answers.append(dict(id=ident, steps=steps))

    plan(series(0))
    for prefix in range(9):
        plan(series(0, 8+prefix) + series(8, lane=1))
    plan(series(0) + series(16, lane=1))  # final ACK lost
    plan(series(0, lane=1))
    plan(series(0, 8) + series(0, 8, 1), content=raw[:BATCH])
    plan([data(0, 0, 19), data(0, 1, 19)], content=b"\x00")
    plan(series(0, 18) + series(16, lane=1))
    # Every error has a suffix. A stopped receiver must never issue an ACK.
    plan([data(1), data(0)], stop=1)
    plan([data(0), data(0), data(1)], stop=2)
    plan([data(0), data(2), data(1)], stop=2)
    plan([data(0), data(1, 1), data(1)], stop=2)
    plan([data(0), data(0, 1), data(1), data(1, 1)], stop=3)
    plan(series(0, 10) + [data(8, 1), data(9, 1, 0), data(9, 1)], stop=12)
    plan(series(0, 17) + [data(8, 1), data(16, 1)], stop=18)
    plan(series(0, 9) + [data(16, 1), data(8, 1)], stop=10)
    plan([data(0), data(1, first=SIZE), data(1)], stop=2)
    plan([data(0, offset=1), data(0)], stop=1)
    for bad in (20, 21, 22):
        plan([data(0, chunk=bad), data(0)], stop=1)
    plan(series(0, 18) + [data(18, chunk=19), data(18)], stop=19)
    plan(series(0) + [data(16, 1, 0), data(16, 1)], stop=20)
    plan(series(0) + [data(16, 1)], expected=raw[:-1]+bytes([raw[-1] ^ 1]), stop=19)
    plan([data(0, chunk=1)] + series(1) + [data(16, 1)],
         content=chunks[1]+raw[SIZE:], expected=raw, stop=19)
    request = encode(dict(schema=1, chunks=[c.hex() for c in chunks], cases=cases))
    return request, encode(dict(cases_sha256=sha256(request).hexdigest(), answers=answers))


if __name__ == "__main__":
    for name, result in zip(("cases.json", "oracle.json"), vectors(), strict=True):
        if (ROOT/name).read_bytes() != result:
            raise SystemExit(f"stale {name}")
        print(sha256(result).hexdigest(), name)
