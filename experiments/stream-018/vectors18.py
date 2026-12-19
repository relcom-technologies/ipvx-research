"""Generate stable input bytes and a separate reviewer answer set."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check18
from model18 import (ANSWER, EXTEND, HOLD, MAX, OBSERVE, OPEN, RELEASE, REQUEST,
                     SECOND, Sample, ZERO, transcript)


def histories():
    key = sha256(b"STREAM-018/public-scope").digest()
    a, b = sha256(b"item-A").digest(), bytes(31)+b"\x01"
    m, w = 3*10**18, 2*10**18
    base = Sample(m, w, w//SECOND, w//SECOND, key)
    start = base.request(OPEN, until=4_000_000)
    probe = base.request(OBSERVE)
    hold, release = base.request(HOLD, token=a), base.request(RELEASE, token=a)
    yield b""
    for size in (1, 4, 7, 8, 24, 79, 80, 111):
        yield start[:size]
        yield start+hold+release+start[:size]
    yield start
    yield start+hold+release+hold+release
    yield start+hold+release+release+probe
    yield start+hold+hold+probe
    yield start+release+probe
    yield start+hold+base.request(RELEASE, token=b)+release
    yield start+base.request(HOLD, token=b)+probe+base.request(RELEASE, token=b)
    for op in (EXTEND, HOLD, RELEASE, OBSERVE):
        yield base.request(op, token=a if op in (HOLD, RELEASE) else ZERO)+start
    yield start+start+probe
    for pos in (0, 3, 4, 5, 6, 7, 8, 16, 24, 32, 48, 79, 80, 111):
        bad = bytearray(start)
        bad[pos] ^= 255
        yield bytes(bad)+start
    for op in (0, 1, 2, 3, 4, 5, 6, 255):
        yield start+base.request(op, token=b, until=1)+probe
    for status in (0, 1, 2, 3, 4, 255):
        yield start+hold+base.request(RELEASE, status=status, token=a)+probe
        yield base.request(OPEN, status=status, until=1)+probe
    for value in (0, 1, 3_999_999, 4_000_000, 4_000_001, 4_500_000, 4_500_001, 2**64-1):
        yield base.request(OPEN, until=value)+probe
        yield start+hold+base.request(EXTEND, until=value)+release
    for delta in (-1, 0, 1, 999, 1000, 1001, 4*SECOND-1, 4*SECOND, 4*SECOND+1):
        s = replace(base, tick=m+delta, utc=w+delta)
        yield start+hold+s.request(RELEASE, token=a)+s.request(OBSERVE)
        yield start+hold+s.request(EXTEND, until=4_500_001)+s.request(RELEASE, token=a)
    for delta in (-5*SECOND-1, -5*SECOND, -1, 0, 1, 5*SECOND, 5*SECOND+1):
        s = replace(base, utc=w+delta)
        yield start+s.request(OBSERVE)+probe
    past = replace(base, packet=w//SECOND-1797)
    for shift in (-1, 0, 1, 999, 1000, 1001, 4*SECOND-999, 4*SECOND-1000, 4*SECOND):
        s = replace(past, utc=w+shift)
        yield s.request(OPEN, until=1)+s.request(OBSERVE)
        yield past.request(OPEN, until=4_000_000)+s.request(OBSERVE)+past.request(OBSERVE)
    for changes in ((3, 6), (-3, -6), (4, -2), (-4, 2), (5, 0), (0, -5)):
        yield start+b"".join(replace(base, utc=w+x*SECOND).request(OBSERVE) for x in changes)+probe
    for field in (dict(scope=ZERO), dict(scope=b), dict(packet=base.packet-1),
                  dict(latest=base.latest+1), dict(latest=base.latest-1)):
        yield start+hold+replace(base, **field).request(RELEASE, token=a)+probe
    for m1, w1 in ((0, 0), (0, MAX*SECOND), (MAX*SECOND, 0),
                   (MAX*SECOND, MAX*SECOND), (MAX*SECOND+1, 0), (0, MAX*SECOND+1)):
        yield Sample(m1, w1, w1//SECOND, w1//SECOND, b).request(OPEN, until=3)+start
    for gap in (-1801, -1800, -1799, -1611, -1610, 5, 6):
        s = replace(base, packet=base.packet+gap, latest=base.latest+gap)
        yield s.request(OPEN, until=1_000_000)+s.request(OBSERVE)
    for index in range(8):
        s = Sample(3*10**18-index*3*10**17+97*index, w+2_040_320_000-100*index,
                   base.packet-1790, base.latest-1790, key)
        row = s.request(OPEN, until=4_000_000)
        for t in (1_500_000, 3_000_000, 4_500_000, 6_000_000):
            ns = (t+14)*1000
            row += replace(s, tick=s.tick+ns, utc=s.utc+ns).request(
                EXTEND, until=min(t+4_000_000, 8_959_680))
        pending = replace(s, tick=s.tick+8_600_000_000, utc=s.utc+8_600_000_000)
        row += pending.request(HOLD, token=a)
        point = replace(pending, utc=pending.utc+359_679_000+index*100+index%2)
        yield row+point.request(RELEASE, token=a)+point.request(OBSERVE)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2)+"\n").encode()


def generate():
    inputs, answers = [], []
    for i, raw in enumerate(dict.fromkeys(histories()), 1):
        name = f"q{i:04d}"
        status, response = transcript(raw)
        inputs.append({"id": name, "bytes": raw.hex()})
        answers.append({"id": name, "exit": status, "bytes": response.hex()})
    cases = encode(dict(schema=check18.CASES, cases=inputs))
    expected = encode(dict(schema=check18.ANSWERS, cases_sha256=sha256(cases).hexdigest(),
                           answers=answers))
    summary = check18.verify(cases, expected, expected)
    codes = {int(row["bytes"][j+10:j+12], 16) for row in answers
             for j in range(0, len(row["bytes"]), ANSWER.size*2)}
    if codes != set(range(10)) or summary["matched"] != len(inputs):
        raise ValueError("coverage")
    return cases, expected


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: vectors18.py NEW_DIRECTORY")
    out = Path(sys.argv[1])
    out.mkdir(mode=0o700)
    for name, data in zip(("cases.json", "expected.json"), generate(), strict=True):
        (out/name).write_bytes(data)
