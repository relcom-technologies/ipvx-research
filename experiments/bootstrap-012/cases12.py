"""Build public IXR2 inputs and a separate answer set. Standard library only.

Run verify12 on the public evidence first. This file packages checked
observations and fixed additional controls. It does not verify signatures.
"""
from hashlib import sha256
import json
from struct import pack


LAB = "experiments/bootstrap-012/"
VALUES = dict(SENT=1, POLICY_DENIED=2, EXPIRED=3, UNAVAILABLE=4)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()


def digest(raw):
    return sha256(raw).hexdigest()


def transcript(local, relay, events):
    return (b"IXR2"+local+bytes([relay, len(events)])
            + b"".join(pack(">HH", ms, len(frame))+frame for ms, frame in events))


def measured(local, relay, frames, doc):
    arrivals = {e["ms"]: e["height"] for e in doc["events"] if e["height"] is not None}
    events = [(0, frames[1])]
    result = bytearray()
    for row in doc["samples"]:
        ms = row["ms"]
        if ms in arrivals:
            events.append((ms, frames[arrivals.pop(ms)]))
        events.append((ms, b""))
        h = row["installed"]
        result.extend((row["target"], h))
        for src, outcome in enumerate(row["decisions"], 1):
            # No DATA was presented in this case. Report only the local
            # eligibility query, independently of the sender's route.
            if outcome == "NO_AUTHORIZED_ROUTE":
                outcome = row["guard"]
                if outcome == "ACTIVE":
                    outcome = "POLICY_DENIED" if src == frames[h][19] else "SENT"
            result.append(VALUES[outcome])
    check(not arrivals, "missing tick")
    return transcript(local, relay, events), bytes(result)


def controls(local, relay, frames, source):
    def trace(*tail):
        return transcript(local, relay, [(0, frames[1]), *tail])

    def changed(data, i):
        return data[:i]+bytes([data[i]^1])+data[i+1:]

    first = bytes([1, 1, 1, 1])
    expired = bytes([1, 1, 3, 3])
    final = bytes([8, 8, 2 if source == 1 else 1, 2 if source == 2 else 1])
    yield trace(), b""
    yield trace((4499, b""), (4500, frames[1]), (4500, b"")), first+expired
    yield trace(*[(0, b"")]*95), first*95
    yield trace(*[(26000, frames[1])]*95), b""
    yield trace((3000, frames[2]), (7499, b""), (7500, b"")), bytes([2, 2, 1, 1, 2, 2, 3, 3])
    # Hear the end first. Installing every predecessor does not install H8.
    gap = [(20000, frames[8]), (20000, b"")]
    gap.extend((20000, frames[h]) for h in range(2, 8))
    gap.extend([(20000, b""), (20000, frames[8]), (20000, b""), (24499, frames[1]),
                (24499, b""), (24500, b"")])
    yield trace(*gap), bytes([8, 1, 4, 4, 8, 7, 4, 4])+final*2+bytes([8, 8, 3, 3])

    valid = trace((2999, b""), (3000, frames[2]), (3000, b""))
    for offset in (0, 4, 60, 190, 316, 317, 318, 321, 322, 501, 1190):
        yield changed(valid, offset), None
    for offset in (0, 15, 19, 20, 84, 189, 190, 191, 320, 420, 755, 938):
        yield trace((3000, b""), (3000, changed(frames[2], offset))), None
    for raw in (valid[:-1], valid+b"!", trace((3000, frames[2][:-1])),
                trace((2999, frames[2])), trace((3000, frames[2]), (2999, b"")),
                trace((26001, b"")), trace(*[(1, b"")]*96),
                trace((20000, frames[8]), (20001, changed(frames[8], 490)))):
        yield raw, None


def examples(read):
    report = json.loads(read(LAB+"review.json"))

    def document(name):
        raw = read(LAB+"evidence/"+name)
        check(digest(raw) == report["sha256"][name], "review does not match "+name)
        return json.loads(raw)

    for src in (1, 2):
        history = document(f"chain-{src}.json")
        local = bytes.fromhex(history["local"])
        for relay in (3, 4):
            frames = {h: bytes.fromhex(row[relay-3]) for h, row in enumerate(history["updates"], 1)}
            for mode in ("direct", "late", "gap"):
                doc = document(f"{src}-{relay}-{mode}.json")
                yield "path", *measured(local, relay, frames, doc)
            for raw, answer in controls(local, relay, frames, src):
                yield "control", raw, answer

    # Two distinct H2 statements, individually valid for the same root.
    raw = read("experiments/bootstrap-010/conflict.bin")
    check(len(raw) == 3193, "conflict fixture")
    pins, first, left, right = raw[:312], raw[312:1315], raw[1315:2254], raw[2254:]
    for a, b in ((left, right), (right, left)):
        prefix = [(0, first), (4000, a), (4000, b"")]
        answer = bytes([2, 2, 2 if a[19] == 1 else 1, 2 if a[19] == 2 else 1])
        yield "control", transcript(pins, 3, prefix), answer
        yield "control", transcript(pins, 3, prefix+[(4000, b)]), None


def exercise(read):
    rows = sorted(examples(read), key=lambda row: digest(row[1]))
    check(len({data for _, data, _ in rows}) == len(rows), "duplicate cases")
    cases, answers, files = [], [], {}
    for i, (_, raw, answer) in enumerate(rows, 1):
        files[f"case-{i:03}.bin"] = raw
        cases.append(dict(id=i, sha256=digest(raw)))
        answers.append(dict(id=i, verdict="REJECT" if answer is None else answer.hex()))
    files["cases.json"] = encode(dict(schema="BOOTSTRAP-012/1", cases=cases))
    reference = dict(cases_sha256=digest(files["cases.json"]), answers=answers)
    files["answer-template.json"] = encode(dict(reference, answers=[
        dict(id=r["id"], verdict="") for r in answers]))
    return files, encode(reference)
