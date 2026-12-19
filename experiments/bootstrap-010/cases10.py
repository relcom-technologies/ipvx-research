"""Specify verdicts from the plan and public fixtures without invoking either reader."""
import json
from pathlib import Path
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-009"))
from cases9 import check, digest, encode, frames, local_read


LAB = "experiments/bootstrap-010/"
OLD = "experiments/bootstrap-007/evidence/"


def event(op, lower, upper, frame=b""):
    return pack(">BHHH", op, lower, upper, len(frame))+frame


def trace(local, relay, source, first, updates, bounds):
    return (b"IXR1"+local+bytes([relay, source, len(updates)+2])+event(1, 0, 0, first)
            +b"".join(event(2, *e) for e in updates)+event(3, *bounds))


def corpus(read):
    cases = []

    def add(label, data, reply=None):
        cases.append((label, data, bytes(reply) if reply is not None else None))

    for source, mask in ((1, 14), (2, 7)):
        local = read(LAB+f"evidence/registry/{source}-{mask}/local.bin")
        logs = json.loads(read(LAB+f"evidence/paths-{source}.json"))
        allowed = 3 ^ (1 << (source-1))
        expected = {"connected": [2, 0, 1, allowed], "unseen": [1, 0, 0, 3],
                    "duplicate": [1, 0, 0, 3], "boundary": [1, 0, 2, 0],
                    "late": [1, 0, 2, 0], "incomplete": [2, 0, 3, 0]}
        for relay in (3, 4):
            for name, row in logs[str(relay)].items():
                changes = [(e["ms"], e["ms"], bytes.fromhex(e["frame"])) for e in row["updates"]]
                ms = row["release_ms"]
                first = bytes.fromhex(row["initial_update"])
                def sample(events, interval):
                    return trace(local, relay, source, first, events, interval)
                add("release/"+name, sample(changes[:-2], (ms, ms)), expected[name])
                # Unseen/late and duplicate/boundary differ only in CHECK before repair.
                if name not in ("late", "boundary"):
                    add("restore/"+name, sample(changes, (4750, 4750)), [2, 1, 1, allowed])

        def old(m):
            return frames(read(OLD+f"{source}-{m}/boot.pcap"))

        # All four three-vote subsets certify the same H2 in this deployment.
        pins = read(OLD+f"{source}-15/local.bin")
        h1 = old(15)[11]
        h2, other, third, fourth = [old(m)[12] for m in (7, 11, 13, 14)]
        partial = h2[:-1]
        ok = [2, 0, 1, allowed]
        unavailable = [2, 0, 3, 0]

        def extra(name, updates, bounds, reply, *, start=h1, src=source):
            add(name, trace(pins, 4, src, start, updates, bounds), reply)

        for interval, reply in [((0, 0), [1, 0, 0, 3]), ((4450, 4499), [1, 0, 0, 3]),
                                ((4450, 4500), [1, 0, 2, 0]), ((4499, 4501), [1, 0, 2, 0]),
                                ((4500, 4500), [1, 0, 2, 0]), ((12000, 12000), [1, 0, 2, 0])]:
            extra("first deadline", [], interval, reply)
        for interval, reply in [((3999, 4000), unavailable), ((4000, 4000), ok),
                                ((4000, 8499), ok), ((8499, 8500), [2, 0, 2, 0]),
                                ((8500, 8500), [2, 0, 2, 0]), ((3999, 8500), unavailable)]:
            extra("second deadline", [(3999, 4000, h2)], interval, reply)
        extra("permitted direction must requeue", [(4000, 4010, h2)], (4011, 4020), ok, src=3-source)
        extra("no extension", [(4410, 4480, h1)], (4490, 4510), [1, 0, 2, 0])
        extra("late duplicate", [(8480, 8499, h2), (8490, 8500, other)], (8499, 8500), [2, 0, 2, 0])
        extra("partial duplicate", [(4000, 4000, other), (4400, 4500, partial)], (4500, 4700), ok)
        extra("partial then rollback", [(4000, 4000, partial), (4300, 4400, h1)],
              (4500, 4700), [2, 1, 3, 0])
        extra("all subsets", [(4000, 4000, f) for f in (partial, other, third, fourth, h2)],
              (4000, 4000), ok)
        extra("maximum count", [(4000, 4000, h2)]+[(4001, 4001, h1)]*9,
              (4500, 4700), [2, 9, 1, allowed])
        for name, changes, bounds in [
                ("too early", [(3998, 3999, h2)], (4100, 4100)),
                ("lower regression", [(4000, 4010, h2)], (3999, 4010)),
                ("upper regression", [(4000, 4020, h2)], (4010, 4019)),
                ("interval inversion", [], (4510, 4509)), ("limit", [], (0, 12001)),
                ("wrong initial mask as update", [(0, 0, old(7)[11])], (400, 410)),
                ("wrong second mask", [(4000, 4000, old(15)[12])], (4200, 4200)),
                ("oversize count", [(1, 1, h1)]*11, (4100, 4100)),
                ("two missing bytes", [(4000, 4000, h2[:-2])], (4100, 4100)),
                ("partial first", [(4000, 4000, h1[:-1])], (4100, 4100))]:
            extra(name, changes, bounds, None)
        valid = trace(pins, 4, source, h1, [(4000, 4000, h2)], (4200, 4200))
        add("truncated", valid[:-1])
        add("trailing", valid+b"\0")
        add("oversized", valid.ljust(16385, b"\0"))

        def flip(data, i):
            return data[:i]+bytes([data[i]^1])+data[i+1:]

        for i in (0, 4, 59, 188, 316, 318, 319, 321, 325, len(valid)-7):
            add("header", flip(valid, i))
        for i in (5, 11, 12, 14, 18, 19, 20, 54, 100, 185, 190, 191, 320, 420, 690, 790, 937):
            extra("changed H2 byte", [(4000, 4000, flip(h2, i))], (4001, 4010), None)
        extra("changed partial byte", [(4000, 4000, flip(partial, 937))], (4001, 4010), None)
        extra("damaged old state after H2", [(4000, 4000, h2), (4001, 4001, flip(h1, 600))],
              (4002, 4002), None)
        extra("wrong pin domain", [], (0, 0), None, start=first)
        extra("invalid source", [], (0, 0), None, src=0)
        extra("invalid slot on first", [], (0, 0), None, start=old(15)[10])

    raw = read(LAB+"conflict.bin")
    check(len(raw) == 3193, "conflict fixture")
    pins, first, left, right = raw[:312], raw[312:1315], raw[1315:2254], raw[2254:]
    for second, other in ((left, right), (right, left)):
        add("isolated successor", trace(pins, 3, 1, first, [(4000, 4000, second)],
                                         (4010, 4020)), [2, 0, 1, 3 ^ second[19]])
        for a, b in ((second, other), (second[:-1], other), (second, other[:-1])):
            add("conflicting successors", trace(pins, 3, 1, first,
                                                [(4000, 4000, a), (4100, 4100, b)], (4200, 4250)))
    cases.sort(key=lambda c: digest(c[1]))
    check(len({data for _, data, _ in cases}) == len(cases), "duplicate cases")
    return cases


def exercise(cases):
    manifest, responses, files = [], [], {}
    for number, (_, data, answer) in enumerate(cases, 1):
        files[f"case-{number:03}.bin"] = data
        manifest.append(dict(id=number, sha256=digest(data)))
        responses.append(dict(id=number, verdict=answer.hex() if answer else "REJECT"))
    files["cases.json"] = encode(dict(schema="BOOTSTRAP-010/1", cases=manifest))
    result = dict(cases_sha256=digest(files["cases.json"]), answers=responses)
    files["answer-template.json"] = encode(dict(result, answers=[
        dict(id=r["id"], verdict="") for r in responses]))
    return files, encode(result)
