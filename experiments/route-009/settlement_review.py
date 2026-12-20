"""Reconstruct local status from the schedule and checked public records."""
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_evm_review import EFFECTIVE, bounded, canonical, check, digest, document, payload, views
from settlement_cases import T, UPDATE, cases, client_events
from settlement_wire import replay

INPUT = "ce79d905e999cfb2edf50f27a2e0ff9b2f0f256165907c6632ddce20f14f7671"
ANSWER = "451dea6ef000f3ba19cc3fdf9746fb35d0b69041427ff8fd13a58c1784e6b2b8"


def reports(lines):
    """Derive each row from the prefix of local observations, with no live flow."""
    starts, observations = {}, []
    for line in lines:
        n, delta, op, msg = line.split()
        now = int(delta)
        if op == "START":
            starts[msg] = now
        if op in ("ACCEPTED", "COMPLETED"):
            observations.append((msg, op, now))
        fields = [n, delta, "-"]
        for name, (identifier, start) in zip("XY", starts.items()):
            arrivals = [(o, t) for m, o, t in observations if m == identifier]
            done = [t for o, t in arrivals if o == "COMPLETED"]
            deadline = start+2_000_000
            if arrivals:
                fields.extend(["COMPLETED" if done else "ACCEPTED",
                               "ok" if arrivals[0][1] <= deadline else "late",
                               "-" if not done else "ok" if done[0] <= deadline else "late"])
            elif now > deadline:
                fields.extend(["UNKNOWN", "-", "-"])
            else:
                check(fields[2] == "-", "two active requests")
                fields[2] = name
                fields.extend(["WAIT", "-", "-"])
        if len(starts) == 1:
            fields.extend(["EMPTY", "-", "-"])
        yield " ".join(fields)+"\n"


def recording(raw, case, states, links, rights, seen):
    data = document(raw)
    check(set(data) == {"frames", "install", "arrivals", "writes", "answers"}
          and canonical(data)+b"\n" == raw, "recording structure")
    trace, arrivals = replay(case, states, links, rights, data["frames"], seen)
    direction = "reverse" if case.src == 1 else "forward"
    point = states[direction if case.withdraw else "enroll"].latest.checkpoint
    check(canonical(data["install"]) == canonical([T+UPDATE, case.src, point.encode().hex()]),
          "local checkpoint")
    check(canonical(data["arrivals"]) == canonical(arrivals), "receipt decisions")
    writes = [[case.identifier(k).hex(), payload(case.src, 11).hex()] for k in "XY"]
    check(data["writes"] == writes, "distinct writes")
    inputs = list(client_events(case, arrivals))
    answers = list(reports(inputs))
    check(data["answers"] == answers, "application reports")
    return trace, arrivals, inputs, answers


def series(folder, seen):
    check(folder.is_dir() and not folder.is_symlink(), "recording directory")
    expected = {f"{c.number:03}.json" for c in cases()} | {"effective.json", "events.txt", "answer.txt"}
    for path in folder.iterdir():
        check(path.name in expected, "extra recording")
        expected.remove(path.name)
    check(not expected, "missing recording")
    raw = bounded(folder/"effective.json", 128 << 10)
    check(digest(raw).hex() == EFFECTIVE, "contract input")
    states, links, rights = views(document(raw))
    summaries, manifests, inputs, answers = [], [], [], []
    totals, x, y = Counter(), Counter(), Counter()
    for c in cases():
        name = f"{c.number:03}.json"
        data = bounded(folder/name, 320 << 10)
        trace, arrivals, lines, result = recording(data, c, states, links, rights, seen)
        manifests.append(f"{digest(data).hex()}  {name}\n")
        summaries.append(digest(canonical(trace)).hex())
        inputs.extend(lines)
        answers.extend(result)
        totals.update(frames=len(trace), octets=sum(row[5] for row in trace),
                      writes=len({row[-2] for row in trace if row[4] == 5}),
                      duplicates=sum(row[4] == 5 and row[-3] == 0 for row in trace)-2,
                      missing=3-len(arrivals), backup=int(c.y == "B"))
        totals.update(event[4] for event in arrivals)
        final = result[-1].split()
        x[" ".join(final[3:6])] += 1
        y[" ".join(final[6:])] += 1
    events = "".join(inputs).encode("ascii")
    answer = "".join(answers).encode("ascii")
    check(events == bounded(folder/"events.txt", 128 << 10) and digest(events).hex() == INPUT,
          "device input")
    check(answer == bounded(folder/"answer.txt", 128 << 10) and digest(answer).hex() == ANSWER,
          "first device answer")
    check(len(summaries) == 160 and len(answers) == 2312 and totals["frames"] == 22400
          and totals["missing"] == 112 and totals["POLICY_DENIED"] == 136
          and totals["RECEIPT"] == 232 and totals["backup"] == 32, "coverage")
    return dict(trials=len(summaries), rows=len(answers), totals=dict(totals), x=dict(x), y=dict(y),
                public=digest(canonical(summaries)).hex(), inputs=INPUT, answer=ANSWER,
                manifest=digest("".join(manifests).encode("ascii")).hex())


def compare(folders):
    seen = set()
    actual = [series(folder, seen) for folder in folders]
    first = document(bounded(Path(__file__).with_name("settlement-first.json"), 4096))
    for report in actual:
        check(canonical(report | {"manifest": first["manifest"]}) == canonical(first),
              "normalized history changed")
    check(len({r["manifest"] for r in actual}) == len(actual), "repeat identity")
    return actual


if __name__ == "__main__":
    check(len(sys.argv) in (2, 3), "usage: settlement_review.py SERIES [REPEAT]")
    for result in compare(map(Path, sys.argv[1:])):
        print(canonical(result).decode("ascii"))
