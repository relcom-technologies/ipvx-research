"""Verify the staggered-update archive without running the participants."""
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_evm_review import EFFECTIVE, bounded, canonical, check, digest, document, views
from propagation_cases import cases, inputs
from propagation_wire import replay

INPUT = "77ff1fe90dbba9fbd11a22d82184a5e4de88b68b04e6bdb8199bcd1176b60e21"
ANSWER = "65f9d5b10180ed3182bdc423428fbc8b95672f2c9dcbd07a48aec8f5a993bf6e"
OUTCOMES = {"unsent": 8, "data-stop": 56, "no-return": 64, "receipt-stop": 56, "confirmed": 328}


def summary(case, trace, decisions):
    tick = len(decisions)-1
    actions = [row[3] for row in decisions]
    if actions[-1] == "RECEIPT":
        result, tick, node = "confirmed", 16, 0
    else:
        check(actions[-1] == ("NO_AUTHORIZED_ROUTE" if tick == 8 else "POLICY_DENIED"), "stop reason")
        node = decisions[-1][1]
        result = ("unsent" if tick == 0 else "data-stop" if tick < 8 else
                  "no-return" if tick == 8 else "receipt-stop")
    data = sum(row[4] == 5 for row in trace)
    receipts = sum(row[4] == 6 for row in trace)
    counts = [int(k in actions) for k in ("START", "NEW", "RECEIPT")]
    counts.append(counts[0]-counts[2])
    fields = [case.number, result, tick, node, data, receipts, *counts[1:3]]
    return result, counts, (" ".join(map(str, fields))+"\n").encode("ascii")


def recording(raw, case, states, links, rights, seen):
    record = document(raw)
    check(set(record) == {"installs", "decisions", "frames", "final"} and
          canonical(record)+b"\n" == raw, "recording structure")
    point = states[case.change].latest.checkpoint.encode().hex()
    check(canonical(record["installs"]) == canonical([[t, n, point] for t, n in case.updates]),
          "local publication record")
    trace, decisions = replay(case, states, links, rights, record["frames"], seen)
    check(canonical(record["decisions"]) == canonical(decisions), "decision record")
    outcome, counts, answer = summary(case, trace, decisions)
    check(canonical(record["final"]) == canonical(counts), "journal counts")
    return trace, [record["installs"], decisions, counts], outcome, answer


def series(folder, seen):
    check(folder.is_dir() and not folder.is_symlink(), "recording directory")
    expected = {f"{c.number:03}.json" for c in cases()} | {"effective.json", "answer.txt"}
    check(len(expected) == 514, "case inventory")
    for p in folder.iterdir():
        check(p.name in expected, "unexpected file")
        expected.remove(p.name)
    check(not expected, "missing file")
    raw = bounded(folder/"effective.json", 128 << 10)
    check(digest(raw).hex() == EFFECTIVE and digest(inputs()).hex() == INPUT, "exercise inputs")
    states, links, rights = views(document(raw))
    kinds, totals, outcomes, locations = (Counter() for _ in range(4))
    answers, manifests, wire, local = [], [], [], []
    for case in cases():
        name = f"{case.number:03}.json"
        data = bounded(folder/name, 192 << 10)
        trace, observations, outcome, line = recording(data, case, states, links, rights, seen)
        answers.append(line)
        manifests.append(f"{digest(data).hex()}  {name}\n")
        wire.append(digest(canonical(trace)).hex())
        local.append(digest(canonical(observations)).hex())
        kinds.update(row[4] for row in trace)
        installs, decisions, counts = observations
        totals.update(dict(zip(("requests", "deliveries", "confirmed", "pending"), counts, strict=True)))
        totals.update(frames=len(trace), octets=sum(row[5] for row in trace),
                      installs=len(installs), decisions=len(decisions))
        outcomes[outcome] += 1
        locations[str(16 if outcome == "confirmed" else len(decisions)-1)] += 1
    answer = b"".join(answers)
    check(answer == bounded(folder/"answer.txt", 16384) and digest(answer).hex() == ANSWER,
          "first C99 answer")
    check(kinds == {1: 7168, 2: 7168, 3: 7168, 4: 21504, 5: 3360, 6: 2520} and
          outcomes == OUTCOMES and totals["installs"] == 7168 and totals["requests"] == 504
          and totals["deliveries"] == 448 and totals["confirmed"] == 328 and totals["pending"] == 176,
          "series coverage")
    return dict(trials=len(answers), outcomes=dict(outcomes), terminal=dict(locations), totals=dict(totals),
                data=kinds[5], receipts=kinds[6], public=digest(canonical(wire)).hex(),
                local=digest(canonical(local)).hex(), answer=ANSWER, inputs=INPUT, effective=EFFECTIVE,
                manifest=digest("".join(manifests).encode("ascii")).hex())



def compare(folders):
    seen = set()
    reports = [series(folder, seen) for folder in folders]
    reference = document(bounded(Path(__file__).with_name("propagation-first.json"), 4096))
    for report in reports:
        check(canonical(report | {"manifest": reference["manifest"]}) == canonical(reference),
              "normalized history changed")
    if len(reports) == 2:
        first, second = [report.copy() for report in reports]
        check(first.pop("manifest") != second.pop("manifest") and first == second, "repeat identity")
    return reports


if __name__ == "__main__":
    check(len(sys.argv) in (2, 3), "usage: propagation_review.py SERIES [REPEAT]")
    for report in compare(map(Path, sys.argv[1:])):
        print(canonical(report).decode("ascii"))
