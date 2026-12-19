"""Reproduce the observed choices with new keys and compare to an IXR2 reader."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify12 import encode, digest, regular, require, verify
from cases12 import LAB, examples
from run12 import run


def compare(program, root, report):
    def read(name):
        if name == LAB+"review.json":
            return encode(report)
        if name == "experiments/bootstrap-010/conflict.bin":
            return regular(HERE.parent/"bootstrap-010"/"conflict.bin", 3193)
        return regular(root/Path(name).name, 512*1024)

    require(program.is_absolute(), "absolute path to own reader")
    counts = Counter()
    for kind, raw, expected in examples(read):
        proc = subprocess.run([program], input=raw, capture_output=True, timeout=10)
        actual = (proc.returncode, proc.stdout, proc.stderr)
        want = (1, b"", b"REJECT\n") if expected is None else (0, expected, b"")
        require(actual == want, "reader mismatch "+kind+" "+digest(raw))
        counts[kind+"_cases"] += 1
        if expected is None:
            counts["rejected"] += 1
        else:
            counts[kind+"_queries"] += len(expected)//4
    require(counts["path_cases"] == 12 and counts["path_queries"]*2 == report["checks"],
            "reader coverage")
    return dict(counts)


def summary(report):
    return [dict((k, v) for k, v in p.items() if k != "queued_sha256") for p in report["paths"]]


def repeat(directory, program):
    original = verify(HERE/"evidence")
    require(regular(HERE/"review.json", 65536) == encode(original), "retained report")
    comparisons = compare(program, HERE/"evidence", original)
    run(directory, original["deployments"])
    trial = verify(directory)
    for section, key in (("deployments", "profile"), ("paths", "queued_sha256")):
        require({r[key] for r in original[section]}.isdisjoint(r[key] for r in trial[section]),
                "reused input")
    for a, b in zip(original["deployments"], trial["deployments"], strict=True):
        require((a["issued_ms"], a["withdrawal"]) == (b["issued_ms"], b["withdrawal"]), "choices")
    require(encode(summary(original)) == encode(summary(trial)), "changed path results")
    # Compare every event, sample and source decision, not just totals.
    receipts = {}
    for p in trial["paths"]:
        name = f'{p["source"]}-{p["relay"]}-{p["mode"]}.json'
        projections = []
        for loc, report in ((HERE/"evidence", original), (directory, trial)):
            raw = regular(loc/name, 512*1024)
            require(digest(raw) == report["sha256"][name], "changed path")
            value = json.loads(raw)
            projections.append(encode([value["events"], value["samples"]]))
        require(projections[0] == projections[1], "changed timeline")
        receipts[name] = digest(projections[0])
    require(compare(program, directory, trial) == comparisons, "changed coverage")
    return dict(reference_sha256=digest(encode(original)), repeat_sha256=digest(encode(trial)),
                events_and_samples_sha256=receipts, outcomes=trial["outcomes"],
                comparisons_per_run=comparisons, independent_operator=False,
                receipt_contains_raw_frames=False, new_random_timeline=False)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: repeat12.py NEW_ABSOLUTE_PUBLIC_DIRECTORY ABSOLUTE_OWN_READER")
    sys.stdout.buffer.write(encode(repeat(Path(sys.argv[1]), Path(sys.argv[2]))))
