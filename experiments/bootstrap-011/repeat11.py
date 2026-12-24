"""Run a new disposable trial, replay both transcripts and compare path results."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run11 import run
from verify11 import digest, encode, regular, require, verify


def summary(report):
    return [dict((k, v) for k, v in p.items() if k != "queued_sha256") for p in report["paths"]]


def repeat(directory):
    require(directory.is_absolute(), "absolute path")
    original = verify(HERE/"evidence")
    require(regular(HERE/"review.json", 16384) == encode(original), "retained report")
    run(directory)
    trial = verify(directory)
    for section, key in (("deployments", "profile"), ("paths", "queued_sha256")):
        require({r[key] for r in original[section]}.isdisjoint(r[key] for r in trial[section]),
                "reused input")
    require(summary(original) == summary(trial) and original["outcomes"] == trial["outcomes"]
            and original["distinct_application_ids"] == trial["distinct_application_ids"],
            "different decisions")
    return dict(reference_sha256=digest(encode(original)), repeat_sha256=digest(encode(trial)),
                compared_paths=len(trial["paths"]), compared_probes=sum(trial["outcomes"].values()),
                summary_sha256=digest(encode(summary(trial))), outcomes=trial["outcomes"],
                receipt_contains_raw_frames=False, independent_operator=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: repeat11.py NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    sys.stdout.buffer.write(encode(repeat(Path(sys.argv[1]))))
