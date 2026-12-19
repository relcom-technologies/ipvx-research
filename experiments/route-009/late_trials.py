"""Exercise the two in-tree transit implementations. Only run trusted project code."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from late_queue import CASES, PAIR, check
from author_trial import unpack
from mixed_pair import run
from late_review import verify_series


def collect(folder, task, binary, js):
    folder.mkdir(mode=0o700)
    receipts = {}
    for case in CASES:
        path = folder/(case.label+".json")
        answer, killed = run(case.label, js, path, task, HERE/"late_queue.py", binary)
        check(case.label == answer["schedule"] and killed == answer["restored"], "process record")
        # run returns only after both final workers exit cleanly.
        print(json.dumps(dict(**answer, js=js, stopped=killed, clean=PAIR)), flush=True)
        receipts[folder.name+"/"+case.label] = answer["evidence"], len(killed)
    return receipts


def exercise(root):
    root.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        task, _ = unpack(Path(work))
        binary = Path(work)/"router.test"
        subprocess.run(["go", "test", "-tags", "stacklab", "-c", "-o", binary, "."],
                       cwd=HERE.parent/"interop-001/goreceiver", check=True, timeout=160)
        receipts = {}
        for js in PAIR:
            folder = root/f"javascript-{js}"
            receipts.update(collect(folder, task, binary, js))
    report = verify_series(root)
    check(report["evidence"] == {k: v[0] for k, v in receipts.items()}, "different recording")
    kills = sum(r[1] for r in receipts.values())
    exits = len(receipts)*len(PAIR)
    check(kills == 48 and exits == 72, "process coverage")
    print("verified late delivery", json.dumps(report["observed"], sort_keys=True),
          "confirmed replacements", kills, "clean exits", exits)


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: late_trials.py NEW_DIRECTORY")
    exercise(Path(sys.argv[1]).resolve())
