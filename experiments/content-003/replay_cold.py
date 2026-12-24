"""Check all eight browser-triggered bootstrap attempts without a browser."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"content-002")]
from replay_browser import load, replay
from check_cold import check, exact, verify, verify_challenges
from boot_check import DIGEST

STEPS = ("first", "interrupted", "reopened", "untrusted")


def review(directory, *, recorded=False):
    config = load(HERE/"provision.json")
    raw = (HERE.parent/"interop-004/cases.json").read_bytes()
    check(sha256(raw).hexdigest() == DIGEST, "issuer input")
    cases = json.loads(raw)["cases"]
    for i in (1, 11, 31):
        exact(config, {k: cases[i][k] for k in ("local", "policy")}, "local files")

    results, requests, folders = [], set(), []
    for worker in ("python", "go"):
        folder = directory/worker
        names = {*STEPS, "browser.json"}
        if recorded:
            names.add("net-counts.json")
        check(not folder.is_symlink() and {f.name for f in folder.iterdir()} == names, "inventory")
        results.append(replay(folder, requests, worker, recorded=recorded, cold_reader=verify))
        folders.extend(folder/step for step in STEPS)
    challenges = verify_challenges(folders)
    check(challenges == 22 and len(requests) == 8, "trial count")
    return dict(challenges=challenges, runs=results)


if __name__ == "__main__":
    if len(sys.argv) > 2:
        sys.exit("usage: replay_cold.py [FRESH_EVIDENCE_DIRECTORY]")
    recorded = len(sys.argv) == 1
    print(json.dumps(review(HERE/"evidence" if recorded else Path(sys.argv[1]), recorded=recorded)))
