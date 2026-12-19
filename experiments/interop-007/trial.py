"""Audit one mixed transit trial and repeat a complete small capture."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay


def trial(folder, origin, size, mode, digest, library):
    args = (origin, size, mode)
    replay.check(args in replay.audit.SHORT + replay.audit.LARGE and
                 folder.name == replay.audit.name(*args), "unknown or misplaced trial")
    summary = replay.audit.verify(folder, *args, alt_hash=digest)
    if size == replay.TOTAL:
        replay.replay(folder, *args, library, alt_hash=digest)
    return summary


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit("usage: trial.py DIR SOURCE TOTAL MODE LINUX_SHA256 TRUSTED_LOCAL_LIBRARY")
    print(json.dumps(trial(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4],
                           sys.argv[5], Path(sys.argv[6])), sort_keys=True))
