"""Offline data-only reviewer. Never import or execute a submission."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


REQUESTS = "79374febd9ad49e3b85e9d70b1d4be3a92c854a960bb9d5ebedf43dd67a4d2f2"
EXPECTED = "f01f9837afe962e557a41f48dd647e49a71263653816f0914c2c68d9d7a93800"
LIMIT = 32768
COUNT = 176


def require(ok):
    if not ok:
        raise ValueError("invalid answer or reference")


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size <= LIMIT)
        raw = file.read(LIMIT+1)
        require(len(raw) == info.st_size)
        return raw


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def answers(raw):
    require(type(raw) is bytes and len(raw) <= LIMIT)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(doc) is dict and doc.keys() == {"cases_sha256", "answers"}
            and doc["cases_sha256"] == REQUESTS)
    rows = doc["answers"]
    require(type(rows) is list and len(rows) == COUNT)
    for i, row in enumerate(rows, 1):
        require(type(row) is dict and row.keys() == {"id", "verdict"}
                and type(row["id"]) is int and row["id"] == i
                and type(row["verdict"]) is str and re.fullmatch("REJECT|[0-9a-f]{8}", row["verdict"]))
    return rows


def compare(reference, submission):
    require(sha256(reference).hexdigest() == EXPECTED)
    failures = [a["id"] for a, b in zip(answers(reference), answers(submission), strict=True) if a != b]
    return dict(total=COUNT, matched=COUNT-len(failures), failed=failures,
                submission_sha256=sha256(submission).hexdigest(),
                independent_implementation_established=False, release_approved=False)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        report = compare(read(Path(__file__).with_name("expected.json")), read(sys.argv[1]))
    except (OSError, ValueError, RecursionError):
        print("invalid answer or reference", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(int(bool(report["failed"])))
