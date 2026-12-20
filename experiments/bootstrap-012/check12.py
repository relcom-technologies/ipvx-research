"""Offline IXR2 reviewer. Treat submissions strictly as data."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


LIMIT = 1_048_576


def require(ok):
    if not ok:
        raise ValueError("invalid binding, answer or reference")


def read(path, limit=LIMIT):
    before = os.lstat(path)
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        require(os.path.samestat(before, os.fstat(fd)))
        raw = file.read(limit+1)
        require(len(raw) == before.st_size)
        return raw


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def parse(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(type(doc) is dict)
    return doc


def answers(raw, count, cases_sha256):
    doc = parse(raw)
    require(doc.keys() == {"cases_sha256", "answers"} and doc["cases_sha256"] == cases_sha256)
    rows = doc["answers"]
    require(type(rows) is list and len(rows) == count)
    for i, row in enumerate(rows, 1):
        require(type(row) is dict and row.keys() == {"id", "verdict"}
                and type(row["id"]) is int and row["id"] == i
                and type(row["verdict"]) is str
                and re.fullmatch(r"REJECT|(?:[0-9a-f]{8}){0,95}", row["verdict"]))
    return rows


def compare(binding, reference, submission):
    config = parse(binding)
    require(config.keys() == {"count", "cases_sha256", "expected_sha256", "inputs_sha256"})
    count = config["count"]
    require(type(count) is int and 1 <= count <= 999)
    for name in ("cases_sha256", "expected_sha256", "inputs_sha256"):
        require(type(config[name]) is str and re.fullmatch("[0-9a-f]{64}", config[name]))
    require(sha256(reference).hexdigest() == config["expected_sha256"])
    expected = answers(reference, count, config["cases_sha256"])
    got = answers(submission, count, config["cases_sha256"])
    failures = [a["id"] for a, b in zip(expected, got, strict=True) if a != b]
    return dict(total=count, matched=count-len(failures), failed=failures,
                inputs_sha256=config["inputs_sha256"], submission_sha256=sha256(submission).hexdigest(),
                independent_implementation_established=False, release_approved=False)


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2)
        here = Path(__file__).parent
        report = compare(read(here/"binding.json", 1024), read(here/"expected.json"), read(sys.argv[1]))
    except (OSError, ValueError, RecursionError):
        print("invalid binding, answer or reference", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(int(bool(report["failed"])))
