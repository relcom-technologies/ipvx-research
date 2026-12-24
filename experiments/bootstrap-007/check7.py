"""Only JSON submissions. Keep this offline checker and expected.json with the reviewer."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys

HERE = Path(__file__).resolve().parent
LIMIT = 65_536
REQUESTS = "3e1c5544b457b180d3f084884db0e2d5b71d5b05275ef465191c8afa3eaf2cd4"
EXPECTED = "2d4c9a25993930131dd6397af255510d2e18ea89b242244ee097b5dc71493e02"


def check(ok):
    if not ok:
        raise ValueError("invalid submission or reference")


def read(path):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        info = os.fstat(f.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_size <= LIMIT)
        raw = f.read(LIMIT+1)
        check(len(raw) == info.st_size)
        return raw


def unique(items):
    result = dict(items)
    check(len(items) == len(result))
    return result


def answers(raw):
    check(type(raw) is bytes and len(raw) <= LIMIT)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except RecursionError as exc:
        raise ValueError("excessive nesting") from exc
    check(type(doc) is dict and doc.keys() == {"schema", "requests_sha256", "answers"})
    check(doc["schema"] == "BOOTSTRAP-007/answers/1" and doc["requests_sha256"] == REQUESTS)
    rows = doc["answers"]
    check(type(rows) is list and len(rows) == 44)
    for i, row in enumerate(rows, 1):
        check(type(row) is dict and row.keys() == {"id", "code", "initial", "final", "capture"})
        check(type(row["id"]) is int and row["id"] == i and row["code"] in ("ACCEPT", "REJECT"))
        for key in ("initial", "final", "capture"):
            value = row[key]
            check(type(value) is str and (re.fullmatch("[0-9a-f]{64}", value)
                                          if row["code"] == "ACCEPT" else value == ""))
    return rows


def compare(reference, submission):
    check(sha256(reference).hexdigest() == EXPECTED)
    keys = ("code", "initial", "final", "capture")
    failed = []
    for original, result in zip(answers(reference), answers(submission), strict=True):
        diff = [k for k in keys if original[k] != result[k]]
        if diff:
            failed.append(dict(id=original["id"], fields=diff))
    return dict(total=44, matched=44-len(failed), failed=failed,
                submission_sha256=sha256(submission).hexdigest(),
                independent_implementation_established=False, release_approved=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: check7.py ANSWERS.json", file=sys.stderr)
        sys.exit(2)
    try:
        report = compare(read(HERE/"expected.json"), read(sys.argv[1]))
    except (OSError, ValueError):
        print("invalid submission or reference", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(report, sort_keys=True, indent=2))
    sys.exit(int(bool(report["failed"])))
