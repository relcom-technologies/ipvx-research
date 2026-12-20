"""Offline INTEROP-008 comparison. Treat every submission as untrusted JSON."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


HERE = Path(__file__).resolve().parent
REQUEST = "7ca410886cab0d5d5f2ad3ce4a6d0b2a19b0ea841e8add22729cb4d16801b3f1"
EXPECTED = "9b0f8141c8559765262efdcaafafd84f0d18e780817cbb1dda31bf3d40644b27"
LIMIT = 256 * 1024


def unique(pairs):
    item = dict(pairs)
    if len(item) != len(pairs):
        raise ValueError("duplicate key")
    return item


def reject(_):
    raise ValueError("expected integer")


def load(path, digest=None):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected regular file")
        data = stream.read(LIMIT+1)
    if len(data) > LIMIT or (digest and sha256(data).hexdigest() != digest):
        raise ValueError("size or digest")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=reject, parse_constant=reject)


def valid(step):
    if type(step) is not dict or step.keys() != {"code", "p", "f", "ack", "digest"}:
        return False
    if step["code"] not in ("STORE", "MATCH", "STOP"):
        return False
    for name in ("p", "f", "ack"):
        value = step[name]
        if value is not None and (type(value) is not int or not 0 <= value <= 1_000_000_000):
            return False
    digest = step["digest"]
    return digest is None or (type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest))


def check(candidate):
    cases = load(HERE/"cases.json", REQUEST)["cases"]
    oracle = load(HERE/"oracle.json", EXPECTED)
    if (type(candidate) is not dict or candidate.keys() != oracle.keys()
            or candidate["cases_sha256"] != REQUEST or type(candidate["answers"]) is not list
            or len(candidate["answers"]) != len(cases)):
        raise ValueError("invalid answer envelope")
    first = {}
    for case, row, ref in zip(cases, candidate["answers"], oracle["answers"], strict=True):
        ident = case["id"]
        if (type(row) is not dict or row.keys() != ref.keys() or type(row["id"]) is not int
                or row["id"] != ident or type(row["steps"]) is not list
                or len(row["steps"]) != len(case["records"])):
            raise ValueError("invalid case")
        for index, (step, want) in enumerate(zip(row["steps"], ref["steps"], strict=True), 1):
            if not valid(step):
                raise ValueError("invalid step")
            if step != want:
                first.setdefault(str(ident), index)
    return dict(total=len(cases), matched=len(cases)-len(first), failed=[int(k) for k in first],
                first_difference=first, independent_implementation_established=False,
                release_approved=False)


def main(argv):
    if len(argv) != 2:
        print("usage: check_client.py client-answer.json", file=sys.stderr)
        return 2
    try:
        report = check(load(argv[1]))
    except (OSError, ValueError, RecursionError):
        print("Invalid answer or reference file.", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(bool(report["failed"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
