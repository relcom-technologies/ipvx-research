"""Offline reviewer for the pinned INTEROP-007 histories. Read answers only as JSON."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from stat import S_ISREG
import sys


HERE = Path(__file__).resolve().parent
REQUEST = "97ad82c1b33758328903dc1ab7d0c99a1f5287d8226f571157c4803aa3cb3d02"
EXPECTED = "2a89f2bbed4c66c9a61b3a9e9ff664394ad71b3bcf1397d46afa71f0fc8ede1e"
LIMIT = 1_500_000


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def reject_number(_):
    raise ValueError("numbers must be integers")


def load(path, digest=None):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected a regular file")
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("file too large")
    if digest is not None and sha256(data).hexdigest() != digest:
        raise ValueError("reference digest mismatch")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=reject_number, parse_constant=reject_number)


def bit(value):
    return type(value) is int and value in (0, 1)


def check(candidate):
    cases = load(HERE/"cases.json", REQUEST)["cases"]
    oracle = load(HERE/"oracle.json", EXPECTED)
    if (type(candidate) is not dict or candidate.keys() != oracle.keys()
            or candidate["schema"] != oracle["schema"] or candidate["cases_sha256"] != REQUEST
            or type(candidate["answers"]) is not list or len(candidate["answers"]) != len(cases)):
        raise ValueError("invalid answer envelope")
    first = {}
    for case, ref, row in zip(cases, oracle["answers"], candidate["answers"], strict=True):
        idx = case["id"]
        if (type(row) is not dict or row.keys() != ref.keys() or type(row["id"]) is not int
                or row["id"] != idx or not bit(row["created"]) or type(row["results"]) is not list
                or len(row["results"]) != len(case["ops"])):
            raise ValueError(f"invalid answer at case {idx}")
        if row["created"] != ref["created"]:
            first[str(idx)] = 0
        steps = zip(case["ops"], ref["results"], row["results"], strict=True)
        for pos, (op, expected, actual) in enumerate(steps, 1):
            if op[0] == "frame":
                valid = ((type(actual) is int and actual == 0) or
                         (type(actual) is str and re.fullmatch("[0-9a-f]{64}", actual)))
            else:
                valid = bit(actual)
            if not valid:
                raise ValueError(f"invalid answer at case {idx} operation {pos}")
            if actual != expected:
                first.setdefault(str(idx), pos)
    return dict(total=len(cases), matched=len(cases)-len(first), failed=[int(k) for k in first],
                first_difference=first, independent_implementation_established=False,
                release_approved=False)


def main(argv):
    if len(argv) != 2:
        print("usage: check_transit.py transit-answer.json", file=sys.stderr)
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
