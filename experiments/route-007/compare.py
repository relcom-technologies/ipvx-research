"""Offline answer comparison. Inputs are JSON data only. No submitted code is run."""
from hashlib import sha256
import json
from pathlib import Path
import sys


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate JSON key")
    return result


def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular file")
    with path.open("rb") as f:
        raw = f.read(65537)
    if not 0 < len(raw) <= 65536:
        raise ValueError("answer size")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique), sha256(raw).hexdigest()


def encode(item):
    return json.dumps(item, sort_keys=True, allow_nan=False, separators=(",", ":"))


def compare(expected, received):
    if (type(received) is not dict or set(received) != set(expected) or
            received["exercise"] != expected["exercise"]):
        raise ValueError("wrong exercise")
    failed = []
    total = 0
    for table, count in (("links", 5), ("decisions", 40)):
        supplied = received[table]
        if type(supplied) is not list or len(supplied) != count or len(expected[table]) != count:
            raise ValueError("answer count")
        for i, (row, answer) in enumerate(zip(expected[table], supplied, strict=True)):
            total += 1
            if encode(row) != encode(answer):
                failed.append(dict(table=table, index=i))
    return dict(matched=total-len(failed), total=total, failed=failed,
                verifies_signatures=False, external_implementation_established=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: compare.py ANSWER")
    try:
        submitted, digest = read(Path(sys.argv[1]))
        outcome = compare(read(Path(__file__).with_name("observed.json"))[0], submitted)
        print(encode(dict(outcome, answer_sha256=digest)))
        sys.exit(int(bool(outcome["failed"])))
    except (ValueError, RecursionError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
