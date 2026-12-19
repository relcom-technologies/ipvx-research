"""Compare a ROUTE-009 binary answer as data. No repository imports or network."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HEADER = 32
ROW = 201
LIMIT = 32 * 1024 * 1024


def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if not HEADER < len(raw) <= LIMIT or (len(raw) - HEADER) % ROW:
        raise ValueError("invalid answer size")
    return raw


def field(offset):
    if offset < 5:
        return ("decision", "ready", "probes", "owed_kind", "owed_port")[offset]
    if offset < 37:
        return "owed_binding"
    port, part = divmod(offset - 37, 82)
    for end, name in ((1, "expected"), (33, "binding"), (65, "session"),
                      (66, "flags"), (74, "sent"), (82, "received")):
        if part < end:
            return f"port{port}.{name}"


def compare(expected, received):
    if len(received) != len(expected) or received[:HEADER] != expected[:HEADER]:
        raise ValueError("exercise or row count mismatch")
    total = (len(expected) - HEADER) // ROW
    mismatches = []
    count = 0
    for index in range(total):
        pos = HEADER + index * ROW
        if received[pos:pos + ROW] != expected[pos:pos + ROW]:
            count += 1
            if len(mismatches) < 10:
                offset = next(i for i in range(ROW) if received[pos+i] != expected[pos+i])
                mismatches.append(dict(row=index, offset=offset, field=field(offset)))
    return dict(exercise=expected[:HEADER].hex(), answer_sha256=sha256(received).hexdigest(),
                matched=total - count, total=total, first_mismatches=mismatches)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check.py ANSWER.bin")
    try:
        result = compare(read(Path(__file__).with_name("expected.bin")), read(Path(sys.argv[1])))
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        sys.exit(2)
    print(json.dumps(result, sort_keys=True))
    sys.exit(int(result["matched"] != result["total"]))
