"""Compare STREAM-018 captures as data. The reviewer never executes a submission."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


HERE = Path(__file__).resolve().parent
LIMIT = 1_048_576
REQUEST, RESPONSE = 112, 56
CASES = "STREAM-018/cases/1"
ANSWERS = "STREAM-018/answers/1"
REVIEW = "STREAM-018/review/1"


def require(condition):
    if not condition:
        raise ValueError("invalid STREAM-018 data")


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def reject_number(_):
    raise ValueError("integer required")


def decode(raw):
    require(type(raw) is bytes and len(raw) <= LIMIT)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_float=reject_number, parse_constant=reject_number)
    except RecursionError as exc:
        raise ValueError("excessive nesting") from exc


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == names)


def binary(text):
    require(type(text) is str and len(text) % 2 == 0 and re.fullmatch("[0-9a-f]*", text))
    return bytes.fromhex(text)


def cases(raw):
    doc = decode(raw)
    fields(doc, {"schema", "cases"})
    require(doc["schema"] == CASES and type(doc["cases"]) is list and doc["cases"])
    sizes = {}
    for row in doc["cases"]:
        fields(row, {"id", "bytes"})
        name = row["id"]
        require(type(name) is str and re.fullmatch("[a-z0-9-]{1,48}", name) and name not in sizes)
        sizes[name] = len(binary(row["bytes"]))
    return sizes


def answers(raw, digest, sizes, *, reference):
    doc = decode(raw)
    fields(doc, {"schema", "cases_sha256", "answers"})
    rows = doc["answers"]
    require(doc["schema"] == ANSWERS and doc["cases_sha256"] == digest
            and type(rows) is list and len(rows) == len(sizes))
    result = []
    for row, (name, size) in zip(rows, sizes.items(), strict=True):
        fields(row, {"id", "exit", "bytes"})
        status = row["exit"]
        require(row["id"] == name and type(status) is int and status in (0, 1))
        data = binary(row["bytes"])
        require(len(data) % RESPONSE == 0)
        if reference:
            count, tail = divmod(size, REQUEST)
            require(len(data) == count*RESPONSE and status == int(bool(tail)))
        result.append((status, data))
    return result


def verify(cases_raw, expected_raw, submission_raw):
    """Compare three UTF-8 byte strings. Step numbers start at one, exit-only is zero."""
    sizes = cases(cases_raw)
    digest = sha256(cases_raw).hexdigest()
    expected = answers(expected_raw, digest, sizes, reference=True)
    submitted = answers(submission_raw, digest, sizes, reference=False)
    first = {}
    for name, (status, data), (wanted, original) in zip(sizes, submitted, expected, strict=True):
        for offset in range(0, max(len(data), len(original)), RESPONSE):
            if data[offset:offset+RESPONSE] != original[offset:offset+RESPONSE]:
                first[name] = 1 + offset//RESPONSE
                break
        else:
            if status != wanted:
                first[name] = 0
    return dict(matched=len(sizes)-len(first), total=len(sizes), failed=list(first),
                first_difference=first, independent_implementation_established=False,
                release_approved=False)


def read(path):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_NOFOLLOW", 0)), "rb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
        data = stream.read(LIMIT+1)
    require(len(data) <= LIMIT)
    return data


def compare(path):
    info = decode(read(HERE/"review.json"))
    fields(info, {"schema", "revision", "inputs_sha256", "cases_sha256",
                  "expected_sha256", "total"})
    require(info["schema"] == REVIEW and type(info["total"]) is int
            and len(binary(info["revision"])) == 20 and len(binary(info["inputs_sha256"])) == 32)
    inputs, expected = read(HERE/"cases.json"), read(HERE/"expected.json")
    require(info["cases_sha256"] == sha256(inputs).hexdigest()
            and info["expected_sha256"] == sha256(expected).hexdigest())
    report = verify(inputs, expected, read(path))
    require(info["total"] == report["total"])
    return report


def main(argv):
    if len(argv) != 2:
        print("usage: check18.py ANSWERS.json", file=sys.stderr)
        return 2
    try:
        report = compare(argv[1])
    except (OSError, ValueError):
        print("Invalid STREAM-018 submission or review files.", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return int(bool(report["failed"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
