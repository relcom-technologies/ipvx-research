"""Compare INTEROP-009 sender answers as data only, using the local pinned files."""
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys


HERE = Path(__file__).resolve().parent
REQUEST = "04b230e0c8fec34cca57d2ac6cfdf109f06758570b6ec72760b9a5c9947931fe"
EXPECTED = "31e22f30bb9baf7a2766e0aff275b871ae8c0304742631af932b5138f0d1b5f2"
LIMIT = 1_048_576
TOTAL = 40_961
FILE_DIGEST = "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e"
EVENTS = {"send": {"now"}, "timeout": {"now"}, "finish": {"now"},
          "grant": {"now", "lane", "until"}, "ack": {"now", "lane", "first", "end", "digest"}}


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def reject(_):
    raise ValueError("expected integer")


def load(path, digest=None):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected regular file")
        data = stream.read(LIMIT+1)
    if len(data) > LIMIT or (digest is not None and sha256(data).hexdigest() != digest):
        raise ValueError("size or digest")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=reject, parse_constant=reject)


def cases(doc):
    if (type(doc) is not dict or doc.keys() != {"schema", "total", "sha256", "cases"}
            or type(doc["schema"]) is not int or doc["schema"] != 1
            or type(doc["total"]) is not int or doc["total"] != TOTAL
            or doc["sha256"] != FILE_DIGEST or type(doc["cases"]) is not list
            or len(doc["cases"]) != 50):
        raise ValueError("invalid input envelope")
    for ident, case in enumerate(doc["cases"], 1):
        if (type(case) is not dict or case.keys() != {"id", "events"}
                or type(case["id"]) is not int or case["id"] != ident
                or type(case["events"]) is not list or not 1 <= len(case["events"]) <= 60):
            raise ValueError("invalid history")
        for event in case["events"]:
            if type(event) is not dict or type(event.get("op")) is not str:
                raise ValueError("invalid event")
            fields = EVENTS.get(event["op"])
            if (not fields or event.keys() != fields | {"op"}
                    or any(type(event[k]) is not (str if k == "digest" else int) for k in fields)):
                raise ValueError("invalid event fields")
    return doc["cases"]


def valid(step):
    if (type(step) is not dict or step.keys() != {"code", "lane", "confirmed", "offsets"}
            or step["code"] not in ("SEND", "ACK", "SWITCH", "GRANT", "DONE", "STOP")
            or type(step["lane"]) is not int or step["lane"] not in (0, 1)
            or type(step["confirmed"]) is not int or not 0 <= step["confirmed"] <= TOTAL):
        return False
    offsets = step["offsets"]
    if type(offsets) is not list or len(offsets) > 8 or bool(offsets) != (step["code"] == "SEND"):
        return False
    return (all(type(v) is int and 0 <= v < TOTAL for v in offsets)
            and all(a < b for a, b in zip(offsets, offsets[1:])))


def answers(doc, histories):
    if (type(doc) is not dict or doc.keys() != {"cases_sha256", "answers"}
            or doc["cases_sha256"] != REQUEST or type(doc["answers"]) is not list
            or len(doc["answers"]) != len(histories)):
        raise ValueError("invalid answer envelope")
    for case, row in zip(histories, doc["answers"], strict=True):
        if (type(row) is not dict or row.keys() != {"id", "steps"}
                or type(row["id"]) is not int or row["id"] != case["id"]
                or type(row["steps"]) is not list or len(row["steps"]) != len(case["events"])
                or not all(valid(step) for step in row["steps"])):
            raise ValueError("invalid answer")
    return doc["answers"]


def check(candidate):
    histories = cases(load(HERE/"cases.json", REQUEST))
    expected = answers(load(HERE/"expected.json", EXPECTED), histories)
    actual = answers(candidate, histories)
    first = {}
    for row, ref in zip(actual, expected, strict=True):
        for index, (step, want) in enumerate(zip(row["steps"], ref["steps"], strict=True), 1):
            if step != want:
                first[str(row["id"])] = index
                break
    return dict(total=len(actual), matched=len(actual)-len(first), failed=[int(k) for k in first],
                first_difference=first, independent_implementation_established=False,
                release_approved=False)


def main(argv):
    if len(argv) != 2:
        print("usage: check_sender.py sender-answer.json", file=sys.stderr)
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
