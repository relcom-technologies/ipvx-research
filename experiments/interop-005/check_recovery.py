"""Grade a data-only submission without starting any submitted program."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"interop-001"))
from kit import compare, load

DIGEST = "68cea2a357de6a943b041836b50476c0c3274a41e5fe1e09ccbc263eec9da0d2"
ANSWERS = "217793dda645bde0b328e327e33779eacfe4efe158eedfdad4e919dc74c74691"


def grade(report):
    files = (HERE/"cases.json", HERE/"oracle.json")
    request, oracle = map(load, files)
    if tuple(sha256(path.read_bytes()).hexdigest() for path in files) != (DIGEST, ANSWERS):
        raise ValueError("input or comparator changed")
    result = compare(request, oracle["answers"], report)
    result["first_difference"] = {}
    for row, expected in zip(report["answers"], oracle["answers"], strict=True):
        if set(row) != {"id", "sessions"} or type(row["sessions"]) is not list:
            raise ValueError("history shape")
        for i, (session, reference) in enumerate(zip(row["sessions"], expected["sessions"], strict=True), 1):
            if type(session) is not list:
                raise ValueError("session")
            for j, (step, target) in enumerate(zip(session, reference, strict=True), 1):
                if type(step) is not dict or set(step) != set(target) or any(
                        type(step[k]) is not type(target[k]) for k in target):
                    raise ValueError("wrong fields")
                if step != target:
                    result["first_difference"].setdefault(str(row["id"]), dict(session=i, command=j))
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_recovery.py ANSWER_JSON")
    try:
        result = grade(load(Path(sys.argv[1])))
        print(json.dumps(result, indent=2))
        sys.exit(int(bool(result["failed"])))
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as err:
        sys.exit("invalid input: "+type(err).__name__)
