"""Compare ordered handover histories offline. Never execute submitted code."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"interop-001"))
from kit import compare, load

DIGEST = "2aff4c155703a4716409352bc1abfdb344a4ac4aeaa6ef07fe01c82816cca1df"
ANSWERS = "bb6a5360ce9c0797d6e3c9f2fc8098ea498e4948b2c7e67d23d3a30aef150650"


def grade(report):
    return grade_histories(report, HERE, DIGEST, ANSWERS)


def grade_histories(report, directory, request_sha, answer_sha):
    files = (directory/"cases.json", directory/"oracle.json")
    request, oracle = map(load, files)
    if tuple(sha256(path.read_bytes()).hexdigest() for path in files) != (request_sha, answer_sha):
        raise ValueError("input or comparator changed")
    result = compare(request, oracle["answers"], report)
    # A history only passes when every observation, including the empty
    # identities, matches. Report the first divergent step for debugging.
    result["first_difference"] = {}
    for row, expected in zip(report["answers"], oracle["answers"], strict=True):
        if set(row) != {"id", "steps"} or type(row["steps"]) is not list:
            raise ValueError("answer shape")
        if len(row["steps"]) != len(expected["steps"]):
            raise ValueError("step count")
        for index, (actual, wanted) in enumerate(zip(row["steps"], expected["steps"], strict=True), 1):
            if type(actual) is not dict or set(actual) != {"code", "head"} or any(
                    type(v) is not str for v in actual.values()):
                raise ValueError("step fields")
            if actual != wanted:
                result["first_difference"].setdefault(str(row["id"]), index)
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_port.py ANSWER_JSON")
    try:
        result = grade(load(Path(sys.argv[1])))
        print(json.dumps(result, indent=2))
        sys.exit(int(bool(result["failed"])))
    except (ValueError, TypeError, KeyError, OSError, RecursionError) as err:
        sys.exit("invalid input: "+type(err).__name__)
