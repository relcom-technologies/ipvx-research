"""Compare offline BOOTSTRAP-002 transcripts without loading a vendor implementation."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"interop-001"))
from kit import compare, encode, load


def grade(reply):
    request = load(HERE/"cases.json")
    oracle = load(HERE/"oracle.json")
    sha = sha256(encode(request)).hexdigest()
    if sha != oracle["request_sha256"] or sha != sha256((HERE/"cases.json").read_bytes()).hexdigest():
        raise ValueError("unmatched corpus")
    return compare(request, oracle["answers"], reply)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_boot.py ANSWER_JSON")
    try:
        result = grade(load(Path(sys.argv[1])))
        print(json.dumps(result, indent=2))
        sys.exit(int(bool(result["failed"])))
    except (OSError, ValueError, RecursionError, KeyError) as error:
        sys.exit("invalid input: "+type(error).__name__)
