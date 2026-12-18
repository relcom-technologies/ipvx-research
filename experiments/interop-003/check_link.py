"""Compare public link answers without loading an external implementation."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"interop-001"))
from kit import compare, load

DIGEST = "e2a1b0d1e7f9e510f37dd9907d121def9a96201137634cac571c3ddb3a0f70d9"


def grade(report):
    if sha256((HERE/"cases.json").read_bytes()).hexdigest() != DIGEST:
        raise ValueError("different request")
    request, oracle = load(HERE/"cases.json"), load(HERE/"oracle.json")
    if oracle["request_sha256"] != DIGEST or len(request["cases"]) != len(oracle["answers"]) or len(oracle["answers"])!=96:
        raise ValueError("comparator")
    return compare(request,oracle["answers"],report)


if __name__ == "__main__":
    if len(sys.argv)!=2:
        sys.exit("usage: check_link.py ANSWER_JSON")
    try:
        result = grade(load(Path(sys.argv[1])))
        print(json.dumps(result,indent=2))
        sys.exit(int(bool(result["failed"])))
    except (ValueError,TypeError,KeyError,OSError,RecursionError) as err:
        sys.exit("invalid input: "+type(err).__name__)
