"""Compare the additional public port histories without executing candidate code."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"interop-004"))
from check_port import grade_histories, load

REQUEST = "91c26b044d7c6f746105947fa96cd418b9064765e242cba2b79b4f85e657d91e"
EXPECTED = "477c7cb8ff865f1226a2a590bae6144f3a3d350f17ba7c8f15a27889cd25214e"


def check(report):
    return grade_histories(report, HERE, REQUEST, EXPECTED)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_manual.py EXTRA_ANSWER_JSON")
    try:
        result = check(load(Path(sys.argv[1])))
        print(json.dumps(result, indent=2))
        sys.exit(int(bool(result["failed"])))
    except (ValueError, KeyError, TypeError, OSError, RecursionError) as err:
        sys.exit("invalid input: "+type(err).__name__)
