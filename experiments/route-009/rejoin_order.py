"""Check simultaneous events against the saved assignment-only prediction."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
PREDICTOR = "54d0b37b6676a1a339d2ab1c395b28fc08a551bd557fb61c893b95833fafe48f"
PREDICTION = "0f35408e21c650ef211dff883e5c9db4725442b10eac76b9357fda503655538c"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def predict(folder):
    # Only the local, pinned predictor is executed. Provide the task files
    # as data. Use a separate interpreter without project imports.
    tool = HERE/"rejoin_predict.py"
    require(sha256(tool.read_bytes()).hexdigest() == PREDICTOR, "original predictor changed")
    raw = subprocess.check_output([sys.executable, "-ISB", tool, folder], timeout=30)
    require(sha256(raw).hexdigest() == PREDICTION, "original prediction changed")
    expected = json.loads(raw)
    require(len(expected) == 48 and sum(map(len, expected.values())) == 14184, "case inventory")
    return expected


def compare(task, mixed, singles):
    # For project captures that have already passed rejoin_series.py.
    expected = predict(task)
    count = 0
    for name, schedule in expected.items():
        filenames = ([mixed/(str(i)+"-"+name) for i in range(3)] +
                     [singles/kind/name for kind in ("wasm", "js", "go")])
        for filename in filenames:
            with filename.open("rb") as f:
                raw = f.read((1 << 20)+1)
            require(len(raw) <= 1 << 20, "oversized recording")
            frames = json.loads(raw)["frames"]
            observed = [[tx, rx, a, b, int(frame[40:42], 16)] for tx, rx, a, b, frame in frames]
            require(observed == schedule, "different order in "+filename.name)
            count += len(observed)
    require(count == 85104, "incomplete comparison")
    print("verified assignment order", len(expected), count, PREDICTION)


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage: rejoin_order.py TASK MIXED SINGLES")
    compare(*map(Path, sys.argv[1:]))
