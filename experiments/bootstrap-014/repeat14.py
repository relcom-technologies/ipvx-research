"""Repeat the real clock trial. Require invariant outcomes, allow timing variation."""
import hashlib
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify14 import verify, encode, require
from run14 import run


def repeat(binary, *, compact=False):
    keys, sessions, ids = set(), set(), set()

    def check(root):
        return verify(root, binary, keys=keys, sessions=sessions, ids=ids, compact=compact)

    original = check(HERE/("compact" if compact else "evidence"))
    reference = encode(original)
    report = HERE/("compact-review.json" if compact else "review.json")
    require(reference == report.read_bytes(), "changed first report")
    with tempfile.TemporaryDirectory() as home:
        root = Path(home).resolve()/"repeat"
        run(root, compact=compact)
        second = check(root)
    require(len(keys) == 48 and len(sessions) == 32 and len(ids) == 1232, "repeat identity coverage")
    for field in ("sha256", "profiles"):
        x, y = original[field], second[field]
        if field == "sha256":
            require(x.keys() == y.keys(), "repeat filenames")
            x, y = x.values(), y.values()
        require(len(set(x).union(y)) == len(x)+len(y), "repeated deployment")
    for first, later in zip(original["paths"], second["paths"], strict=True):
        for field in ("source", "relay", "mode", "observations", "control_octets"):
            require(first[field] == later[field], "repeat coverage")
    return dict(reference_sha256=hashlib.sha256(reference).hexdigest(),
                distinct_keys=len(keys), distinct_sessions=len(sessions),
                distinct_payload_ids=len(ids), repeated_invariants=True,
                retained_repeat_frames=False, repeat=second)


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[2:] not in ([], ["--compact"]):
        sys.exit("usage: repeat14.py ABS_GO_BINARY [--compact]")
    sys.stdout.buffer.write(encode(repeat(Path(sys.argv[1]), compact=len(sys.argv) == 3)))
