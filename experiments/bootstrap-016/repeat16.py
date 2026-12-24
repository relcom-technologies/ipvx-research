"""Replay the preserved observations, then start with entirely new keys."""
from hashlib import sha256
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify16 import identities, verify, encode, require
from run16 import run


def repeat(fourth, query):
    seen = identities()
    first = verify(HERE/"evidence", fourth, seen)
    original = encode(first)
    require(original == (HERE/"review.json").read_bytes(), "changed review")
    home = Path(tempfile.mkdtemp()).resolve()
    root = home/"trial"
    try:
        run(root, fourth, query)
        second = verify(root, fourth, seen)
        for key in ("trials", "totals"):
            require(first[key] == second[key], "changed outcomes")
        sizes = {k: len(v) for k, v in seen.items()}
        require(sizes == dict(profiles=4, keys=72, sessions=48, packets=24, streams=24, nonces=72),
                "identity coverage")
        require(first["sha256"].keys() == second["sha256"].keys() and
                set(first["sha256"].values()).isdisjoint(second["sha256"].values()), "repeat files")
    except BaseException:
        print("Review incomplete local trial in", home, file=sys.stderr)
        raise
    for name in second["sha256"]:
        (root/name).unlink()
    root.rmdir()
    home.rmdir()
    return dict(reference_sha256=sha256(original).hexdigest(), distinct=sizes, repeat=second,
                retained_repeat_frames=False, repeated_invariants=True)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: repeat16.py ABS_FOURTH_READER ABS_QUERY_READER")
    sys.stdout.buffer.write(encode(repeat(*map(Path, sys.argv[1:]))))
