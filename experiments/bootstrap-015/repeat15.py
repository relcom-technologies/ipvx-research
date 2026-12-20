"""Recheck retained public bytes. Repeat in isolation with new keys and sessions."""
import hashlib
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify15 import verify, encode, require
from run15 import run


def repeat(binary):
    keys, sessions, ids = set(), set(), set()

    def check(root):
        return verify(root, keys=keys, sessions=sessions, ids=ids)

    original = check(HERE/"evidence")
    reference = encode(original)
    require(reference == (HERE/"review.json").read_bytes(), "changed first report")
    # Keep unsuccessful public collections for diagnosis. The driver's
    # temporary private issuer directory has a separate, shorter lifetime.
    home = Path(tempfile.mkdtemp()).resolve()
    root = home/"repeat"
    try:
        run(root, binary)
        second = check(root)
        require(len(keys) == 48 and len(sessions) == 48 and len(ids) == 1848,
                "repeat identity coverage")
        for field in ("sha256", "profiles"):
            x, y = original[field], second[field]
            if field == "sha256":
                require(x.keys() == y.keys(), "repeat filenames")
                x, y = x.values(), y.values()
            require(len(set(x).union(y)) == len(x)+len(y), "repeated deployment")
        for first, later in zip(original["paths"], second["paths"], strict=True):
            for field in ("source", "relay", "mode", "observations", "emitted_octets",
                          "received_octets", "provider_octets", "relay_octets",
                          "unserved_octets", "queries"):
                require(first[field] == later[field], "repeat coverage")
    except Exception:
        print("Review incomplete local trial in", home, file=sys.stderr)
        raise
    for name in second["sha256"]:
        (root/name).unlink()
    root.rmdir()
    home.rmdir()
    return dict(reference_sha256=hashlib.sha256(reference).hexdigest(),
                distinct_keys=len(keys), distinct_sessions=len(sessions),
                distinct_payload_ids=len(ids), repeated_invariants=True,
                retained_repeat_frames=False, repeat=second)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: repeat15.py ABS_GO_QUERY_READER")
    sys.stdout.buffer.write(encode(repeat(Path(sys.argv[1]))))
