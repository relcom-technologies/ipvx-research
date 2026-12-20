"""Generate one deliberately inconsistent, disposable test-only registry.

This is a negative fixture for readers. It does not involve the real
witness program or any key previously issued to a device or witness.
Only the public local pins and three signed update frames are retained.
"""
from pathlib import Path
import secrets
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-009"))
from relay9 import devices, provision, digest, enroll
from relay9 import encode, _initial, _rows, registry, DOMAIN, messages
from link_record import challenge


def fixture():
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    actors, pairs = devices()
    local = (b"IXP3"+secrets.token_bytes(52)+b"".join(k.public_key().public_bytes_raw() for k in keys)
             +b"".join(digest(pairs[i:i+64]) for i in range(0, 256, 64)))
    p = provision.parse(local)
    questions = b"".join(challenge(n, profile=p.profile) for n in range(1, 5))
    enrollment = enroll(actors, local, questions)
    initial, _ = messages(local, enrollment, None)
    votes = b"".join(bytes([n])+key.sign(initial) for n, key in enumerate(keys, 1))
    rows = _rows(actors)
    _, bundle = _initial(local, p, rows, enrollment, votes)
    result = local+encode(3, bundle)
    for source in (1, 2):
        second = messages(local, enrollment, source)[1]
        record = second[len(DOMAIN):]+b"\x07"+b"".join(key.sign(second) for key in keys[:3])
        result += encode(3, dict(bundle, record=record.hex(), registry=registry(rows, [source, 3-source])))
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: fixture10.py NEW_PUBLIC_FIXTURE")
    with Path(sys.argv[1]).open("xb") as f:
        f.write(fixture())
