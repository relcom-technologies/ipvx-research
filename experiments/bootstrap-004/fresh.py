"""Generate one disposable planned change. Export public records only."""
from pathlib import Path
import secrets
from struct import pack
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("bootstrap-002", "bootstrap-003")]
from local_pins import parse
from link_record import encode
from network import EPOCH, PEERS, digest, issue, registry


def make():
    old, new = [[Ed25519PrivateKey.generate() for _ in PEERS] for _ in range(2)]
    public = lambda k: k.public_key().public_bytes_raw()
    rows = [[public(Ed25519PrivateKey.generate()).hex(), public(X25519PrivateKey.generate()).hex()]
            for _ in PEERS]
    devices = [digest(bytes.fromhex(a+b)) for a,b in rows]
    before, after = [b"".join(map(public, group)) for group in (old, new)]
    local = b"IXP3"+secrets.token_bytes(52)+before+b"".join(devices)
    p = parse(local)
    target = EPOCH+60
    initial, h1 = issue(old, registry(rows), 1, EPOCH, p.start, profile=p.profile, namespace=p.namespace)
    final, h2 = issue(new, registry(rows), 2, target, h1, profile=p.profile, namespace=p.namespace)
    old_hash, new_hash = [digest(b"IPvX/BOOTSTRAP-004/keys\0"+group) for group in (before, after)]
    policy = b"IXP4"+digest(local)+pack(">Q32sQ32s", 1, h1, target, new_hash)
    body = (b"IXR4"+p.profile+p.start+pack(">Q32sII", 1, h1, 0, 1)
            +old_hash+after+pack(">Q", target)+h2)
    proof = (body+b"\x0f"+b"".join(k.sign(b"IPvX/BOOTSTRAP-004/old\0"+body) for k in old)
             +b"\x0e"+b"".join(k.sign(b"IPvX/BOOTSTRAP-004/new\0"+body) for k in new[1:]))
    files = {"local.bin": local, "policy.bin": policy, "certificate.bin": proof}
    for n in PEERS:
        files[f"old-{n}.bin"] = encode(n, initial)
        files[f"next-{n}.bin"] = encode(n, final)
    return files


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: fresh.py NEW_DIRECTORY")
    path = Path(sys.argv[1])
    path.mkdir(mode=0o700)
    for name, raw in make().items():
        with (path/name).open("xb") as f:
            f.write(raw)
