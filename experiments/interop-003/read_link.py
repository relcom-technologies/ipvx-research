"""Reference answers using only INTEROP-003 input and the public codecs."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"interop-001"),str(HERE.parent/"compact-001"),str(HERE.parents[1])]
from kit import load, encode
from compact import Context
from bcp.wire import decode_ethernet, digest, signing_inputs, Reject
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature


def validate(case, raw, profile):
    _,_,frame = decode_ethernet(raw,profile)
    f = frame.fields
    signed = signing_inputs(frame)
    if f["immutable_hash"]!=digest(f["immutable"]) or f["payload_hash"]!=digest(f["ciphertext"]):
        raise ValueError("integrity")
    for key,label,signature in (("source_key","source","source_signature"),("hop_key","hop","signature")):
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(case[key])).verify(f[signature],signed[label])
    return frame


def answer(case,profile):
    try:
        seed, wire = (bytes.fromhex(case[k]) for k in ("seed","wire"))
        first = validate(case,seed,profile)
        if not case["cached"] or not 0 <= case["age_ms"] < 300000 or seed[:14]!=wire[:14]:
            raise ValueError("port state")
        restored = wire[:14]+Context.from_frame(first).expand(wire[14:])
        current = validate(case,restored,profile)
        if current.fields["sequence"] <= max(first.fields["sequence"],case["floor"]):
            raise ValueError("replay")
        return dict(id=case["id"],code="VERIFIED",frame_sha256=digest(restored).hex())
    except (Reject,InvalidSignature,ValueError):
        return dict(id=case["id"],code="REJECT",frame_sha256="")


def run(path):
    request = load(path)
    profile = bytes.fromhex(request["profile"])
    return dict(request_sha256=sha256(path.read_bytes()).hexdigest(),
                answers=[answer(case,profile) for case in request["cases"]])


if __name__ == "__main__":
    result = run(Path(sys.argv[1]))
    with Path(sys.argv[2]).open("xb") as f:
        f.write(encode(result))
