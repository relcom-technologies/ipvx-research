"""Bounded link records for a fixed four-slot laboratory profile only."""
from pathlib import Path
import secrets
from struct import Struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"stack-001"), str(HERE.parent/"stack-002")]
from network import (A, B, PEERS, PROFILE, REGISTRY, LABELS, digest, registry, snapshot, resolve)
from bootstrap import BODY, require
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

AUTHORITY = 5
ETHER = b"\x88\xb5"
DOMAIN = b"IPvX/BOOTSTRAP-002/enroll\0"
QUESTION = Struct(">4sB32s32s")
UPDATE = Struct(">4sBBH")
WITHDRAW = (None, [A,B], [B,A])
PROOF = 150


def mac(slot):
    require(type(slot) is int and slot in (*PEERS, AUTHORITY), "slot")
    return b"\x02\x01\x00\x00\x00"+bytes([slot])


def wrap(n, data, *, reply=False):
    require(n in PEERS and type(data) is bytes and 46 <= len(data) <= 1500, "frame size")
    pair = mac(AUTHORITY)+mac(n) if reply else mac(n)+mac(AUTHORITY)
    return pair+ETHER+data


def unwrap(n, raw, *, reply=False):
    require(type(raw) is bytes and 60 <= len(raw) <= 1514 and
            raw == wrap(n, raw[14:], reply=reply), "port or frame")
    return raw[14:]


def challenge(n, *, profile=PROFILE):
    return wrap(n, QUESTION.pack(b"IXQ2", n, profile, secrets.token_bytes(32)))


def question(n, raw, *, expected_profile=PROFILE):
    data = unwrap(n, raw)
    require(len(data) == QUESTION.size, "challenge length")
    magic, slot, profile, nonce = QUESTION.unpack(data)
    require((magic, slot, profile) == (b"IXQ2", n, expected_profile) and any(nonce), "challenge")
    return data


def keys(registration):
    require(len(registration) == 2, "key pair")
    a,b = map(bytes.fromhex, registration)
    require(len(a) == len(b) == 32 and a != b and any(a) and any(b), "keys")
    return a+b


def respond(n, request, registration, signing_key, *, expected_profile=PROFILE):
    data = b"IXE2"+question(n, request, expected_profile=expected_profile)[4:]+keys(registration)
    return wrap(n, data+signing_key.sign(DOMAIN+data), reply=True)


def registration(n, request, pin, raw, *, expected_profile=PROFILE):
    body = unwrap(n, raw, reply=True)
    require(len(body) == QUESTION.size+128 and
            body[:QUESTION.size] == b"IXE2"+question(n, request, expected_profile=expected_profile)[4:],
            "enrollment challenge")
    public = body[QUESTION.size:-64]
    require(digest(public) == pin, "unapproved device")
    result = [public[:32].hex(), public[32:].hex()]
    keys(result)
    Ed25519PublicKey.from_public_bytes(public[:32]).verify(body[-64:], DOMAIN+body[:-64])
    return result


class Invitation:
    """One operator-approved device, one port, one reply including errors."""
    def __init__(self, n, pin, *, profile=PROFILE):
        require(type(pin) is bytes and len(pin) == 32 and any(pin), "device pin")
        self.profile = profile
        self.n, self.pin, self.request = n, pin, challenge(n, profile=profile)

    def consume(self, raw):
        request, self.request = self.request, None
        require(request is not None, "spent invitation")
        return registration(self.n, request, self.pin, raw, expected_profile=self.profile)


def encode(n, bundle):
    state = bundle["registry"]
    rows = state["registrations"]
    revoked = state["withdrawn"]
    require(len(rows) == 4 and state == registry(rows, revoked), "fixed topology")
    statement = bytes.fromhex(bundle["record"])
    proofs = [bytes.fromhex(bundle["proofs"][label.decode()]) for label in LABELS.values()]
    require(all(len(proof) == PROOF for proof in proofs), "two-leaf fixture")
    return wrap(n, UPDATE.pack(b"IXU2", n, WITHDRAW.index(revoked), len(statement))+
                statement+b"".join(map(keys, rows))+b"".join(proofs))


def accept(port, n, raw, *, now, trusted, namespace=REGISTRY):
    """Advance the signed head before validating its accompanying state.

    A valid newer head with missing or malformed support data must disable
    use of the older installed view. The actor gates all traffic on that head.
    """
    data = unwrap(n, raw)
    magic, slot, revoked, size = UPDATE.unpack_from(data)
    require((magic, slot) == (b"IXU2", n) and size in (BODY.size+193, BODY.size+257),
            "checkpoint envelope")
    end = UPDATE.size+size
    statement = data[UPDATE.size:end]
    require(len(statement) == size, "short statement")
    head = port.receive(statement, now=now, trusted=trusted)
    require(revoked < len(WITHDRAW) and len(data) == end+256+2*PROOF, "support length")
    pairs = data[end:end+256]
    rows = [[pairs[i:i+32].hex(), pairs[i+32:i+64].hex()] for i in range(0, 256, 64)]
    for row in rows:
        keys(row)
    state = registry(rows, WITHDRAW[revoked])
    latest = snapshot(head, state, profile=port.pins.profile, namespace=namespace)
    proofs = {}
    for i, (nft, label) in enumerate(LABELS.items()):
        offset = end+256+PROOF*i
        name = label.decode()
        proofs[name] = data[offset:offset+PROOF].hex()
        require(resolve(head, latest, name, proofs[name], now) == nft, "wrong target")
    return dict(registry=state, record=statement.hex(), proofs=proofs)
