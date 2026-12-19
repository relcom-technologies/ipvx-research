"""Reconstruct the signed BOOTSTRAP-008 messages from local pins and enrollment."""
from hashlib import sha256
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "bootstrap-007"))
import audit7
from bootstrap import BODY, DOMAIN, Pins, require, validate


def _name_root(pins):
    leaves = {label: audit7.RECORD.pack(1, audit7.EPOCH, audit7.EPOCH + 300,
                                        n.to_bytes(32, "big"), audit7.owner(n), 1)
              for n, label in audit7.LABELS.items()}
    root, _ = audit7.prove(leaves, audit7.LABELS[1], profile=pins.profile,
                           namespace=pins.namespace)
    return root


def messages(local: bytes, enrollment: bytes, source: int | None) -> tuple[bytes, bytes | None]:
    """Derive height one alone until a withdrawal direction is selected."""
    pins = audit7.provision.parse(local)
    require(source is None or (type(source) is int and source in (1, 2)), "source")
    require(type(enrollment) is bytes and len(enrollment) == 1176, "enrollment length")
    # Each IXE2 pair occupies the 64 bytes immediately before its signature.
    pairs = b"".join(enrollment[end-128:end-64] for end in range(294, len(enrollment)+1, 294))
    roster = b"".join(pins.witnesses) + pairs
    try:
        rows, _ = audit7.enroll(pins, roster, enrollment)
    except InvalidSignature as exc:
        raise ValueError("enrollment signature") from exc

    root = _name_root(pins)

    def statement(height, timestamp, prior, withdrawn):
        state = audit7.commitment(audit7.registry(rows, withdrawn))
        return DOMAIN + BODY.pack(b"IXB1", pins.profile, height, timestamp, prior,
                                  state, pins.namespace, root)

    initial = statement(1, audit7.EPOCH, pins.start, None)
    if source is None:
        return initial, None
    final = statement(2, audit7.EPOCH + 4, sha256(initial).digest(), [source, 3-source])
    return initial, final


def verify_initial(local: bytes, message: bytes, votes: bytes) -> None:
    """Verify every initial vote. The caller derives the message with messages()."""
    pins = audit7.provision.parse(local)
    require(type(message) is bytes and len(message) == len(DOMAIN) + BODY.size
            and message.startswith(DOMAIN), "initial message")
    require(type(votes) is bytes and len(votes) in (3*65, 4*65), "initial votes")
    signatures = {}
    for pos in range(0, len(votes), 65):
        slot = votes[pos]
        require(slot in audit7.PEERS and slot not in signatures, "witness slot")
        signatures[slot] = votes[pos+1:pos+65]
    mask = sum(1 << (slot-1) for slot in signatures)
    record = (message[len(DOMAIN):] + bytes([mask])
              + b"".join(signatures[slot] for slot in sorted(signatures)))
    head = validate(Pins(pins.profile, 0, pins.start, pins.witnesses), record)
    require(head.height == 1 and head.timestamp == audit7.EPOCH
            and head.predecessor == pins.start and head.registry == pins.namespace
            and head.root == _name_root(pins), "initial checkpoint")
