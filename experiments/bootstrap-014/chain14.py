"""Verify exactly the three public checkpoints used in the notice trial."""
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-012"))
from chain12 import HEADER, _binary
from audit7 import (EPOCH, LABELS, RECORD, commitment, enroll, ether, owner, permissions,
                    prove, provision, registry, snapshot)
from bootstrap import BODY, Pins, require, validate


def chain(doc, source, keys):
    """Rebuild the signed states and both IXU2 copies before publishing any result."""
    require(type(source) is int and source in (1, 2), "withdrawn source")
    require(type(doc) is dict and doc.keys() == {"local", "enrollment", "updates"}, "chain fields")
    updates = doc["updates"]
    require(type(updates) is list and len(updates) == 3, "three heights")
    pins = provision.parse(_binary(doc["local"], 312))
    enrollment = _binary(doc["enrollment"], 1176)
    pairs = b"".join(enrollment[end-128:end-64] for end in range(294, 1177, 294))
    roster = b"".join(pins.witnesses)+pairs
    try:
        rows, _ = enroll(pins, roster, enrollment)
    except InvalidSignature:
        raise ValueError("enrollment signature") from None
    public = {roster[i:i+32] for i in range(0, len(roster), 32)}
    require(public.isdisjoint(keys), "shared public keys")

    leaves = {label: RECORD.pack(1, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for n, label in LABELS.items()}
    proofs = {}
    for label in leaves:
        root, proofs[label] = prove(leaves, label, profile=pins.profile, namespace=pins.namespace)
    support = pairs+b"".join(proofs.values())
    trust = Pins(pins.profile, 0, pins.start, pins.witnesses)
    prior = pins.start
    start = len(ether(3))+HEADER.size
    heads, frames, times, selectors = {}, {}, {}, {}
    schedule = ((0, 15, 0), (3, 14, 0), (4, 13, source))
    for h, (at, mask, selector) in enumerate(schedule, 1):
        copies = updates[h-1]
        require(type(copies) is list and len(copies) == 2, "relay updates")
        size = BODY.size+1+64*mask.bit_count()
        left, right = (_binary(raw, start+size+len(support)) for raw in copies)
        cert = left[start:start+size]
        head = validate(trust, cert)
        require(cert[BODY.size] == mask and head.height == h and head.timestamp == EPOCH+at
                and head.predecessor == prior and head.registry == pins.namespace
                and head.root == root, "signed history")
        # Only the signed commitment establishes the state. The outer selector
        # must agree on both links, even when both copies claim the same change.
        withdrawn = [source, 3-source] if selector else None
        state = registry(rows, withdrawn)
        require(head.state == commitment(state), "registry commitment")
        permissions(head, state, pins, proofs, withdrawn)
        for relay, frame in ((3, left), (4, right)):
            prefix = ether(relay)+HEADER.pack(b"IXU2", relay, selector, size)
            require(frame == prefix+cert+support, "addressed update")
            frames[h, relay] = frame
        heads[h] = snapshot(head, state, profile=pins.profile, namespace=pins.namespace)
        times[h] = (head.timestamp-EPOCH)*1000
        selectors[h] = selector
        prior = head.identity

    keys.update(public)
    return heads, frames, times, selectors
