"""Reconstruct the BOOTSTRAP-012 timeline from public signed updates."""
from pathlib import Path
from struct import Struct
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-007"))
from audit7 import (provision, enroll, EPOCH, LABELS, RECORD, owner, prove, snapshot, registry,
                    permissions, ether, commitment)
from bootstrap import BODY, Pins, require, validate


HEADER = Struct(">4sBBH")
MASKS = (15, 14, 13, 11, 7, 14, 13, 11)


def _binary(text, size):
    require(type(text) is str and len(text) == 2*size, "field size")
    raw = bytes.fromhex(text)
    require(text == raw.hex(), "hex encoding")
    return raw


def chain(doc, source, keys):
    """Verify one deployment and add its public keys only after all checks pass."""
    require(type(source) is int and source in (1, 2), "withdrawn source")
    require(type(doc) is dict and doc.keys() == {"local", "enrollment", "updates"}, "chain fields")
    updates = doc["updates"]
    require(type(updates) is list and len(updates) == len(MASKS), "eight heights")
    p = provision.parse(_binary(doc["local"], 312))
    raw = _binary(doc["enrollment"], 1176)
    pairs = b"".join(raw[i-128:i-64] for i in range(294, 1177, 294))
    roster = b"".join(p.witnesses)+pairs
    try:
        rows, _ = enroll(p, roster, raw)
    except InvalidSignature:
        raise ValueError("enrollment signature") from None
    public = {roster[i:i+32] for i in range(0, len(roster), 32)}
    require(public.isdisjoint(keys), "shared public keys")
    leaves = {label: RECORD.pack(1, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for n, label in LABELS.items()}
    proofs = {}
    for label in leaves:
        root, proofs[label] = prove(leaves, label, profile=p.profile, namespace=p.namespace)
    support = pairs+b"".join(proofs.values())

    # The IXU2 selector is outside the certificate. Determine the actual
    # permission from the signed registry commitment before checking either copy.
    states = {0: registry(rows), source: registry(rows, [source, 3-source])}
    by_digest = {commitment(state): selector for selector, state in states.items()}
    trust = Pins(p.profile, 0, p.start, p.witnesses)
    heads, frames, times, selectors = {}, {}, {}, {}
    prior = p.start
    start = len(ether(3))+HEADER.size
    for h, (entries, mask) in enumerate(zip(updates, MASKS), 1):
        require(type(entries) is list and len(entries) == 2, "relay updates")
        size = BODY.size+1+64*mask.bit_count()
        frame_size = start+size+len(support)
        left, right = (_binary(entry, frame_size) for entry in entries)
        cert = left[start:start+size]
        head = validate(trust, cert)
        require(cert[BODY.size] == mask and head.height == h and head.predecessor == prior
                and head.registry == p.namespace and head.root == root, "signed history")
        require(head.state in by_digest, "registry commitment")
        selector = by_digest[head.state]
        state = states[selector]
        times[h] = (head.timestamp-EPOCH)*1000
        selectors[h] = selector
        require(0 <= times[h] <= 20000, "issuance time")
        permissions(head, state, p, proofs, state["withdrawn"])
        heads[h] = snapshot(head, state, profile=p.profile, namespace=p.namespace)
        for relay, frame in ((3, left), (4, right)):
            prefix = ether(relay)+HEADER.pack(b"IXU2", relay, selector, size)
            require(frame == prefix+cert+support, "addressed update")
            frames[h, relay] = frame
        prior = head.identity

    gaps = sorted(times[h]-times[h-1] for h in range(3, 9))
    require(times[1] == 0 and times[2] == 3000
            and gaps == [1000, 2000, 2000, 3000, 4000, 5000], "issuance intervals")
    require(selectors[2] == 0 and selectors[7] == source
            and list(selectors.values()) == sorted(selectors.values()), "withdrawal sequence")
    keys.update(public)
    return heads, frames, times, selectors
