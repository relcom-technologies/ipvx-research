"""A preapproved change of both relay keys at H4 in the four-device lab.

The operator supplies the successor pin before the trial. A transcript
contains a public copy of the pin for replay, never a new trust source.
The prior three heights keep their BOOTSTRAP-014 encoding and commitment.
"""
from dataclasses import replace
from pathlib import Path
from secrets import token_bytes
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/name) for name in ("bootstrap-009", "bootstrap-013")]
from relay9 import devices, enroll
from ledger13 import _proofs
from audit7 import EPOCH, commitment, ether, provision, registry, snapshot
from bootstrap import BODY, DOMAIN, Pins, digest, require, validate
from link_record import UPDATE, challenge
from bcp.state import Snapshot
from bcp.wire import Checkpoint


def _public(pair):
    return b"".join(k.public_key().public_bytes_raw() for k in pair)


def _state(pairs, source, rotated=False):
    rows = [[p[:32].hex(), p[32:].hex()] for p in pairs]
    state = registry(rows, [source, 3-source] if source else None)
    if rotated:
        epochs = [1]*4
        epochs[source+1] = 2  # The affected relay is source+2, slots start at one.
        state.update(schema="BOOTSTRAP-016", epochs=epochs)
    return state


def _issue(source, actors, witnesses, replacement):
    pairs = [_public(actors[slot]) for slot in (1, 2, 3, 4)]
    relay = source+2
    new = _public(replacement)
    local = b"IXP3"+token_bytes(52)+_public(witnesses)+b"".join(map(digest, pairs))
    pins = provision.parse(local)
    questions = b"".join(challenge(n, profile=pins.profile) for n in (1, 2, 3, 4))
    enrollment = enroll(actors, local, questions)
    root, proofs = _proofs(pins)
    history = []
    prior = pins.start
    schedule = ((0, 15, 0), (3, 14, 0), (4, 13, source), (5, 11, source))
    for height, (elapsed, mask, selector) in enumerate(schedule, 1):
        if height == 4:
            pairs[relay-1] = new
        state = _state(pairs, selector, rotated=height == 4)
        body = BODY.pack(b"IXB1", pins.profile, height, EPOCH+elapsed, prior,
                         commitment(state), pins.namespace, root)
        message = DOMAIN+body
        cert = body+bytes([mask])+b"".join(
            signer.sign(message) for i, signer in enumerate(witnesses) if mask & (1 << i))
        support = cert+b"".join(pairs)+proofs
        slots = (relay,) if height == 4 else (3, 4)
        history.append([(ether(n)+UPDATE.pack(b"IXU2", n, selector, len(cert))+support).hex()
                        for n in slots])
        prior = digest(message)
    return dict(local=local.hex(), enrollment=enrollment.hex(), updates=history[:3],
                pin=digest(new).hex(), fourth=history[3][0])


def make(source: int) -> tuple[dict, dict, tuple]:
    """Generate an offline fixture. Only the first return value is public."""
    require(type(source) is int and source in (1, 2), "withdrawn direction")
    actors, _ = devices()
    witnesses = tuple(Ed25519PrivateKey.generate() for _ in range(4))
    replacement = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
    return _issue(source, actors, witnesses, replacement), actors, replacement


def _decode(raw, relay, pins, height, mask, root, proofs):
    header = ether(relay)+UPDATE.pack(b"IXU2", relay, relay-2, 361)
    require(type(raw) is bytes and len(raw) == 939 and raw.startswith(header), "update envelope")
    cert = raw[22:383]
    require(cert[BODY.size] == mask, "witness subset")
    head = validate(Pins(pins.profile, 0, pins.start, pins.witnesses), cert)
    require(head.height == height and head.timestamp == EPOCH+height+1
            and head.registry == pins.namespace, "rotation checkpoint")
    require(head.root == root and raw[639:] == proofs, "name evidence")
    pairs = tuple(raw[i:i+64] for i in range(383, 639, 64))
    require(head.state == commitment(_state(pairs, relay-2, rotated=height == 4)),
            "registry commitment")
    return head, pairs


def verify_fourth(local: bytes, relay: int, pin: bytes, previous: bytes, raw: bytes) -> Snapshot:
    """Check a full H4 against the local policy and the already installed H3.

    The caller checks H1 through H3 continuity and owns the durable frontier,
    time check and any decision to install this snapshot or release a packet.
    """
    require(type(relay) is int and relay in (3, 4), "relay slot")
    require(type(pin) is bytes and len(pin) == 32 and any(pin), "successor pin")
    pins = provision.parse(local)
    root, proofs = _proofs(pins)
    third, old = _decode(previous, relay, pins, 3, 13, root, proofs)
    require(tuple(map(digest, old)) == pins.devices, "commissioned roster")
    fourth, new = _decode(raw, relay, pins, 4, 11, root, proofs)
    require(fourth.predecessor == third.identity, "H3 predecessor")
    i = relay-1
    require(new[:i]+new[i+1:] == old[:i]+old[i+1:], "other device changed")
    require(digest(new[i]) == pin, "unapproved replacement")
    keys = pins.witnesses+tuple(key for pair in (*old, new[i]) for key in (pair[:32], pair[32:]))
    require(all(map(any, keys)) and len(set(keys)) == 14, "distinct public keys")

    # The committed topology, endpoints, connections and withdrawal remain
    # identical. Derive H4 from H3 without presenting new state as STACK-001.
    base = snapshot(third, _state(old, relay-2), profile=pins.profile, namespace=pins.namespace)
    nodes = dict(base.nodes)
    nodes[relay] = replace(nodes[relay], epoch=2, signing_key=new[i][:32], encryption_key=new[i][32:])
    edges = {rule: replace(e, source_epoch=nodes[e.source].epoch,
                           destination_epoch=nodes[e.destination].epoch)
             for rule, e in base.edges.items()}
    checkpoint = Checkpoint(fourth.height, fourth.identity, fourth.state, fourth.timestamp)
    return Snapshot(pins.profile, checkpoint, nodes, edges, base.connections)
