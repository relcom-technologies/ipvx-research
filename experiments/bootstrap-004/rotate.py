"""BOOTSTRAP-004. Verify one offline witness handover for a locally pinned port."""
from dataclasses import dataclass
from pathlib import Path
from struct import Struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("bootstrap-002", "bootstrap-003")]
from local_pins import Local, parse
from link_record import accept, keys
from bootstrap import Head, Pins, digest, fresh, require, validate

POLICY = Struct(">4s32sQ32sQ32s")
BODY = Struct(">4s32s32sQ32sII32s128sQ32s")
DOMAIN = b"IPvX/BOOTSTRAP-004/"
WINDOW = 120


def clock(now, trusted):
    require(trusted is True and type(now) is int and 0 <= now < 2**64, "clock")


def key_hash(group):
    return digest(DOMAIN + b"keys\0" + b"".join(group))


@dataclass(frozen=True)
class Plan:
    local: Local
    initial: bytes
    switch: int
    successor: bytes
    slot: int


def plan(local, policy, slot):
    pins = parse(local)
    require(type(slot) is int and 1 <= slot <= 4, "slot")
    require(type(policy) is bytes and len(policy) == POLICY.size, "policy length")
    magic, config, height, initial, switch, target = POLICY.unpack(policy)
    require(magic == b"IXP4" and config == digest(local) and height == 1
            and any(initial) and any(target) and 0 < switch < 2**64-WINDOW, "policy")
    return Plan(pins, initial, switch, target, slot)


@dataclass(frozen=True)
class View:
    head: Head
    roster: tuple


class _Statement:
    """Supply the IXU2 support verifier with exactly one authenticated head."""
    def __init__(self, p, witnesses):
        self.pins = Pins(p.profile, 0, p.start, witnesses)

    def receive(self, raw, *, now, trusted):
        self.head = validate(self.pins, raw)
        fresh(self.head, now, trusted)
        return self.head


def _view(p, wire, witnesses, now):
    # Reject even correctly signed updates with a different slot, device
    # list, selector, registry commitment, or missing name evidence.
    require(type(wire) is bytes and len(wire) in (939, 1003) and wire[19] == 0, "IXU2")
    statement = _Statement(p.local, witnesses)
    data = accept(statement, p.slot, wire, now=now, trusted=True, namespace=p.local.namespace)
    roster = tuple(keys(row) for row in data["registry"]["registrations"])
    require(tuple(map(digest, roster)) == p.local.devices, "device binding")
    require(all(key not in witnesses for pair in roster for key in (pair[:32], pair[32:])),
            "witness doubles as device")
    return View(statement.head, roster)


def initial_view(p, old, now):
    view = _view(p, old, p.local.witnesses, now)
    h = view.head
    require(h.identity == p.initial and h.height == 1 and h.predecessor == p.local.start
            and 0 < p.switch-h.timestamp <= WINDOW, "initial checkpoint")
    return view


def _votes(raw, pos, label, group):
    require(pos < len(raw), "missing mask")
    mask = raw[pos]
    pos += 1
    require(mask < 16 and mask.bit_count() >= 3, "quorum")
    message = DOMAIN + label + b"\0" + raw[:BODY.size]
    for i, key in enumerate(group):
        if mask & (1 << i):
            require(pos+64 <= len(raw), "short signature")
            try:
                Ed25519PublicKey.from_public_bytes(key).verify(raw[pos:pos+64], message)
            except InvalidSignature:
                raise ValueError("signature") from None
            pos += 64
    return pos


@dataclass(frozen=True)
class Change:
    witnesses: tuple
    final: bytes


def certificate(p, first, raw):
    require(type(raw) is bytes and len(raw) in (702, 766, 830), "certificate length")
    magic, profile, start, height, old, a, b, source, packed, switch, final = BODY.unpack_from(raw)
    require((magic, profile, start, height, old, a, b, source, switch) ==
            (b"IXR4", p.local.profile, p.local.start, 1, p.initial, 0, 1,
             key_hash(p.local.witnesses), p.switch) and any(final) and final != old, "body")
    group = tuple(packed[i:i+32] for i in range(0, 128, 32))
    excluded = set(p.local.devices + p.local.witnesses)
    for pair in first.roster:
        excluded.update((pair[:32], pair[32:]))
    require(all(map(any, group)) and len(set(group)) == 4 and excluded.isdisjoint(group)
            and key_hash(group) == p.successor, "successor keys")
    pos = _votes(raw, BODY.size, b"old", p.local.witnesses)
    require(_votes(raw, pos, b"new", group) == len(raw), "trailing bytes")
    return Change(group, final)


def successor_view(p, first, change, wire, now):
    view = _view(p, wire, change.witnesses, now)
    h = view.head
    require(h.identity == change.final and h.height == 2 and h.predecessor == p.initial and
            h.timestamp == p.switch and view.roster == first.roster and
            (h.state, h.root) == (first.head.state, first.head.root), "successor checkpoint")
    return view


def rotate(local, policy, old, successor, proof, *, slot, now, trusted):
    """Check all six inputs before exposing either checkpoint. No persistent state."""
    clock(now, trusted)
    p = plan(local, policy, slot)
    require(p.switch <= now <= p.switch+WINDOW, "activation window")
    first = initial_view(p, old, now)
    change = certificate(p, first, proof)
    second = successor_view(p, first, change, successor, now)
    return first.head.identity, second.head.identity


if __name__ == "__main__":
    import json
    if len(sys.argv) != 9 or sys.argv[8] != "--trusted-test-clock":
        sys.exit("usage: rotate.py LOCAL POLICY OLD NEXT CERTIFICATE SLOT NOW --trusted-test-clock")
    try:
        fields = []
        for path, limit in zip(sys.argv[1:6], (312, 116, 1003, 1003, 830), strict=True):
            with Path(path).open("rb") as f:
                fields.append(f.read(limit+1))
        require(all(s.isascii() and s.isdecimal() for s in sys.argv[6:8]), "test inputs")
        initial, final = rotate(*fields, slot=int(sys.argv[6]), now=int(sys.argv[7]), trusted=True)
    except (ValueError, OSError):
        sys.exit("REJECT")
    print(json.dumps(dict(final=final.hex(), initial=initial.hex())))
