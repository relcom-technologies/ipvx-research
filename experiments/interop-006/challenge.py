"""Public test fixtures for a second, previously unseen set of port histories."""
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("bootstrap-004", "interop-001", "interop-004")]
from generate import (BODY, DOMAIN, LABELS, PEERS, PREFIX, RECORD, commitment, digest, encode,
                      flip, keyhash, owner, prove, public, registry, signatures)
from kit import encode as canonical
from rotate import parse

# Exact integer times. The fourth row crosses the binary64 precision boundary.
TIMES = ((1_736_001_239, 1, 1801), (2_599_960_001, 120, 121),
         (2**32-16, 16, 2050), (2**53-7, 9, 1802))
DEFAULT = "manual-port-v1"


def series(label, slot, *, boundary=False, invalid=False):
    """Choose one deployment per slot. Every key here is public test material."""
    def seed(role, index=0):
        return digest(b"INTEROP-006\0"+label.encode("ascii")+b"\0"+bytes([slot, role, index]))

    def group(role):
        return [Ed25519PrivateKey.from_private_bytes(seed(role, i)) for i in PEERS]

    retiring, incoming = group(1), group(2)
    founders, successors = [tuple(map(public, g)) for g in (retiring, incoming)]
    devices = [(public(k), public(X25519PrivateKey.from_private_bytes(seed(4, i))))
               for i, k in zip(PEERS, group(3), strict=True)]
    pins = [digest(a+b) for a, b in devices]
    local = b"IXP3"+seed(5)+seed(6)[:20]+b"".join(founders)+b"".join(pins)
    base = parse(local)
    rows = registry([[a.hex(), b.hex()] for a, b in devices])
    commissioned, delay, lifetime = TIMES[slot-1]
    stamp_delta = 0
    if boundary:
        # Isolate a zero IXB1 timestamp from the clock and name start.
        if slot <= 2:
            commissioned, delay = 1, (1 if slot == 1 else 119)
            stamp_delta = -1 if invalid else 0
        else:
            # Last possible T allowing T+120. Names can expire before
            # this deadline. The initial switch and T+1 remain usable.
            commissioned, delay, lifetime = 2**64-123, 2+int(invalid), 119
    switch = commissioned + delay

    def frame(height, previous, signers, *, mask=15, serial=3, wrong=False, dt=0):
        leaves = {name: RECORD.pack(serial, commissioned, switch+lifetime, n.to_bytes(32, "big"),
                                    owner(n), 1) for n, name in LABELS.items()}
        proofs = {}
        for name in leaves:
            root, proof = prove(leaves, name, profile=base.profile, namespace=base.namespace)
            proofs[name.decode()] = proof.hex()
        stamp = (commissioned if height == 1 else switch)+dt
        body = BODY.pack(b"IXB1", base.profile, height, stamp, previous,
                         seed(7) if wrong else commitment(rows), base.namespace, root)
        message = DOMAIN+body
        record = body+signatures(signers, mask, message)
        wire = encode(slot, dict(registry=rows, record=record.hex(), proofs=proofs))
        return wire, digest(message)

    old, d1 = frame(1, base.start, retiring, dt=stamp_delta)
    new, d2 = frame(2, d1, incoming)
    retry, same = frame(2, d1, incoming, mask=13)
    assert d2 == same and new != retry
    policy = b"IXP4"+digest(local)+pack(">Q32sQ32s", 1, d1, switch, keyhash(successors))

    def cert(target, a=15, b=15):
        body = (b"IXR4"+base.profile+base.start+pack(">Q32sII", 1, d1, 0, 1)
                +keyhash(founders)+b"".join(successors)+pack(">Q", switch)+target)
        return (body+signatures(retiring, a, PREFIX+b"old\0"+body)
                +signatures(incoming, b, PREFIX+b"new\0"+body))

    approval, equivalent = cert(d2), cert(d2, 11, 14)
    changed, alternative = frame(2, d1, incoming, serial=4)
    fork = cert(alternative, 7, 13)

    def e(offset, proof=b"", successor=b"", *, trusted=True, restart=True):
        return dict(now=switch+offset, trusted=trusted, restart=restart,
                    proof=proof.hex(), successor=successor.hex())

    def row(sequence, *events, **replace):
        # Expected outcomes are specified here before running any reader.
        codes = dict(I="INITIAL", A="ACTIVE", W="WAIT_STATE", P="WAIT_CERTIFICATE",
                     E="EXPIRED", C="CONFLICT", R="REJECT")
        heads = dict(I=d1.hex(), A=d2.hex())
        assert len(sequence) == len(events)
        case = dict(local=local, policy=policy, slot=slot, commissioned=commissioned,
                    old=old, events=events)
        case.update(replace)
        return ({k: v.hex() if isinstance(v, bytes) else v for k, v in case.items()},
                [dict(code=codes[c], head=heads.get(c, "")) for c in sequence])

    if boundary:
        yield row("RRR" if invalid else "IAA", e(-1), e(0, approval, new), e(1))
        return

    # The expiry of either the name or the signed statement ends all use.
    stop = min(1801, lifetime)
    yield row("IPWAAR", e(-1), e(0, successor=new), e(0, approval), e(120, successor=retry),
              e(stop-1), e(stop))
    yield row("IARAR", e(-1), e(0, equivalent, new, restart=False),
              e(1, successor=flip(new, -1)), e(2), e(1))
    yield row("PWERE", e(0), e(120, approval), e(121, successor=new), e(120), e(122))
    yield row("RWACR", e(-1, approval), e(0, equivalent), e(1, approval, retry),
              e(121, fork, changed), e(122))
    yield row("WECRR", e(0, approval), e(121), e(122, fork), e(123, successor=new), e(124))
    yield row("WRRA", e(0, approval), e(4, flip(fork, -1)), e(3), e(4, successor=new))
    yield row("RAA", e(121, trusted=False), e(0, approval, new), e(0, equivalent, retry))
    yield row("RPRPA", e(0, flip(approval, 572)), e(0), e(1, flip(approval, -1)),
              e(1), e(2, approval, new))
    yield row("WRA", e(0, approval, flip(new, -557)), e(1, approval+b"\0"), e(2, successor=new))
    yield row("WWA", e(0, equivalent, flip(new, 5)), e(1, successor=flip(new, -151)),
              e(2, successor=new, restart=False))
    yield row("RER", e(0, cert(d2, 3, 12)), e(121, approval), e(122, approval[:-1]))

    # Correctly signed states can still violate the local contract.
    for wire, target in (frame(2, d1, incoming, wrong=True), (changed, alternative),
                         frame(2, d1, incoming, dt=1), frame(2, base.start, incoming),
                         frame(2, d1, retiring)):
        yield row("WWCR", e(0, cert(target), wire), e(1, successor=wire),
                  e(2, fork if target == d2 else approval), e(3))

    # Failed commissioning must not admit a later apparently valid successor.
    for change in (dict(local=flip(local, 4)), dict(policy=flip(policy, 44)),
                   dict(old=flip(old, -1)), dict(slot=slot % 4+1),
                   dict(commissioned=switch), dict(commissioned=commissioned-1)):
        yield row("RRR", e(-1), e(0, approval, new), e(1), **change)


def matrix(label=DEFAULT, *, original=False):
    inputs, answers = [], []
    rows = [series(label, slot) for slot in PEERS]
    if not original:
        rows.extend(series(label+"-bounds", slot, boundary=True, invalid=invalid)
                    for slot in PEERS for invalid in (False, True))
    for group in rows:
        for case, steps in group:
            i = len(inputs)+1
            inputs.append(dict(id=i, **case))
            answers.append(dict(id=i, steps=steps))
    data = canonical(dict(cases=inputs))
    return data, canonical(dict(request_sha256=sha256(data).hexdigest(), answers=answers))


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: challenge.py NEW_DIRECTORY [PUBLIC_LABEL]")
    dest = Path(sys.argv[1])
    data, oracle = matrix(*sys.argv[2:])
    dest.mkdir()
    for name, raw in (("cases", data), ("oracle", oracle)):
        (dest/(name+".json")).write_bytes(raw)
        print(name, len(raw), sha256(raw).hexdigest())
