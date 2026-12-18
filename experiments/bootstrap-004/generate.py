"""Deterministic BOOTSTRAP-004 fixtures. All key material is public test data."""
import json
from pathlib import Path
from struct import pack
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-002"))
from link_record import encode
from bootstrap import BODY, DOMAIN
from network import EPOCH, LABELS, PEERS, RECORD, commitment, digest, owner, prove, registry

PREFIX = b"IPvX/BOOTSTRAP-004/"


def seed(role, n=0):
    return digest(PREFIX+b"test\0"+role+bytes([n]))


def signing(role):
    return tuple(Ed25519PrivateKey.from_private_bytes(seed(role, n)) for n in PEERS)


def public(k):
    return k.public_key().public_bytes_raw()


def keyhash(keys):
    return digest(PREFIX+b"keys\0"+b"".join(keys))


OLD, NEW, OTHER = (signing(role) for role in (b"old", b"new", b"other"))
FOUNDERS = tuple(map(public, OLD))
SUCCESSORS = tuple(map(public, NEW))
DEVICES = tuple((public(k), public(X25519PrivateKey.from_private_bytes(seed(b"encryption", n))))
                for n, k in zip(PEERS, signing(b"device"), strict=True))
PINS = tuple(digest(a+b) for a, b in DEVICES)
NAMESPACE = seed(b"registry")[:20]
LOCAL = b"IXP3"+seed(b"network")+NAMESPACE+b"".join(FOUNDERS+PINS)
PROFILE = digest(b"IPvX/BOOTSTRAP-003/profile\0"+LOCAL[4:184])
START = digest(b"IPvX/BOOTSTRAP-003/start\0"+PROFILE+LOCAL[184:])


def signatures(keys, mask, message):
    return bytes([mask])+b"".join(k.sign(message) for i, k in enumerate(keys) if mask & (1 << i))


def checkpoint(slot, keys, mask, height, timestamp, predecessor, *, devices=DEVICES,
               targets=(1, 2), serial=1, withdrawn=None, profile=PROFILE, namespace=NAMESPACE,
               state=None):
    rows = [[a.hex(), b.hex()] for a, b in devices]
    data = registry(rows, withdrawn)
    leaves = {name: RECORD.pack(serial, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for name, n in zip(LABELS.values(), targets, strict=True)}
    proofs = {}
    for name in leaves:
        root, proof = prove(leaves, name, profile=profile, namespace=namespace)
        proofs[name.decode()] = proof.hex()
    body = BODY.pack(b"IXB1", profile, height, timestamp, predecessor,
                     commitment(data) if state is None else state, namespace, root)
    message = DOMAIN+body
    record = body+signatures(keys, mask, message)
    frame = encode(slot, dict(registry=data, record=record.hex(), proofs=proofs))
    return frame, digest(message)


def transition(slot=1, delay=60, wait=0, masks=(7, 7, 7, 7), *, new_keys=NEW,
               proposed=None, authorized=SUCCESSORS, both=None, second=None,
               prior=START, parent=None, offset=0, next_signers=None,
               old_commitment=None, next_commitment=None, new_domain=b"new", local=LOCAL):
    """Build and sign both frames and both approvals, even for inconsistent claims."""
    t = EPOCH+delay
    proposed = tuple(map(public, new_keys)) if proposed is None else proposed
    old, initial = checkpoint(slot, OLD, masks[0], 1, EPOCH, prior, **(both or {}))
    following, final = checkpoint(slot, next_signers or new_keys, masks[1], 2, t+offset,
                                  parent or initial, **{**(both or {}), **(second or {})})
    start = digest(b"IPvX/BOOTSTRAP-003/start\0"+PROFILE+local[184:])
    policy = pack(">4s32sQ32sQ32s", b"IXP4", digest(local), 1, initial, t, keyhash(authorized))
    body = (pack(">4s32s32sQ32sII32s", b"IXR4", PROFILE, start, 1, initial, 0, 1,
                 old_commitment or keyhash(FOUNDERS)) + b"".join(proposed)
            + pack(">Q32s", t, next_commitment or final))
    cert = (body + signatures(OLD, masks[2], PREFIX+b"old\0"+body)
            + signatures(new_keys, masks[3], PREFIX+new_domain+b"\0"+body))
    return dict(local=local, policy=policy, slot=slot, now=t+wait, trusted=True,
                old=old, next=following, certificate=cert, initial=initial, final=final)


def flip(raw, index):
    changed = bytearray(raw)
    changed[index] ^= 1
    return bytes(changed)


def cases():
    rows = []
    base = transition()

    def add(label, sample=base, *, accept=False, **changes):
        row = dict(sample, **changes, id=len(rows)+1, label=label,
                   code="ACCEPT" if accept else "REJECT")
        if not accept:
            row.update(initial=b"", final=b"")
        rows.append({k: v.hex() if isinstance(v, bytes) else v for k, v in row.items()})

    add("slot 1 at activation", accept=True)
    add("slot 2 minimum delay", transition(2, 1, 30, (11, 13, 14, 15)), accept=True)
    add("slot 3 last second", transition(3, 120, 120, (13, 14, 11, 13)), accept=True)
    full = transition(4, masks=(15, 15, 15, 15))
    add("slot 4 all signatures", full, accept=True)

    add("clock not trusted", trusted=False)
    add("before activation", now=base["now"]-1)
    add("after window", now=base["now"]+121)
    add("no delay", transition(delay=0))
    add("excessive delay", transition(delay=121))
    add("next timestamp differs", transition(offset=1))
    add("activation window overflows", transition(delay=2**64-1-EPOCH))

    add("two plus two approvals", transition(masks=(7, 7, 3, 12)))
    add("two old approvals", transition(masks=(7, 7, 3, 15)))
    add("two new approvals", transition(masks=(7, 7, 15, 12)))
    add("two old checkpoint signatures", transition(masks=(3, 7, 7, 7)))
    add("two new checkpoint signatures", transition(masks=(7, 3, 7, 7)))
    # IXU2 ends with 256 bytes of device keys and 300 bytes of name proofs.
    add("bad fourth old checkpoint signature", full, old=flip(full["old"], -557))
    add("bad fourth new checkpoint signature", full, next=flip(full["next"], -557))
    add("bad fourth old approval", full, certificate=flip(full["certificate"], 316+256))
    add("bad fourth new approval", full, certificate=flip(full["certificate"], -1))
    add("reserved mask bit", transition(masks=(7, 7, 23, 7)))
    add("new approvals under old domain", transition(new_domain=b"old"))
    add("new head signed by founders", transition(next_signers=OLD))
    add("unapproved successor set", transition(new_keys=OTHER))

    # The unselected fourth key is committed by both quorums and by local policy.
    for label, forbidden in (("founding key", FOUNDERS[1]), ("duplicate key", SUCCESSORS[0]),
                             ("zero key", bytes(32)), ("device fingerprint", PINS[2]),
                             ("device signing key", DEVICES[3][0]),
                             ("device encryption key", DEVICES[3][1])):
        proposed = SUCCESSORS[:3]+(forbidden,)
        add("successor contains "+label, transition(proposed=proposed, authorized=proposed))

    add("wrong initial predecessor", transition(prior=seed(b"prior")))
    add("wrong next predecessor", transition(parent=START))
    add("wrong profile", transition(second=dict(profile=seed(b"profile"))))
    add("wrong registry", transition(second=dict(namespace=seed(b"zone")[:20])))
    add("wrong state commitment", transition(second=dict(state=seed(b"state"))))
    add("signed withdrawal", transition(second=dict(withdrawn=[1, 2])))
    add("other slots exchanged", transition(both=dict(devices=DEVICES[:2]+DEVICES[3:]+DEVICES[2:3])))
    add("reversed name targets", transition(both=dict(targets=(2, 1))))
    add("changed name root", transition(second=dict(serial=2)))
    add("wrong founding commitment", transition(old_commitment=keyhash(SUCCESSORS)))
    add("wrong next commitment", transition(next_commitment=base["initial"]))

    add("foreign local settings", local=flip(LOCAL, 4))
    add("other pinned head", policy=flip(base["policy"], 44))
    add("different receiving slot", slot=2)
    add("tampered proof", old=flip(base["old"], -1))
    add("truncated certificate", certificate=base["certificate"][:-1])
    add("trailing certificate byte", certificate=base["certificate"]+b"\0")
    add("trailing frame byte", next=base["next"]+b"\0")
    # These devices are locally pinned, but share a public key with a
    # founding witness. Rebuild the entire history with matching commitments.
    for role, pair in (("signing", (FOUNDERS[3], DEVICES[0][1])),
                       ("encryption", (DEVICES[0][0], FOUNDERS[3]))):
        devices = (pair,)+DEVICES[1:]
        local = LOCAL[:184]+b"".join(digest(a+b) for a,b in devices)
        start = digest(b"IPvX/BOOTSTRAP-003/start\0"+PROFILE+local[184:])
        add("founder doubles as device "+role+" key",
            transition(local=local, prior=start, both=dict(devices=devices)))
    return rows


if __name__ == "__main__":
    result = dict(schema="BOOTSTRAP-004/1", cases=cases())
    sys.stdout.buffer.write((json.dumps(result, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii"))
