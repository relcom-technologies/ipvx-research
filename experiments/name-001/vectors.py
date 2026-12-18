"""Generate deterministic test-only NAME-001 records and sparse proofs."""
import json
from pathlib import Path

from names import EMPTY, RECORD, digest, key, parent

PROFILE = digest(b"synthetic BCP deployment")
REGISTRY = digest(b"synthetic native namespace")[:20]
OWNER, BUYER = b"a"*20, b"b"*20
TOKEN, NEXT = b"\x80"+bytes(31), bytes(31)+b"\x02"
NAME = b"node-1.lab"
FIRST = RECORD.pack(1, 1500, 5000, TOKEN, OWNER, 1)
SECOND = RECORD.pack(2, 2000, 6000, NEXT, BUYER, 3)


def prove(records, name, *, profile=PROFILE, namespace=REGISTRY):
    def path(n):
        return key(profile, namespace, n)

    layer = {int.from_bytes(path(n), "big"): digest(b"\x00"+path(n)+r) for n, r in records.items()}
    pos = int.from_bytes(path(name), "big")
    mask, siblings = 0, []
    for i in range(256):
        if (pos ^ 1) in layer:
            mask |= 1 << i
            siblings.append(layer[pos ^ 1])
        layer = {j: parent(layer.get(2*j, EMPTY[i]), layer.get(2*j+1, EMPTY[i]))
                 for j in {k >> 1 for k in layer}}
        pos >>= 1
    proof = bytes([1, int(name in records)]) + mask.to_bytes(32, "big") + records.get(name, b"")
    return layer.get(0, EMPTY[256]), proof + b"".join(siblings)


def vectors():
    records = {NAME: FIRST, b"peer.lab": SECOND, b"desk.lab": FIRST}
    root, proof = prove(records, NAME)
    other_root, updated = prove({**records, NAME: SECOND}, NAME)
    missing = b"absent.lab"
    _, absent = prove(records, missing)
    node = dict(nft=TOKEN.hex(), owner=OWNER.hex(), epoch=1, active=True)
    fields = dict(profile=PROFILE.hex(), registry=REGISTRY.hex(), root=root.hex(), header=1800,
                  now=2000, trusted=True, name=NAME.hex(), proof=proof.hex(), node=node)
    cases = []

    def case(label, code, result=b"", **changes):
        cases.append(dict(fields, **changes, label=label, code=code, record=result.hex()))

    case("member", "FOUND", FIRST)
    case("negative", "ABSENT", name=missing.hex(), proof=absent.hex())
    case("empty tree", "ABSENT", root=EMPTY[256].hex(), proof=(b"\1"+bytes(33)).hex())
    case("deleted name", "ABSENT", root=prove({b"peer.lab": SECOND}, NAME)[0].hex(),
         proof=prove({b"peer.lab": SECOND}, NAME)[1].hex())
    case("reassigned", "FOUND", SECOND, proof=updated.hex(), root=other_root.hex(),
         node=dict(nft=NEXT.hex(), owner=BUYER.hex(), epoch=3, active=True))
    case("previous proof", "ROOT_MISMATCH", root=other_root.hex())
    case("other name", "ROOT_MISMATCH", name=missing.hex())
    case("other chain", "ROOT_MISMATCH", profile=("01"*32))
    case("other zone", "ROOT_MISMATCH", registry=("01"*20))
    case("owner changed", "NODE_CHANGED", node=dict(node, owner=BUYER.hex()))
    case("inactive", "NODE_CHANGED", node=dict(node, active=False))
    case("key rotated", "NODE_CHANGED", node=dict(node, epoch=2))
    case("no node data", "UNAVAILABLE", node=None)
    case("expiry", "EXPIRED", now=5000, header=4999)
    case("too early", "EXPIRED", now=1499, header=1490)
    case("stale header", "STATE_STALE", now=3601)
    case("age boundary", "FOUND", FIRST, now=3600)
    case("trusted skew", "FOUND", FIRST, now=1795)
    case("future", "TIME_UNTRUSTED", now=1794)
    case("clock", "TIME_UNTRUSTED", trusted=False)
    for i, bad in enumerate((b"", b"X", b".lab", b"x.", b"a..b", b"-x", b"x-", b"x\0",
                             b"x"*64, b"a."*127, b"\xc3\xa9")):
        case(f"noncanonical {i}", "BAD_NAME", name=bad.hex())
    for i, bad in enumerate((proof[:-1], proof+b"x", b"\2"+proof[1:], b"\1\2"+proof[2:],
                             b"", b"\1\0"+bytes(31)+b"\1"+EMPTY[0])):
        case(f"bad encoding {i}", "BAD_PROOF", proof=bad.hex())
    case("corrupt sibling", "ROOT_MISMATCH", proof=(proof[:-1]+bytes([proof[-1] ^ 1])).hex())
    case("tampered expiry", "ROOT_MISMATCH", proof=(proof[:57]+b"\0"+proof[58:]).hex())
    invalid_root, invalid = prove({NAME: bytes(84)}, NAME)
    case("invalid record", "BAD_RECORD", proof=invalid.hex(), root=invalid_root.hex())
    return cases


def render():
    return json.dumps(vectors(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    Path(__file__).with_name("vectors.json").write_text(render(), encoding="utf-8")
