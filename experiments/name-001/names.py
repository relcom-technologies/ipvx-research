"""Experimental NAME-001 reader. Only proof and name are peer-controlled."""
from dataclasses import dataclass
from hashlib import sha256
import re
from struct import Struct

RECORD = Struct(">QQQ32s20sQ")
LABEL = re.compile(rb"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def digest(value):
    return sha256(value).digest()


def parent(left, right):
    return digest(b"\x01" + left + right)


EMPTY = [digest(b"\x02")]
for _ in range(256):
    EMPTY.append(parent(EMPTY[-1], EMPTY[-1]))


def key(profile, registry, name):
    return digest(b"IPvX/NAME-001/key\0" + profile + registry + name)


def canonical(name):
    return (type(name) is bytes and 1 <= len(name) <= 253
            and all(LABEL.fullmatch(label) for label in name.split(b".")))


@dataclass(frozen=True)
class Anchor:
    profile: bytes
    registry: bytes
    root: bytes
    header_time: int

    def __post_init__(self):
        for value, size in ((self.profile, 32), (self.registry, 20), (self.root, 32)):
            if type(value) is not bytes or len(value) != size or not any(value):
                raise ValueError("invalid trust input")
        if type(self.header_time) is not int or self.header_time <= 0:
            raise ValueError("invalid header time")


def verify(anchor, name, proof, nodes, *, now, trusted):
    """Return a code and, only on success, the full authenticated record."""
    if trusted is not True or type(now) is not int or now < anchor.header_time - 5:
        return "TIME_UNTRUSTED", None
    if now - anchor.header_time > 1800:
        return "STATE_STALE", None
    if not canonical(name):
        return "BAD_NAME", None
    if type(proof) is not bytes or not 34 <= len(proof) <= 8310 or proof[:2] not in (b"\1\0", b"\1\1"):
        return "BAD_PROOF", None
    mask = int.from_bytes(proof[2:34], "big")
    offset = 34 + RECORD.size * proof[1]
    if len(proof) != offset + 32 * mask.bit_count():
        return "BAD_PROOF", None
    k = key(anchor.profile, anchor.registry, name)
    index = int.from_bytes(k, "big")
    record = proof[34:offset]
    value = digest(b"\x00" + k + record) if record else EMPTY[0]
    for i in range(256):
        sibling = EMPTY[i]
        if mask & (1 << i):
            sibling = proof[offset:offset+32]
            if sibling == EMPTY[i]:
                return "BAD_PROOF", None
            offset += 32
        value = parent(sibling, value) if index & 1 else parent(value, sibling)
        index >>= 1
    if value != anchor.root:
        return "ROOT_MISMATCH", None
    if not record:
        return "ABSENT", None
    serial, start, end, nft, owner, epoch = RECORD.unpack(record)
    if not serial or not 0 < start < end or not any(nft) or not any(owner) or not epoch:
        return "BAD_RECORD", None
    if not start <= now < end:
        return "EXPIRED", None
    if nft not in nodes:
        return "UNAVAILABLE", None
    if nodes[nft] != (owner, epoch, True):
        return "NODE_CHANGED", None
    return "FOUND", record
