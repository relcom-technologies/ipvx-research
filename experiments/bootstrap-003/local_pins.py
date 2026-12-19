"""Decode a locally provisioned BOOTSTRAP-003 file. No network or routing code."""
from dataclasses import dataclass
from hashlib import sha256


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


@dataclass(frozen=True)
class Local:
    profile: bytes
    start: bytes
    namespace: bytes
    witnesses: tuple
    devices: tuple


def parse(local):
    require(type(local) is bytes and len(local) == 312 and local[:4] == b"IXP3", "pins")
    require(any(local[4:36]) and any(local[36:56]), "network")
    fields = tuple(local[i:i+32] for i in range(56, 312, 32))
    require(len(set(fields)) == 8 and all(map(any, fields)), "keys")
    profile = sha256(b"IPvX/BOOTSTRAP-003/profile\0"+local[4:184]).digest()
    start = sha256(b"IPvX/BOOTSTRAP-003/start\0"+profile+local[184:]).digest()
    return Local(profile, start, local[36:56], fields[:4], fields[4:])
