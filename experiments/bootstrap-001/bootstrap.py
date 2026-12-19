"""Experimental local-only checkpoint receiver. Never grants transit."""
from dataclasses import dataclass
from hashlib import sha256
import sqlite3
from struct import Struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BODY = Struct(">4s32sQQ32s32s20s32s")
DOMAIN = b"IPvX/BOOTSTRAP-001\0"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return sha256(data).digest()


def fixed(data, size):
    return type(data) is bytes and len(data) == size and any(data)


@dataclass(frozen=True)
class Pins:
    profile: bytes
    height: int
    start: bytes
    keys: tuple

    def fingerprint(self):
        require(fixed(self.profile, 32) and fixed(self.start, 32)
                and type(self.height) is int and 0 <= self.height < 2**64-1
                and type(self.keys) is tuple and len(self.keys) == 4
                and all(fixed(k, 32) for k in self.keys) and len(set(self.keys)) == 4, "pins")
        return digest(DOMAIN + self.profile + self.height.to_bytes(8, "big") + self.start + b"".join(self.keys))


@dataclass(frozen=True)
class Head:
    height: int
    timestamp: int
    predecessor: bytes
    state: bytes
    registry: bytes
    root: bytes
    identity: bytes


def validate(pins, raw):
    require(type(raw) is bytes and BODY.size+1 <= len(raw) <= BODY.size+257, "length")
    mask = raw[BODY.size]
    require(mask < 16 and mask.bit_count() >= 3 and len(raw) == BODY.size+1+64*mask.bit_count(), "witnesses")
    magic, profile, height, timestamp, prior, state, registry, root = BODY.unpack_from(raw)
    require(magic == b"IXB1" and pins.profile == profile and timestamp > 0
            and all(any(v) for v in (prior, state, registry, root)), "statement")
    message = DOMAIN + raw[:BODY.size]
    offset = BODY.size+1
    for i, key in enumerate(pins.keys):
        if mask & (1 << i):
            try:
                Ed25519PublicKey.from_public_bytes(key).verify(raw[offset:offset+64], message)
            except InvalidSignature:
                raise ValueError("signature") from None
            offset += 64
    return Head(height, timestamp, prior, state, registry, root, digest(message))


def fresh(head, now, trusted):
    require(trusted is True and type(now) is int and now >= 0 and now+5 >= head.timestamp, "clock")
    require(now-head.timestamp <= 1800, "stale")


class Port:
    """Trusted local storage. Provision and reopen are distinct operations."""

    def __init__(self, path, pins, *, provision=False):
        self.pins = pins
        fingerprint = pins.fingerprint()
        if provision:
            with path.open("xb"):
                pass
        self.db = sqlite3.connect(path.resolve().as_uri()+"?mode=rw", uri=True)
        try:
            if provision:
                with self.db:
                    self.db.execute("CREATE TABLE tip (id INTEGER PRIMARY KEY, pins BLOB, raw BLOB, conflict INTEGER)")
                    self.db.execute("INSERT INTO tip VALUES (1, ?, NULL, 0)", (fingerprint,))
            self._saved()
        except BaseException:
            self.close()
            raise

    def close(self):
        self.db.close()

    def _saved(self):
        row = self.db.execute("SELECT pins, raw, conflict FROM tip WHERE id=1").fetchone()
        require(row and row[0] == self.pins.fingerprint(), "pins")
        require(row[2] == 0, "conflict")
        return None if row[1] is None else validate(self.pins, row[1])

    def current(self, *, now, trusted):
        head = self._saved()
        require(head is not None, "no state")
        fresh(head, now, trusted)
        return head

    def receive(self, raw, *, now, trusted):
        candidate = validate(self.pins, raw)
        fresh(candidate, now, trusted)
        conflict = False
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            old = self._saved()
            number = old.height if old else self.pins.height
            prior = old.identity if old else self.pins.start
            require(candidate.height >= number + (old is None), "rollback")
            require(candidate.height <= number + 1, "gap")
            if candidate.height == number:
                conflict = candidate.identity != prior
            elif candidate.predecessor != prior or (old and candidate.timestamp < old.timestamp):
                conflict = True
            else:
                self.db.execute("UPDATE tip SET raw=? WHERE id=1", (raw,))
            if conflict:
                self.db.execute("UPDATE tip SET conflict=1 WHERE id=1")
        require(not conflict, "conflict")
        return candidate
