"""Local BOOTSTRAP-004 restart and partition model. No forwarding or OS trust store."""
from contextlib import closing
from dataclasses import dataclass, replace
import sqlite3

from rotate import (WINDOW, certificate, clock, digest, initial_view, plan, require,
                    successor_view)


@dataclass(frozen=True)
class Decision:
    status: str
    identity: bytes = b""


@dataclass(frozen=True)
class _Record:
    old: bytes
    floor: int
    proof: bytes = b""
    successor: bytes = b""
    conflict: bytes = b""

    def values(self, pin):
        fields = (self.old, self.floor.to_bytes(8, "big"), self.proof,
                  self.successor, self.conflict)
        checksum = digest(pin+b"".join(digest(x) for x in fields))
        return fields + (checksum,)


def _pin(local, policy, slot):
    return digest(b"IPvX/BOOTSTRAP-004/store\0"+local+policy+bytes([slot]))


def _open(path):
    # A missing journal must never trigger implicit commissioning.
    db = sqlite3.connect(path.resolve().as_uri()+"?mode=rw", uri=True)
    db.execute("PRAGMA synchronous=FULL")
    return db


def provision(path, local, policy, slot, old, *, now, trusted):
    """The owner installs one policy and a previously verified initial view."""
    clock(now, trusted)
    p = plan(local, policy, slot)
    first = initial_view(p, old, now)
    require(first.head.timestamp <= now < p.switch, "commissioning time")
    row = _Record(old, now)
    with path.open("xb"):
        pass
    with closing(_open(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), "
                   "old BLOB, floor BLOB, proof BLOB, successor BLOB, conflict BLOB, checksum BLOB)")
        db.execute("INSERT INTO state VALUES(1,?,?,?,?,?,?)", row.values(_pin(local, policy, slot)))


def _read(db, pin):
    raw = db.execute("SELECT old, floor, proof, successor, conflict, checksum "
                     "FROM state WHERE id=1").fetchone()
    require(raw is not None and all(type(x) is bytes for x in raw)
            and len(raw[1]) == 8, "broken journal")
    row = _Record(raw[0], int.from_bytes(raw[1], "big"), *raw[2:5])
    require(row.values(pin) == raw, "journal binding")
    require(not row.conflict, "signed conflict")
    require(row.proof or not row.successor, "missing certificate")
    return row


def _advance(p, row, now, proof, successor):
    # Validate what is already stored, including its cryptographic bindings.
    # An expired initial name cannot create a fresh successor after expiry.
    first = initial_view(p, row.old, min(now, p.switch))
    require(now >= row.floor, "clock rollback")
    row = replace(row, floor=now)
    if now < p.switch:
        require(not row.proof, "early certificate in store")
        require(proof is None and successor is None, "early change")
        return row, Decision("INITIAL", p.initial)

    change = certificate(p, first, row.proof) if row.proof else None
    if proof is not None:
        candidate = certificate(p, first, proof)
        if change and candidate != change:
            # Both sets authenticated two different targets for one change.
            # Commit the stop before returning the conflict observation.
            return replace(row, conflict=proof), Decision("CONFLICT")
        if not change and now <= p.switch+WINDOW:
            change = candidate
            row = replace(row, proof=proof)
    if not row.successor:
        if now > p.switch+WINDOW:
            return row, Decision("EXPIRED")
        if not change:
            return row, Decision("WAIT_CERTIFICATE")
        if successor is None:
            return row, Decision("WAIT_STATE")
        try:
            successor_view(p, first, change, successor, now)
        except ValueError:
            # Keep the authenticated target even without valid support.
            return row, Decision("WAIT_STATE")
        row = replace(row, successor=successor)
    elif successor is not None:
        # A retry cannot replace a durable decision, even with a valid old frame.
        successor_view(p, first, change, successor, now)
    head = successor_view(p, first, change, row.successor, now).head
    return row, Decision("ACTIVE", head.identity)


def observe(path, local, policy, slot, *, now, trusted, proof=None, successor=None):
    """Read or install an update. Only INITIAL and ACTIVE expose a head.

    Persist the trusted clock floor even if the submitted network input
    proves invalid. Commit pending certificates before exposing a decision.
    """
    clock(now, trusted)
    p = plan(local, policy, slot)
    pin = _pin(local, policy, slot)
    failure = None
    with closing(_open(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = _read(db, pin)
        require(now >= row.floor, "clock rollback")
        try:
            updated, decision = _advance(p, row, now, proof, successor)
        except ValueError as exc:
            failure = exc
            updated = replace(row, floor=now)
        if updated != row:
            db.execute("UPDATE state SET old=?, floor=?, proof=?, successor=?, "
                       "conflict=?, checksum=? WHERE id=1", updated.values(pin))
    if failure:
        raise failure
    return decision
