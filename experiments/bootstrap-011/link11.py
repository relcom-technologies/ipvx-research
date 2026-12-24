"""An eight-height relay. One event loop serializes updates with Gate calls.

The authenticated target and the ordinary contiguous Port tip have different
meanings. Persist the target first. Even a usable intermediate checkpoint
must not open the gate while a higher verified statement is outstanding.
"""
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("bootstrap-001", "bootstrap-002", "bootstrap-010")]
from bootstrap import BODY, Port, fresh, require, validate
from fresh10 import EPOCH, Guard
from link_record import UPDATE, accept, unwrap


class Reader:
    def __init__(self, relay):
        self.relay = relay
        self.guard = Guard()
        self.failed = False
        head = relay.port.current(now=EPOCH, trusted=True)
        require(relay.ms == 0 and head.height == 1, "initialization")
        # No IF NOT EXISTS. Reopening storage cannot re-provision this reader.
        with relay.port.db as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE frontier (id INTEGER PRIMARY KEY, target INTEGER,"
                       " tick INTEGER, conflict INTEGER)")
            db.execute("INSERT INTO frontier VALUES (1, 1, 0, 0)")
            db.execute("CREATE TABLE heard (height INTEGER PRIMARY KEY, identity BLOB)")
            db.execute("INSERT INTO heard VALUES (1, ?)", (head.identity,))

    def reopen(self):
        """Reopen only the local checkpoint store. The BCP actor stays live."""
        r = self.relay
        require(not self.failed, "prior storage fault")
        self.failed = True
        pins = r.port.pins
        r.port.close()
        r.port = Port(r.path, pins)
        self.guard = Guard()
        self._frontier()
        self.failed = False

    def _frontier(self):
        db = self.relay.port.db
        row = db.execute("SELECT target,tick,conflict FROM frontier WHERE id=1").fetchone()
        require(row and row[2] == 0, "conflict")
        target, tick = row[:2]
        tip = db.execute("SELECT height,identity FROM heard ORDER BY height DESC LIMIT 1").fetchone()
        require(type(target) is int and 1 <= target <= 8 and tip and target == tip[0]
                and type(tip[1]) is bytes and len(tip[1]) == 32
                and type(tick) is int and tick >= 0, "damaged frontier")
        return target, tick, tip[1]

    def _time(self):
        r = self.relay
        now, tick = r.clock(), r.ms
        require(not self.failed and type(tick) is int and now["clock_trusted"] is True
                and type(now["now"]) is int and now["now"] == EPOCH+tick//1000, "clock")
        target, previous, identity = self._frontier()
        require(previous <= tick, "clock rollback")
        if tick != previous:
            with r.port.db as db:
                db.execute("UPDATE frontier SET tick=? WHERE id=1", (tick,))
        return now["now"], target, identity

    def _remember(self, head):
        """Only authenticated statements reach this function, even across a gap."""
        db = self.relay.port.db
        with db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT identity FROM heard WHERE height=?", (head.height,)).fetchone()
            conflict = old is not None and old[0] != head.identity
            if conflict:
                db.execute("UPDATE frontier SET conflict=1 WHERE id=1")
            elif old is None:
                db.execute("INSERT INTO heard VALUES (?,?)", (head.height, head.identity))
                db.execute("UPDATE frontier SET target=max(target, ?) WHERE id=1", (head.height,))
        require(not conflict, "conflict")

    def update(self, raw):
        r = self.relay
        try:
            now, _, _ = self._time()
            data = unwrap(r.n, raw)
            magic, slot, _, size = UPDATE.unpack_from(data)
            require(magic == b"IXU2" and slot == r.n and size in (BODY.size+193, BODY.size+257)
                    and len(data) >= UPDATE.size+size, "envelope")
            candidate = validate(r.port.pins, data[UPDATE.size:UPDATE.size+size])
            require(1 <= candidate.height <= 8 and candidate.registry == r.namespace, "registry")
            fresh(candidate, now, True)
            self._remember(candidate)
            bundle = accept(r.port, r.n, raw, now=now, trusted=True, namespace=r.namespace)
            require(r.install(bundle)["digest"] == candidate.identity.hex(), "installation")
            return "INSTALLED"
        except sqlite3.Error:
            self.failed = True
            raise

    def state(self):
        """Return the three heights for an audit, never an authorization."""
        now, target, _ = self._time()
        r = self.relay
        stored = r.port.current(now=now, trusted=True)
        return dict(target=target, contiguous=stored.height,
                    installed=r.core.state.latest.checkpoint.number)

    def observe(self):
        try:
            now, target, identity = self._time()
            r = self.relay
            view = r.core.state.latest.checkpoint
            if view.number == target and view.block_hash == identity:
                return self.guard.observe(r.port, now, r.ms, trusted=True, installed=view.block_hash)
        except sqlite3.Error:
            self.failed = True
        except ValueError:
            pass
        return dict(code="UNAVAILABLE"), None
