"""Trusted local ordering and application gate for BOOTSTRAP-006."""
from contextlib import ExitStack, closing, contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from struct import pack

LIMIT = 32
DECISIONS = {"WAIT_CERTIFICATE", "WAIT_STATE", "CONFLICT", "REJECT", "EXPIRED", "ACTIVE"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).digest()


def u64(n):
    require(type(n) is int and 0 <= n < 2**64, "unsigned integer")
    return pack(">Q", n)


def binary(text, limit):
    require(type(text) is str and len(text) <= 2*limit, "length")
    value = bytes.fromhex(text)
    require(value.hex() == text, "noncanonical bytes")
    return value


def start(row):
    fields = zip(("local", "policy", "old"), (312, 116, 1003), strict=True)
    inputs = b"".join(digest(binary(row[k], limit)) for k, limit in fields)
    require(type(row["slot"]) is int and 1 <= row["slot"] <= 4, "slot")
    return digest(b"IPvX/BOOTSTRAP-006/start\0"+bytes([row["slot"]])+inputs+u64(row["commissioned"])).hex()


def command(op, seq, tail, now, proof="", successor="", *, trusted=True, stop="", checked=None):
    return dict(op=op, seq=seq, tail=tail, now=now, trusted=trusted, proof=proof,
                successor=successor, stop=stop, checked=now if checked is None else checked)


def advance(previous, seq, now, proof, successor):
    fields = binary(proof, 830), binary(successor, 1003)
    require(any(fields) and 1 <= seq <= LIMIT, "empty delivery or full log")
    parts = b"".join(pack(">H", len(v))+v for v in fields)
    return digest(b"IPvX/BOOTSTRAP-006/step\0"+bytes.fromhex(previous)+u64(seq)+u64(now)+parts).hex()


def response(code, head="", seq=0, tail="", decision=""):
    return dict(code=code, head=head, seq=seq, tail=tail, decision=decision)


def receipt(row, seq, tail, allowed):
    require(type(row) is dict and type(row.get("seq")) is int and
            row.get("decision") in allowed and
            row == response("ACK", "", seq, tail, row["decision"]), "receipt mismatch")
    return row["decision"]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


class Source:
    """One local journal per commissioned port. Every operation reopens it."""

    def __init__(self, directory, seed):
        self.home = Path(directory)
        self.path = self.home/"outbox.db"
        self.initial = start(seed)
        self.began = seed["commissioned"]
        self.first = seed["policy"][88:152]
        self.switch = int(seed["policy"][152:168], 16)

    @contextmanager
    def _lock(self, create=False):
        fd = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if create:
                with self.path.open("xb"):
                    pass
            require(self.path.is_file() and not self.path.is_symlink() and
                    self.path.stat().st_size <= 262144, "source file")
            uri = self.path.resolve().as_uri()+"?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
                db.execute("PRAGMA synchronous=FULL")
                if create:
                    db.execute("CREATE TABLE outbox (id INTEGER PRIMARY KEY CHECK(id=1), "
                               "body BLOB, checksum BLOB)")
                yield db
        finally:
            os.close(fd)

    def _checksum(self, body):
        return digest(b"IPvX/BOOTSTRAP-006/outbox\0"+bytes.fromhex(self.initial)+body)

    def _save(self, db, state):
        body = canonical(state)
        require(len(body) <= 160000, "source capacity")
        with db:
            db.execute("INSERT OR REPLACE INTO outbox VALUES(1,?,?)", (body, self._checksum(body)))

    def _load(self, db):
        result = db.execute("SELECT body,checksum FROM outbox WHERE id=1").fetchone()
        require(result is not None, "missing source")
        body, checksum = result
        require(type(body) is bytes and len(body) <= 160000 and self._checksum(body) == checksum,
                "source checksum")
        state = json.loads(body)
        entries, ack, floor = state["entries"], state["ack"], state["floor"]
        u64(floor)
        require(0 <= ack <= len(entries) <= LIMIT, "source cursor")
        prior, last = self.initial, self.began
        for seq, entry in enumerate(entries, 1):
            now, proof, successor, tail, code = entry
            require(last <= now <= floor and (code in DECISIONS if seq <= ack else code == ""),
                    "source order")
            require(tail == advance(prior, seq, now, proof, successor), "source chain")
            prior, last = tail, now
        require(floor >= last, "source floor")
        return state

    def commission(self, send):
        with self._lock(create=True) as db:
            ack = send(command("commission", 0, "", self.began))
            receipt(ack, 0, self.initial, {"INITIAL"})
            self._save(db, dict(entries=[], ack=0, floor=self.began))
            return ack

    def enqueue(self, now, proof="", successor=""):
        """Return only after the delivery is durable at the source."""
        with self._lock() as db:
            state = self._load(db)
            entries = state["entries"]
            require(now >= state["floor"], "source clock rollback")
            seq = len(entries)+1
            prev = entries[-1][3] if entries else self.initial
            tail = advance(prev, seq, now, proof, successor)
            entries.append([now, proof, successor, tail, ""])
            state["floor"] = now
            self._save(db, state)
            return seq, tail

    def deliver(self, send, checked, *, stop=""):
        """Loss or an incorrect receipt leaves the entry outstanding."""
        with self._lock() as db:
            state = self._load(db)
            entries, index = state["entries"], state["ack"]
            require(index < len(entries), "empty source")
            now, proof, successor, tail, _ = entries[index]
            prev = entries[index-1][3] if index else self.initial
            u64(checked)
            require(checked >= state["floor"], "source clock rollback")
            state["floor"] = checked
            self._save(db, state)
            row = send(command("apply", index+1, prev, now, proof, successor, stop=stop, checked=checked))
            entries[index][4] = receipt(row, index+1, tail, DECISIONS)
            state["ack"] += 1
            self._save(db, state)
            return row

    def _checked(self, db, state, send, now, trusted):
        entries = state["entries"]
        if trusted is not True or type(now) is not int or not state["floor"] <= now < 2**64:
            return response("REJECT")
        state["floor"] = now
        self._save(db, state)
        if len(entries) != state["ack"]:
            return response("WAIT_SYNC")
        tail = entries[-1][3] if entries else self.initial
        row = send(command("probe", len(entries), tail, now))
        require(type(row) is dict and type(row.get("seq")) is int, "invalid probe")
        # Never turn an old receipt into permission to use a head.
        codes = {entry[4] for entry in entries}
        if "CONFLICT" in codes:
            return response("REJECT")
        if now < self.switch and row == response("INITIAL", self.first):
            return row
        if now >= self.switch and "ACTIVE" in codes:
            planned = next((p[568:632] for _, p, _, _, code in entries
                            if p and code in ("WAIT_STATE", "ACTIVE")), "")
            if len(planned) == 64 and row == response("ACTIVE", planned):
                return row
        if row in [response(code) for code in ("WAIT_CERTIFICATE", "WAIT_STATE",
                                               "EXPIRED", "REJECT", "STORAGE")]:
            return row
        return response("WAIT_SYNC")

    @contextmanager
    def observation(self, send, now, *, trusted=True):
        """Keep exclusion through an application action. Never cache permission."""
        with ExitStack() as stack:
            binding = None
            try:
                db = stack.enter_context(self._lock())
                state = self._load(db)
                row = self._checked(db, state, send, now, trusted)
                if row["code"] in ("INITIAL", "ACTIVE"):
                    entries = state["entries"]
                    tail = entries[-1][3] if entries else self.initial
                    binding = (self.initial, len(entries), tail, row["head"])
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError, RecursionError):
                row = response("WAIT_SYNC")
            # An exception from the application must propagate to its caller.
            yield row, binding

    def probe(self, send, now, *, trusted=True):
        """One checked observation. No cached identity survives loss of the source."""
        with self.observation(send, now, trusted=trusted) as (row, _):
            return row
