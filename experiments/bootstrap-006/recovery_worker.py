"""BOOTSTRAP-006. Local delivery receipts and port evidence in one SQLite commit."""
from contextlib import closing
from dataclasses import replace
import fcntl
import json
import os
from pathlib import Path
import sqlite3
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"bootstrap-005"))
from port_worker import LIMIT, REJECT, binary, inspect, unique
from rotate import clock, digest, initial_view, plan, require
import store

DOMAIN = b"IPvX/BOOTSTRAP-006/"
FIELDS = {"op", "seq", "tail", "now", "checked", "trusted", "proof", "successor", "stop"}


def response(code, head=b"", cursor=(0, b"", "")):
    seq, tail, decision = cursor
    return dict(code=code, head=head.hex(), seq=seq, tail=tail.hex(), decision=decision)


def unsigned(text):
    require(text.isascii() and text.isdecimal() and len(text) <= 20, "unsigned integer")
    return int(text)


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_int=unsigned)


def settings(home):
    path = home/"seed.json"
    require(path.is_file() and not path.is_symlink(), "seed file")
    with path.open("rb") as f:
        raw = f.read(LIMIT+1)
    require(len(raw) <= LIMIT, "seed size")
    seed = parse(raw)
    require(type(seed) is dict and set(seed) == {"id", "slot", "local", "policy", "old", "commissioned"}
            and type(seed["id"]) is int and 0 < seed["id"] < 2**63, "seed")
    return (home/"state.db", binary(seed["local"]), binary(seed["policy"]), seed["slot"],
            binary(seed["old"]), seed["commissioned"])


def decode(line, commissioned):
    require(len(line) <= LIMIT and line.endswith(b"\n"), "request size")
    r = parse(line)
    require(type(r) is dict and set(r) == FIELDS and type(r["seq"]) is int
            and 0 <= r["seq"] <= 32 and type(r["trusted"]) is bool, "request")
    clock(r["now"], True)
    clock(r["checked"], True)
    for k in ("tail", "proof", "successor"):
        r[k] = binary(r[k])
    if r["op"] == "commission":
        require(r["seq"] == 0 and not r["tail"] and r["now"] == commissioned and r["trusted"],
                "commission")
    else:
        require(len(r["tail"]) == 32, "digest")
    if r["op"] == "apply":
        require(r["seq"] > 0 and r["trusted"] and commissioned <= r["now"] <= r["checked"]
                and r["stop"] in ("", "before", "after")
                and (r["proof"] or r["successor"]) and len(r["proof"]) <= 830
                and len(r["successor"]) <= 1003, "delivery")
    else:
        require(r["op"] in ("commission", "probe") and r["checked"] == r["now"]
                and not r["proof"] and not r["successor"]
                and r["stop"] == "", "extra inputs")
    return r


def step(r):
    # Queuing time identifies the entry. A retry can arrive much later.
    def field(b):
        return pack(">H", len(b))+b
    return digest(DOMAIN+b"step\0"+r["tail"]+pack(">QQ", r["seq"], r["now"])
                  +field(r["proof"])+field(r["successor"]))


def receipt(base, state_sum, cursor):
    seq, tail, code = cursor
    check = digest(DOMAIN+b"receipt\0"+base+state_sum+pack(">Q", seq)+tail+code.encode("ascii"))
    return (*cursor, check)


def commission(args, base, pin, p):
    path, _, _, _, old, now = args
    clock(now, True)
    first = initial_view(p, old, now)
    require(first.head.timestamp <= now < p.switch, "commissioning time")
    state = store._Record(old, now).values(pin)
    cursor = (0, base, "INITIAL")
    with path.open("xb"):
        pass
    with closing(store._open(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), "
                   "old BLOB, floor BLOB, proof BLOB, successor BLOB, conflict BLOB, checksum BLOB)")
        db.execute("CREATE TABLE cursor (id INTEGER PRIMARY KEY CHECK(id=1), "
                   "seq INTEGER, tail BLOB, decision TEXT, checksum BLOB)")
        db.execute("INSERT INTO state VALUES(1,?,?,?,?,?,?)", state)
        db.execute("INSERT INTO cursor VALUES(1,?,?,?,?)", receipt(base, state[-1], cursor))
    return response("ACK", cursor=cursor)


def read(db, pin, base):
    fields = db.execute("SELECT old, floor, proof, successor, conflict, checksum FROM state WHERE id=1").fetchone()
    row = store._Record(fields[0], int.from_bytes(fields[1], "big"), *fields[2:5])
    require(row.values(pin) == fields, "state binding")
    entries = db.execute("SELECT id, seq, tail, decision, checksum FROM cursor").fetchmany(2)
    require(len(entries) == 1 and entries[0][0] == 1, "cursor row")
    cursor = entries[0][1:4]
    seq, tail, decision = cursor
    require(type(seq) is int and 0 <= seq <= 32 and type(tail) is bytes and len(tail) == 32
            and type(decision) is str and entries[0][1:] == receipt(base, fields[-1], cursor),
            "receipt binding")
    return row, cursor


def advance(p, row, r):
    # The envelope checks precede this step. Rejected evidence still
    # consumes a delivery number and advances the trusted clock floor.
    if not row.conflict:
        try:
            return store._advance(p, row, r["checked"], r["proof"] or None, r["successor"] or None)
        except ValueError:
            pass
    return replace(row, floor=r["checked"]), REJECT


def process(args, base, pin, p, r):
    # The directory lock covers both the full BOOTSTRAP-005 validation
    # and the subsequent transaction, including recovery of a hot journal.
    inspect(args)
    with closing(store._open(args[0])) as db:
        db.execute("BEGIN IMMEDIATE")
        row, cursor = read(db, pin, base)
        seq, tail, _ = cursor
        if r["op"] == "probe":
            if (r["seq"], r["tail"]) != (seq, tail):
                return response("WAIT_SYNC")
            if not r["trusted"] or r["checked"] < row.floor or row.conflict:
                return response("REJECT")
            updated, decision = advance(p, row, r)
            answer = response(decision.status, decision.identity)
            if updated == row:
                return answer
        else:
            current = step(r)
            if (r["seq"], current) == (seq, tail):
                return response("ACK", cursor=cursor)
            if r["seq"] != seq+1 or r["tail"] != tail or r["checked"] < row.floor:
                return response("NACK")
            updated, decision = advance(p, row, r)
            cursor = (r["seq"], current, decision.status)
            answer = response("ACK", cursor=cursor)

        state = updated.values(pin)
        db.execute("UPDATE state SET old=?, floor=?, proof=?, successor=?, conflict=?, checksum=? WHERE id=1",
                   state)
        saved = receipt(base, state[-1], cursor)
        if r["op"] == "probe":
            db.execute("UPDATE cursor SET checksum=? WHERE id=1", saved[-1:])
        else:
            db.execute("UPDATE cursor SET seq=?, tail=?, decision=?, checksum=? WHERE id=1", saved)
        if r["stop"] == "before":
            os._exit(73)
        db.commit()
        if r["stop"] == "after":
            os._exit(74)
        return answer


def emit(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def serve(home):
    args = settings(home)
    path, local, policy, slot, old, commissioned = args
    p = plan(local, policy, slot)
    clock(commissioned, True)
    pin = store._pin(local, policy, slot)
    base = digest(DOMAIN+b"start\0"+bytes([slot])+digest(local)+digest(policy)+digest(old)
                  +pack(">Q", commissioned))
    initialized = path.exists()
    while line := sys.stdin.buffer.readline(LIMIT+1):
        require(settings(home) == args, "changed seed")
        try:
            r = decode(line, commissioned)
        except (ValueError, TypeError, RecursionError):
            while line and not line.endswith(b"\n"):
                line = sys.stdin.buffer.readline(LIMIT+1)
            emit(response("NACK"))
            continue
        if r["op"] == "commission":
            require(not initialized, "repeated commission")
            emit(commission(args, base, pin, p))
            initialized = True
        else:
            emit(process(args, base, pin, p, r))


def main():
    os.umask(0o077)
    home = Path(os.environ["IPVX_PORT_HOME"])
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        serve(home)
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, IndexError, RecursionError):
        emit(response("STORAGE"))
