"""One local SQLite port for the BOOTSTRAP-005 process restart exercise."""
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"bootstrap-004"))
import store
from rotate import certificate, clock, initial_view, plan, require, successor_view

LIMIT = 8192
REJECT = store.Decision("REJECT")


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), "duplicate field")
    return dict(pairs)


def binary(text):
    raw = bytes.fromhex(text)
    require(raw.hex() == text, "hex")
    return raw


def settings(home):
    path = home/"seed.json"
    require(path.is_file() and not path.is_symlink(), "seed file")
    with path.open("rb") as f:
        raw = f.read(LIMIT+1)
    require(len(raw) <= LIMIT, "seed size")
    seed = json.loads(raw, object_pairs_hook=unique)
    require(set(seed) == {"id", "slot", "local", "policy", "old", "commissioned"}
            and type(seed["id"]) is int and seed["id"] > 0, "seed")
    return (home/"state.db", binary(seed["local"]), binary(seed["policy"]), seed["slot"],
            binary(seed["old"]), seed["commissioned"])


def inspect(args):
    """Distinguish corrupt storage from a rejected observation, even after conflict."""
    path, local, policy, slot, old, commissioned = args
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 65536,
            "journal")
    p = plan(local, policy, slot)
    clock(commissioned, True)
    first = initial_view(p, old, commissioned)
    require(first.head.timestamp <= commissioned < p.switch, "commissioning time")
    with closing(store._open(path)) as db:
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity")
        rows = db.execute("SELECT id, old, floor, proof, successor, conflict, checksum FROM state").fetchmany(2)
    require(len(rows) == 1 and rows[0][0] == 1, "journal row")
    fields = rows[0][1:]
    require(all(type(v) is bytes for v in fields) and len(fields[1]) == 8, "journal fields")
    row = store._Record(fields[0], int.from_bytes(fields[1], "big"), *fields[2:5])
    require(row.values(store._pin(local, policy, slot)) == fields and row.old == old
            and row.floor >= commissioned, "journal binding")
    if row.proof:
        require(row.floor >= p.switch, "premature proof")
        selected = certificate(p, first, row.proof)
        if row.successor:
            # Check stored evidence at switch time. The observation below
            # enforces current freshness, including normal name expiration.
            successor_view(p, first, selected, row.successor, p.switch)
        if row.conflict:
            require(certificate(p, first, row.conflict) != selected, "false conflict")
    else:
        require(not row.successor and not row.conflict, "missing proof")
    return bool(row.conflict)


def observe(args, event, stop):
    if inspect(args):
        return REJECT

    # Instrument the actual store transaction only in this single-threaded
    # test process. A validation failure can still commit a newer time floor.
    connect = store._open
    wrote = committing = False

    def trace(sql):
        nonlocal wrote, committing
        if sql.startswith("UPDATE state SET "):
            wrote = True
        if wrote and sql == "COMMIT":
            committing = True
            if stop == "before":
                os._exit(73)

    def instrument(path):
        db = connect(path)
        db.set_trace_callback(trace)
        return db

    if stop:
        store._open = instrument
    try:
        decision = store.observe(*args[:4], now=event["now"], trusted=event["trusted"],
                                 proof=binary(event["proof"]) or None,
                                 successor=binary(event["successor"]) or None)
    except ValueError:
        decision = REJECT
    finally:
        store._open = connect
    if committing and stop == "after":
        os._exit(74)
    return decision


def reply(decision):
    print(json.dumps(dict(code=decision.status, head=decision.identity.hex()),
                     separators=(",", ":")), flush=True)


def serve(home):
    args = settings(home)
    initialized = args[0].exists()
    while raw := sys.stdin.buffer.readline(LIMIT+1):
        require(len(raw) <= LIMIT and raw.endswith(b"\n"), "request size")
        request = json.loads(raw, object_pairs_hook=unique)
        require(set(request) == {"op", "stop", "event"} and settings(home) == args, "request or seed")
        stop, event = request["stop"], request["event"]
        if request["op"] == "commission":
            require(not initialized and not stop and event == {}, "commission")
            store.provision(*args[:5], now=args[5], trusted=True)
            initialized = True
            decision = observe(args, dict(now=args[5], trusted=True, proof="", successor=""), "")
            require(decision.status == "INITIAL", "commissioning")
        else:
            require(request["op"] == "observe" and stop in ("", "before", "after"), "operation")
            require(type(event) is dict and
                    set(event) == {"now", "trusted", "restart", "proof", "successor"} and
                    type(event["now"]) is int and 0 <= event["now"] < 2**64 and
                    type(event["trusted"]) is bool and type(event["restart"]) is bool and
                    type(event["proof"]) is str and type(event["successor"]) is str, "event")
            decision = observe(args, event, stop)
        reply(decision)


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
        reply(store.Decision("STORAGE"))
