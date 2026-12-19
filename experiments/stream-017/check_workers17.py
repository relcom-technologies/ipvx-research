"""Reconstruct the synchronous window-* IPC transcript from authenticated IXB2 groups."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-015")]
import run15
from check_bulk17 import PLANNED, RETRY, TAIL
from audit_bulk import ACK, BATCH, CHUNK, DATA, GRANT, TOTAL, check_paths, require
from audit_time import hex_bytes


T = 8_959_680
ROLES = ("tx", "rx")
STOP = dict(error="STOP")
DONE = dict(done=True)


def fingerprint(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return sha256(raw).hexdigest()


def expected(mode, source, paths, ends, payload, bulk, lost):
    """Derive commands and complete replies without reading any worker log.

    check_bulk17.verify authenticates each group's first and last frame, plus
    the primary digest ACK submitted by the receiver but lost before ingress.
    A held group's last frame is at the relay and never reaches the endpoint.
    """
    require(type(mode) is str and mode in PLANNED, "worker schedule")
    require(type(source) is int and source in (1, 2), "worker source")
    require(type(payload) is bytes and len(payload) == TOTAL and hex_bytes(lost, 170),
            "worker file or primary ACK")
    check_paths(paths, ends)
    require(paths[0]["nodes"][0] == source, "worker source path")
    require(type(bulk) is dict and type(bulk.get("groups")) is list, "missing IXB2 groups")
    groups = iter(bulk["groups"])
    hard = T+1_000_000 if mode == "younger" else T
    digest = sha256(payload).hexdigest()
    events, stopped = [], set()

    def emit(role, cmd, response):
        now = cmd.get("now", 0)
        require(role not in stopped and (not events or events[-1][1] <= now), "worker order")
        events.append([role, now, cmd["op"], fingerprint(cmd), fingerprint(response)])
        if response == STOP or response == DONE:
            stopped.add(role)

    def wire(lane, kind, pos, held=False):
        group = next(groups, None)
        require(type(group) is list and len(group) == 5 and all(type(n) is int for n in group[:3])
                and group[:3] == [lane, kind, pos], "missing or misplaced IXB2 group")
        first, last = group[3:]
        size = 138+(CHUNK if kind == DATA else 32 if pos == TOTAL else 0)
        # Ethernet byte 19 is the zero-based IXB2 hop, two hex characters.
        require(hex_bytes(first, size) and hex_bytes(last, size) and first[38:40] == "00"
                and last[38:40] == ("03" if held else "06"), "worker wire endpoints")
        return first, last

    def grant(start, over=False):
        until = hard+1 if over else min(start+GRANT, hard)
        cmd = dict(op="grant", now=start+14, lane=1, until=until)
        for role in ROLES:
            emit(role, cmd, STOP if over else dict(granted=True))

    def batch(lane, first, now):
        end = min(first+BATCH, TOTAL)
        cut = lane == 1 and mode in ("data", "after")
        parts = [wire(lane, DATA, pos, held=cut and pos+CHUNK == end)
                 for pos in range(first, end, CHUNK)]
        emit("tx", dict(op="send", now=now), dict(lane=lane, frames=[p[0] for p in parts]))
        returning = None
        for i, (_, incoming) in enumerate(parts, 1):
            cursor = first+i*CHUNK
            if cursor == end and cut:
                return
            cmd = dict(op="data", now=now, lane=lane, frames=[incoming])
            if cursor == end and lane == 1 and mode == "receive":
                emit("rx", dict(cmd, now=T), STOP)
                return
            ack = ""
            if cursor == end:
                if lane == 0 and end == TOTAL:
                    ack = lost
                else:
                    ack, returning = wire(lane, ACK, end, held=lane == 1 and mode == "ack")
            emit("rx", cmd, dict(p=cursor, f=TOTAL if lane else cursor, matches=lane, ack=ack))

        if returning is None or (lane == 1 and mode == "ack"):
            return
        at = now if lane == 0 else T-int(mode == "before")
        accepted = dict(end=end, digest=digest if end == TOTAL else "")
        emit("tx", dict(op="ack", now=at, lane=lane, frame=returning),
             STOP if at >= hard else accepted)

    for role in ROLES:
        init = run15.setup(source, role == "tx", digest, paths, ends)
        emit(role, dict(init, hard_until=hard), dict(ready=True))
    for first in range(0, TAIL, BATCH):
        batch(0, first, (first//BATCH+1)*100_000)
    grant(1_500_000)
    grant(3_000_000)
    batch(0, TAIL, 3_200_000)
    grant(4_500_000)
    grant(6_000_000)
    # The fourth extension already reaches the ceiling. Only the negative
    # control sends commands after the fifth ROUTE exchange.
    if mode == "over":
        grant(7_500_000, over=True)
    else:
        emit("tx", dict(op="timeout", now=RETRY), dict(lane=1))
        batch(1, TAIL, RETRY)
        finish = dict(op="finish", now=hard+int(mode == "after"))
        if "tx" not in stopped:
            emit("tx", finish, DONE if mode in ("before", "younger") else STOP)
        if "rx" not in stopped:
            # One checked alternate chunk leaves an incomplete comparison.
            emit("rx", finish, STOP if mode in ("data", "after") else DONE)
    exhausted = object()
    require(next(groups, exhausted) is exhausted and stopped == set(ROLES), "incomplete worker replay")
    return events
