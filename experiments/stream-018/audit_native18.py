"""Reconstruct local STREAM-018 gate conversations from authenticated IXB2 traffic."""
from hashlib import sha256
import hmac
from io import BytesIO
from struct import pack

from audit_bulk import ACK, BATCH, CHUNK, DATA, GRANT, HEADER, PACKET, PCAP, TOTAL, require
from model18 import (CLOSED, EXPIRED, EXTEND, HOLD, OBSERVE, OK, OPEN, RELEASE, REVOKED,
                     SECOND, TIME, UNAVAILABLE, ZERO, Model, Sample)


TAIL = TOTAL - 2*CHUNK
RETRY = 8_600_000
HARD = 8_959_680
UTC = 2_000_000_000
HEADER_TIME = UTC - 1790
# Target in transmission order: second DATA or returning ACK, then local
# participant index in the original path order, read status and native code.
CASES = {
    "steady": (DATA, 4, 0, OK),
    "last": (DATA, 4, 0, OK),
    "fraction": (DATA, 4, 0, EXPIRED),
    "stale": (DATA, 4, 0, EXPIRED),
    "drift": (DATA, 4, 3, TIME),
    "read-data": (DATA, 4, 1, UNAVAILABLE),
    "read-ack": (ACK, 3, 1, UNAVAILABLE),
    "read-rx": (DATA, 7, 1, UNAVAILABLE),
    "read-tx": (ACK, 0, 1, UNAVAILABLE),
    "notice-data": (DATA, 4, 2, REVOKED),
    "notice-ack": (ACK, 3, 2, REVOKED),
}


def _schedule(target, index, code):
    """Enumerate the complete ordered capture, including interrupted groups."""
    for first in range(0, TOTAL, BATCH):
        at = 3_200_000 if first == TAIL else (first//BATCH + 1)*100_000
        end = min(first+BATCH, TOTAL)
        for pos in range(first, end, CHUNK):
            yield at, 0, DATA, first, pos, 7
        if end < TOTAL:
            yield at, 0, ACK, first, end, 7
    yield RETRY, 1, DATA, TAIL, TAIL, 7
    stop_data = target == DATA and code != OK
    yield RETRY, 1, DATA, TAIL, TAIL+CHUNK, index if stop_data else 7
    if not stop_data:
        yield RETRY, 1, ACK, TAIL, TOTAL, 7-index if code != OK else 7


def _items(paths, bulk, raw, target, index, code):
    """Bind each recorded ingress to a verified group and derive queue tokens.

    check_bulk17 already authenticated sealed contents and the file digest.
    Rebuild the link wrappers so a changed middle edge cannot supply a token,
    even if both endpoints still match that authenticated group.
    """
    require(type(raw) is bytes and len(raw) < 500_000, "native capture length")
    capture = BytesIO(raw)
    require(capture.read(len(PCAP)) == PCAP, "native PCAP header")
    require(type(bulk) is dict and type(bulk.get("groups")) is list and "pending" in bulk,
            "native IXB2 evidence")
    groups = iter(bulk["groups"])
    edges = octets = 0
    pending = None
    for at, lane, kind, first, pos, count in _schedule(target, index, code):
        group = next(groups, None)
        require(type(group) is list and len(group) == 5 and all(type(n) is int for n in group[:3])
                and group[:3] == [lane, kind, pos], "native IXB2 order")
        path = paths[lane]
        nodes, keys = path["nodes"], path["forward"]
        base = TAIL if lane else 0
        if kind == DATA:
            size, seq = 138+CHUNK, 1+(pos-base)//CHUNK
        else:
            nodes, keys = nodes[::-1], path["reverse"][::-1]
            size, seq = 138+(32 if pos == TOTAL else 0), 1+(first-base)//BATCH
        record = PACKET.pack(*divmod(at, 1_000_000), size, size)
        tokens = []
        # An interrupted group has one extra candidate built locally. No PCAP
        # record exists for that edge. A complete group has one endpoint HOLD
        # on exactly the bytes seen at the last ingress instead.
        for hop in range(min(count+1, 7)):
            if hop < count:
                require(capture.read(PACKET.size) == record, "native PCAP time or length")
                frame = capture.read(size)
                require(len(frame) == size, "native short frame")
                edges += 1
                octets += size
                if hop == 0:
                    require(frame.hex() == group[3], "native first ingress")
                    sealed = frame[14+HEADER.size:-32]
                if hop == count-1:
                    require(frame.hex() == group[4], "native last ingress")
            eth = pack(">5sB5sBH", b"\x02", nodes[hop+1], b"\x02", nodes[hop], 0x88b6)
            head = HEADER.pack(b"IXB2", kind, hop, min(BATCH, TOTAL-first)//CHUNK,
                               path["context"], first, pos, seq)
            body = eth + head + sealed
            wire = body + hmac.digest(keys[hop], body, "sha256")
            if hop < count:
                require(wire == frame, "native IXB2 edge")
                tokens.append(sha256(frame).digest())
            else:
                pending = sha256(wire).hexdigest()
                require(pending == bulk["pending"], "native blocked candidate")
                tokens.append(bytes.fromhex(bulk["pending"]))
        if lane:
            if count == 7:
                tokens.append(tokens[-1])
            for hop, token in enumerate(tokens):
                yield kind, pos, hop if kind == DATA else 7-hop, token
    exhausted = object()
    require(next(groups, exhausted) is exhausted and not capture.read(1), "native trailing capture")
    require(bulk["pending"] == pending, "native unplanned candidate")
    compared = CHUNK if target == DATA and code != OK else 2*CHUNK
    for key, value in (("edges", edges), ("octets", octets), ("compared_bytes", compared)):
        require(type(bulk.get(key)) is int and bulk[key] == value, "native " + key)


def _paths(source, paths):
    require(type(paths) is list and len(paths) == 2, "native paths")
    for path in paths:
        require(type(path) is dict and type(path.get("nodes")) is list, "native lane")
        nodes = path["nodes"]
        require(len(nodes) == 8 and all(type(v) is int and 1 <= v <= 255 for v in nodes)
                and len(set(nodes)) == 8 and nodes[0] == source and nodes[-1] == 3-source,
                "native node order")
        require(type(path.get("until")) is int and path["until"] == GRANT
                and type(path.get("context")) is bytes
                and len(path["context"]) == 32 and path["context"] != ZERO, "native scope")
        for direction in ("forward", "reverse"):
            keys = path.get(direction)
            require(type(keys) is list and len(keys) == 7
                    and all(type(k) is bytes and len(k) == 32 for k in keys), "native link keys")
    require(paths[0]["context"] != paths[1]["context"] and
            set(paths[0]["nodes"][1:-1]).isdisjoint(paths[1]["nodes"][1:-1]), "native lanes")


def verify(source, mode, paths, bulk, raw, logs):
    """Compare every native request and reply in global scheduler order."""
    require(type(source) is int and source in (1, 2) and type(mode) is str and mode in CASES,
            "native case")
    _paths(source, paths)
    require(type(logs) is list, "native transcript")
    target, index, status, code = CASES[mode]
    shifts = [0]*8
    models = [Model() for _ in range(8)]
    commands = releases = 0
    decision = None

    def send(i, t, op, *, until=0, token=ZERO, read=0, expected=OK):
        nonlocal commands, releases
        origin = 3*10**18 - i*3*10**17 + 97*i
        wall = UTC*SECOND + 1000*(2_040_320+t) - 100*i + shifts[i]
        sample = Sample(origin+1000*t, wall, HEADER_TIME, HEADER_TIME, paths[1]["context"])
        request = sample.request(op, status=read, until=until, token=token)
        answer = models[i].step(request)
        require(answer[5] == expected, "native decision disagrees with plan")
        require(commands < len(logs), "native missing command")
        row = logs[commands]
        language = "c" if i % 2 == source-1 else "go"
        require(type(row) is list and len(row) == 4 and type(row[0]) is int
                and all(type(field) is str for field in row[1:])
                and row == [i, language, request.hex(), answer.hex()], f"native record {commands}")
        commands += 1
        if op == RELEASE and answer[5] == OK:
            releases += 1
        return answer[5]

    for i in range(8):
        send(i, 0, OPEN, until=GRANT)
    for start in range(1_500_000, 7_500_001, 1_500_000):
        for i in range(8):
            if start == 7_500_000:
                send(i, start+14, OBSERVE)
            else:
                send(i, start+14, EXTEND, until=min(HARD, start+GRANT))

    for kind, pos, i, token in _items(paths, bulk, raw, target, index, code):
        require(decision in (None, OK), "native action after refusal")
        send(i, RETRY, HOLD, token=token)
        if kind == target and pos != TAIL and i == index:
            require(decision is None, "native duplicate target")
            shifts[i] = {"last": 359_679_000+100*i, "fraction": 359_679_001+100*i,
                         "stale": 359_680_000+100*i, "drift": 5_000_000_001}.get(mode, 0)
            decision = send(i, RETRY, RELEASE, token=token, read=status, expected=code)
            for j in range(8):
                send(j, RETRY, OBSERVE, expected=CLOSED if j == i and code != OK else OK)
        else:
            at = HARD-1 if kind == ACK and i == 0 else RETRY
            send(i, at, RELEASE, token=token)
    require(decision == code and commands == len(logs), "native incomplete or extra evidence")
    return dict(commands=commands, releases=releases, refusal=decision)
