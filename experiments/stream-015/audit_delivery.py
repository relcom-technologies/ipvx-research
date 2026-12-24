"""Offline STREAM-015 endpoint clocks, delivered IXB2 groups and lost submission."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-014"))
from audit_bulk import ACK, DATA, BATCH, CHUNK, EXTENDED, GRANT, TOTAL, Capture, check_paths, require
from audit_time import Receiver, Sender, SLACK
from verify14 import submissions


TAIL = 40_960
# Sender events, receiver replies, complete edge crossings, Ethernet bytes.
PLANNED = {
    "pass": (13, 40, 287, 362_390),
    "outbound": (11, 37, 266, 341_348),
    "inbound": (11, 38, 266, 341_348),
}


def renewal(tx, rx, timing, variant):
    """The sender requests an extension. Each endpoint needs its own grant."""
    stopped = timing["stopped"]
    tx.event("renew", after=stopped+1, lane=1, until=EXTENDED)
    require(2_500_000 <= tx.at <= 2_650_000 and stopped < tx.seen, "renewal request")
    requested = tx.seen
    if variant == "outbound":
        require(timing["renewed"] is None, "grant after outbound loss")
        return GRANT

    sent = rx.event("granted", command=True, lane=1, until=EXTENDED)
    require(type(timing["renewed"]) is int and requested <= sent == timing["renewed"] <= 3_000_000,
            "receiver grant dispatch")
    require(rx.at < GRANT and EXTENDED-rx.at <= 4_500_000
            and rx.seen < requested+500_000, "receiver grant")
    if variant == "pass":
        tx.event("granted", after=rx.seen, lane=1, until=EXTENDED)
        require(rx.seen <= tx.seen < requested+500_000 and tx.at < GRANT
                and EXTENDED-tx.at <= 4_500_000, "sender grant")
    return EXTENDED


def close_receiver(rx, exit_us, expiry, *, retry):
    rx.event("closed", reason="retry" if retry else "grant", partial=False)
    if retry:
        require(rx.at < expiry, "late receiver retry")
    else:
        require(expiry <= rx.at <= expiry+SLACK, "receiver expiry")
    closed = rx.seen
    rx.event("done")
    require(rx.seen <= closed+SLACK and rx.seen <= exit_us <= rx.seen+SLACK, "receiver exit")


def data(trace, tx, rx, payload, first, lane):
    end = min(first+BATCH, TOTAL)
    for pos in range(first, end, CHUNK):
        cursor = pos+CHUNK
        body = trace.group(lane, DATA, first, pos, TAIL if lane else 0, CHUNK)
        start = trace.groups[-1][4]
        require(tx.seen < start and rx.seen <= start, "DATA ingress before handoff")
        require(body == payload[pos:cursor], "changed file bytes")
        size = 0 if cursor != end else (170 if end == TOTAL else 138)
        sent = rx.event("data", command=True, ack_size=size, lane=lane, p=cursor,
                        f=TOTAL if lane else cursor, matches=lane)
        require(trace.now <= sent <= trace.now+SLACK and rx.at < trace.until[lane],
                "receiver dispatch or grant")


def accept(trace, tx, first, deadline, earliest, digest=b""):
    lane = int(first == TAIL)
    end = min(first+BATCH, TOTAL)
    body = trace.group(lane, ACK, first, end, TAIL if lane else 0, len(digest))
    require(body == digest and earliest <= trace.groups[-1][4], "ACK digest or ingress")
    tx.event("accepted", after=trace.now, end=end, digest=digest.hex())
    require(trace.now < tx.seen and tx.at < min(deadline, trace.until[lane]), "ACK acceptance")


def verify(row, raw, paths, ends, payload):
    """Verify one full file reception, with or without a successful retry."""
    require(type(payload) is bytes and len(payload) == TOTAL, "file length")
    digest = sha256(payload).digest()
    require(type(row) is dict and type(row.get("source")) is int and row["source"] in (1, 2)
            and row.get("fault") == "final" and type(row.get("variant")) is str
            and row["variant"] in PLANNED and row.get("sha256") == digest.hex()
            and "lost" in row and type(row.get("exit_us")) is int, "delivery trial")
    variant = row["variant"]
    sends, replies, edges, octets = PLANNED[variant]
    timing = row.get("timing")
    require(type(timing) is dict and timing.keys() == {"events", "stopped", "renewed", "finished"}
            and type(timing["stopped"]) is int and type(timing["finished"]) is int
            and type(timing["events"]) is list and len(timing["events"]) == sends
            and type(row.get("receiver")) is list and len(row["receiver"]) == replies,
            "endpoint records")
    check_paths(paths, ends)
    require(paths[0]["nodes"][0] == row["source"], "source binding")
    tx, rx = Sender(timing["events"]), Receiver(row["receiver"])
    trace = Capture(raw, paths, ends, "final")
    acks = 0
    for first in range(0, TOTAL, BATCH):
        initial = tx.event("batch", lane=0, first=first)
        require(tx.at < GRANT, "primary send")
        data(trace, tx, rx, payload, first, 0)
        if first != TAIL:
            accept(trace, tx, first, initial["deadline"], rx.seen)
            acks += 1

    # The primary digest ACK was submitted but never crossed the first link.
    rx.event("sealed")
    require(trace.now < timing["stopped"] < GRANT and rx.seen <= timing["stopped"], "loss order")
    tx.follows(timing["stopped"]+1, initial["deadline"])
    expiry = renewal(tx, rx, timing, variant)
    compared = 0
    intervals = {}
    if variant == "pass":
        deadline = initial["at"]+7_000_000
        tx.event("batch", lane=1, first=TAIL, deadline=deadline)
        require(initial["deadline"] <= tx.at < min(deadline, EXTENDED), "retry time")
        wait = tx.at-initial["at"]
        data(trace, tx, rx, payload, TAIL, 1)
        compared = TOTAL-TAIL
        close_receiver(rx, row["exit_us"], expiry, retry=True)
        accept(trace, tx, TAIL, deadline, row["exit_us"], digest)
        acks += 1
        intervals = dict(wait_us=wait, recovery_us=tx.at-initial["at"], grant_left_us=EXTENDED-tx.at)
    else:
        # The sender's expiry is independent of the receiver's. A partial
        # renewal can leave the receiver waiting beyond the sender's exit.
        tx.event("expired", lane=1)
        require(GRANT <= tx.at <= GRANT+SLACK, "sender expiry")
        close_receiver(rx, row["exit_us"], expiry, retry=False)

    tx.done()
    require(tx.seen < timing["finished"] <= tx.seen+SLACK, "sender exit")
    require(not trace.stream.read(1) and (trace.edges, trace.octets) == (edges, octets),
            "unexpected bulk traffic")
    submissions(row, raw, paths[0], ends[0], payload)
    return dict(edges=edges, octets=octets, accepted_acks=acks, compared_bytes=compared, **intervals)
