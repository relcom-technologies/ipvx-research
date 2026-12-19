"""Offline endpoint and IXB2 replay for a STREAM-016 retry refused at ingress four."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-015"))
from audit_delivery import TAIL, accept, close_receiver, data, renewal
from audit_bulk import ACK, BATCH, CHUNK, DATA, EXTENDED, GRANT, TOTAL, Capture, check_paths, require
from audit_time import Receiver, Sender, SLACK
from verify14 import submissions


# Receiver replies, recorded ingress frames, Ethernet bytes.
PLANNED = {"data": (38, 274, 352_692), "ack": (40, 284, 361_880)}


class PartialCapture(Capture):
    def __init__(self, raw, paths, ends, hold):
        check_paths(paths, ends)
        # Capture.group walks the supplied links in wire order. Limit only the
        # refused direction on lane 1, keeping the complete node chain for MACs.
        alt = paths[1].copy()
        if hold == "data":
            alt["forward"] = alt["forward"][:4]
        else:
            alt["reverse"] = alt["reverse"][-4:]
        super().__init__(raw, [paths[0], alt], ends, "final")
        self.cuts = []

    def packet(self, lane, size):
        self.last = super().packet(lane, size)
        return self.last

    def cut(self, kind, position, expected, earliest):
        before = self.edges
        body = self.group(1, kind, TAIL, position, TAIL, len(expected))
        require(self.edges == before+4 and earliest <= self.groups[-1][4], "interrupted ingress")
        require(body == expected, "interrupted contents")
        self.cuts.append([self.now, self.last.hex()])


def verify(row, raw, paths, ends, payload):
    """Return each refused ingress for comparison with the local decision log."""
    require(type(payload) is bytes and len(payload) == TOTAL, "file length")
    digest = sha256(payload).digest()
    require(type(row) is dict and type(row.get("source")) is int and row["source"] in (1, 2)
            and row.get("variant") == "pass" and row.get("fault") == "final"
            and type(row.get("hold")) is str and row["hold"] in PLANNED
            and row.get("sha256") == digest.hex()
            and "lost" in row and type(row.get("exit_us")) is int, "partial trial")
    hold = row["hold"]
    replies, edges, octets = PLANNED[hold]
    timing = row.get("timing")
    require(type(timing) is dict and timing.keys() == {"events", "stopped", "renewed", "finished"}
            and type(timing["stopped"]) is int and type(timing["finished"]) is int
            and type(timing["events"]) is list and len(timing["events"]) == 13
            and type(row.get("receiver")) is list and len(row["receiver"]) == replies,
            "endpoint records")
    tx, rx = Sender(timing["events"]), Receiver(row["receiver"])
    trace = PartialCapture(raw, paths, ends, hold)
    require(paths[0]["nodes"][0] == row["source"], "source binding")
    acks = 0
    for first in range(0, TOTAL, BATCH):
        initial = tx.event("batch", lane=0, first=first)
        require(tx.at < GRANT, "primary send")
        data(trace, tx, rx, payload, first, 0)
        if first != TAIL:
            accept(trace, tx, first, initial["deadline"], rx.seen)
            acks += 1

    rx.event("sealed")
    require(trace.now < timing["stopped"] < GRANT and rx.seen <= timing["stopped"], "loss order")
    tx.follows(timing["stopped"]+1, initial["deadline"])
    expiry = renewal(tx, rx, timing, "pass")
    deadline = initial["at"]+7_000_000
    tx.event("batch", lane=1, first=TAIL, deadline=deadline)
    require(initial["deadline"] <= tx.at < min(deadline, expiry), "retry time")
    wait = tx.at-initial["at"]

    if hold == "data":
        for pos in range(TAIL, TOTAL, CHUNK):
            trace.cut(DATA, pos, payload[pos:pos+CHUNK], max(tx.seen+1, rx.seen))
        compared = 0
        close_receiver(rx, row["exit_us"], expiry, retry=False)
    else:
        data(trace, tx, rx, payload, TAIL, 1)
        compared = TOTAL-TAIL
        close_receiver(rx, row["exit_us"], expiry, retry=True)
        trace.cut(ACK, TOTAL, digest, row["exit_us"])

    tx.event("unconfirmed", lane=1, first=TAIL)
    require(EXTENDED <= tx.at <= EXTENDED+SLACK, "sender expiry")
    tx.done()
    require(tx.seen < timing["finished"] <= tx.seen+SLACK, "sender exit")
    require(not trace.stream.read(1) and (trace.edges, trace.octets) == (edges, octets),
            "unexpected bulk traffic")
    submissions(row, raw, paths[0], ends[0], payload)
    return dict(edges=trace.edges, octets=trace.octets, accepted_acks=acks,
                compared_bytes=compared, wait_us=wait, cuts=trace.cuts)
