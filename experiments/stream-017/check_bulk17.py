"""Offline IXB2 replay at the fixed STREAM-017 packet times."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"stream-016"), str(HERE.parent/"stream-014")]
from audit_bulk import ACK, BATCH, CHUNK, DATA, GRANT, TOTAL, Capture, check_paths, require
from candidate import derive
from verify14 import submissions


TAIL = TOTAL-2*CHUNK
RETRY = 8_600_000
# Ingress count and Ethernet bytes for the scheduled transmissions.
PLANNED = {
    "before": (287, 362_390),
    "data": (277, 356_946),
    "after": (277, 356_946),
    "receive": (280, 361_200),
    "ack": (284, 361_880),
    "accept": (287, 362_390),
    "over": (266, 341_348),
    "younger": (287, 362_390),
}


class Trace(Capture):
    def __init__(self, mode, raw, paths, ends):
        check_paths(paths, ends)
        super().__init__(raw, paths, ends, "final")
        self.until = (GRANT, 9_959_680 if mode == "younger" else 8_959_680)
        self.records = []
        self.pending = None

    def packet(self, lane, size):
        frame = super().packet(lane, size)
        require(self.now == self.stamp, "IXB2 packet clock")
        self.wires.append(frame)
        return frame

    def inspect(self, stamp, lane, kind, first, position, expected, *, held=False):
        self.stamp, self.wires = stamp, []
        paths = self.paths
        if held:
            # Capture.group visits links in transmission order. Restrict its
            # walk to the received prefix of this group only. Retain the full
            # node chain and use the original keys to derive the pending output.
            alt = paths[1].copy()
            if kind == DATA:
                alt["forward"] = alt["forward"][:4]
            else:
                alt["reverse"] = alt["reverse"][-4:]
            self.paths = [paths[0], alt]
        try:
            body = self.group(lane, kind, first, position, TAIL if lane else 0, len(expected))
        finally:
            self.paths = paths
        require(body == expected and len(self.wires) == (4 if held else 7), "IXB2 group")
        if held:
            pending = derive(paths, "data" if kind == DATA else "ack", self.wires[-1])
            self.pending = sha256(pending).hexdigest()
        self.records.append([lane, kind, position, self.wires[0].hex(), self.wires[-1].hex()])


def verify(mode, raw, paths, ends, payload, lost):
    """Authenticate every ingress and return wire endpoints for command replay."""
    require(type(mode) is str and mode in PLANNED, "IXB2 schedule")
    require(type(payload) is bytes and len(payload) == TOTAL, "file length")
    trace = Trace(mode, raw, paths, ends)
    for first in range(0, TOTAL, BATCH):
        stamp = 3_200_000 if first == TAIL else (first//BATCH+1)*100_000
        end = min(first+BATCH, TOTAL)
        for pos in range(first, end, CHUNK):
            trace.inspect(stamp, 0, DATA, first, pos, payload[pos:pos+CHUNK])
        if first != TAIL:
            trace.inspect(stamp, 0, ACK, first, end, b"")

    compared = 0
    if mode != "over":
        held = mode in ("data", "after")
        trace.inspect(RETRY, 1, DATA, TAIL, TAIL, payload[TAIL:TAIL+CHUNK])
        compared += CHUNK
        trace.inspect(RETRY, 1, DATA, TAIL, TAIL+CHUNK, payload[TAIL+CHUNK:], held=held)
        # In receive the final group reached the queue, but the receiver
        # rejected its late command and never submitted an ACK.
        if not held and mode != "receive":
            compared += CHUNK
            trace.inspect(RETRY, 1, ACK, TAIL, TOTAL, sha256(payload).digest(), held=mode == "ack")

    require(not trace.stream.read(1) and (trace.edges, trace.octets) == PLANNED[mode],
            "unexpected IXB2 traffic")
    # Adapt the authenticated submissions to the STREAM-014 helper for
    # primary ACK header, link, content and nonce checks. The caller must
    # compare the returned groups and lost ACK with actual worker records.
    acks = [wire for _, kind, _, wire, _ in trace.records if kind == ACK]
    acks.insert(4, lost)
    row = dict(fault="final", lost=lost, receiver=[[None, None, dict(ack=a)] for a in acks])
    submissions(row, raw, paths[0], ends[0], payload)
    return dict(edges=trace.edges, octets=trace.octets, compared_bytes=compared,
                pending=trace.pending, groups=trace.records)
