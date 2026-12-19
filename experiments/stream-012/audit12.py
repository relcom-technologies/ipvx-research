"""Reconcile both endpoint timelines with all captured IXB2 arrivals offline."""
from pathlib import Path
import json
import sys

from cryptography.exceptions import InvalidTag

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"interop-008"/"ports"))
import check_clock
from check_links import bounded, document, fields
from fixture import BATCH, CHUNK, GRANT, PACKET, PCAP, TOTAL, fixtures, require


SLACK = 150_000
CASES = ("prefix7", "final", "delayed")


def equal(actual, expected, message):
    # JSON equality also distinguishes booleans and floating-point counters.
    require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), message)


def deliveries(raw):
    """Match each complete DATA path to the next hop zero, including the cut."""
    # check_clock.read_case already verified every packet, length, hop and time.
    offset = len(PCAP)
    last = None
    while offset < len(raw):
        sec, us, size, _ = PACKET.unpack_from(raw, offset)
        offset += PACKET.size
        frame = raw[offset:offset+size]
        offset += size
        now = sec*1_000_000+us
        if last is not None:
            require(frame[19] == 0, "missing next group")
            yield *last, now, frame
            last = None
        if frame[18:20] == b"\x01\x06":
            last = now, frame
    require(last is None, "missing final ACK")


class Receiver:
    """Check all receiver responses on the observer and receiver clocks."""

    def __init__(self, events):
        require(type(events) is list and len(events) <= 42, "receiver event count")
        self.events = iter(events)
        self.at = self.seen = self.lower = 0
        self.upper = SLACK+1

    def event(self, op, *, commanded=False, **expected):
        row = next(self.events, None)
        require(type(row) is list and len(row) == 3, "missing receiver event")
        sent, seen, payload = row
        require(type(seen) is int and self.seen <= seen and type(payload) is dict,
                "receiver observation")
        if commanded:
            require(type(sent) is int and self.seen <= sent <= seen, "receiver command")
        else:
            require(sent is None, "unexpected receiver command")
        self.seen = seen
        if op == "done":
            equal(payload, {"done": True}, "receiver terminal status")
            require(not list(self.events), "trailing receiver event")
            return
        at = payload.get("at")
        require(type(at) is int and self.at <= at and 0 <= seen-at <= SLACK, "receiver clock")
        self.at = at
        # The receiver's origin follows the observer's. Each reply narrows
        # its maximum offset, even for commands earlier in the transcript.
        self.upper = min(self.upper, seen-at+1)
        if commanded:
            self.lower = max(self.lower, sent-at)
        require(self.lower <= self.upper, "receiver reply before command")
        if op == "sealed":
            expected["limit"] = at+7_000_000
        equal(payload, dict(op=op, at=at, **expected), "receiver "+op)
        return sent

    def close(self, exit_us, cutoff):
        self.event("closed", reason="retry", partial=False)
        require(self.at < cutoff, "receiver closed after expiry")
        self.event("done")
        require(type(exit_us) is int and self.seen <= exit_us <= self.seen+SLACK,
                "receiver exit time")


def replay_receiver(row, raw, label):
    paths, _ = fixtures(row["sender"], label)
    lanes = {path["context"]: lane for lane, path in enumerate(paths)}
    rx = Receiver(row["receiver"])
    grant = GRANT
    frontier = compared = 0
    retained = anchor = sealed_seen = None
    timing = row["timing"]
    tx_offset = min(event["seen"]-event["at"] for event in timing["events"])+1
    for ingress, frame, following, onward in deliveries(raw):
        lane = lanes[frame[22:54]]
        pos = int.from_bytes(frame[62:70], "big")
        end = min(pos+CHUNK, TOTAL)
        duplicate = pos < frontier
        if duplicate:
            compared += end-pos
        frontier = max(frontier, end)
        ack = onward.hex() if onward[18] == 2 else ""
        sent = rx.event("data", commanded=True, lane=lane, p=end, f=frontier,
                        matches=int(duplicate), ack=ack)
        require(ingress <= sent and rx.at < grant, "DATA ingress or grant")
        delayed = row["case"] == "delayed" and lane == 1
        if delayed:
            require(sealed_seen is not None and ingress < sealed_seen+6_000_000,
                    "late arrival before scheduled delay")
            target = sealed_seen+6_200_000
        else:
            target = ingress
        require(target <= sent <= target+SLACK, "DATA dispatch")

        if end == TOTAL and lane == 0:
            # The observer reads the anchor before routing the primary ACK.
            rx.event("sealed")
            anchor = rx.at
            require(anchor < 200_000, "primary seal time")
            sealed_seen = rx.seen
            require(sealed_seen <= following, "ACK before seal")
            grant = check_clock.EXTENDED
            renewed = rx.event("granted", commanded=True, lane=1, until=grant)
            tx_grant = next(e for e in timing["events"] if e["op"] == "granted")
            require(2_500_000 <= renewed == timing["renewed"] <= 2_500_000+SLACK and
                    rx.seen <= min(tx_grant["seen"], tx_grant["at"]+tx_offset) and
                    rx.at < GRANT < grant <= rx.at+4_500_000, "receiver grant order")
        elif end == TOTAL:
            cutoff = grant
            if anchor is not None:
                cutoff = min(grant, anchor+7_000_000)
                retained = rx.at-anchor
                require(retained > 6_000_000 if delayed else retained < 6_000_000,
                        "receiver retention interval")
            rx.close(row["exit_us"], cutoff)
            require(row["exit_us"] <= following, "final ACK before receiver exit")
        else:
            require(rx.seen <= following, "next ingress before receiver reply")
    require(frontier == TOTAL and compared == row["compared_bytes"], "receiver byte accounting")
    return retained


def sender_intervals(timing, fault):
    cut = 20_480 if fault == "prefix7" else 40_960
    attempted, repeated = [e["at"] for e in timing["events"]
                           if e["op"] == "batch" and e["first"] == cut]
    accepted = next(e["at"] for e in timing["events"]
                    if e["op"] == "accepted" and e["end"] == min(cut+BATCH, TOTAL))
    return repeated-attempted, accepted-attempted


def audit(row, raw):
    fields(row, "schema sender case fault label accepted_acks compared_bytes file_sha256 "
                "trace outage timing receiver exit_us")
    source, case = row["sender"], row["case"]
    require(row["schema"] == "STREAM-012/trial/1" and source in ("python", "go") and
            case in CASES, "trial identity")
    fault = "prefix7" if case == "prefix7" else "final"
    require(type(row["label"]) is str and len(row["label"]) == 32, "run label")
    label = bytes.fromhex(row["label"])
    require(label.hex() == row["label"] and len(label) == 16, "run label")
    require(type(raw) is bytes and 0 < len(raw) < 500_000, "capture size")
    try:
        verified = check_clock.read_case(raw, source, fault, label, row["timing"])
    except InvalidTag as exc:
        raise ValueError("invalid payload") from exc
    trace = verified["trace"]
    expected = dict(fault=fault, accepted_acks=5, compared_bytes=8960 if fault == "prefix7" else 1,
                    file_sha256=trace["sha256"], trace=trace, outage=verified["outage"])
    equal({k: row[k] for k in expected}, expected, "sender or capture summary")
    retained = replay_receiver(row, raw, label)
    wait, recovery = sender_intervals(row["timing"], fault)
    return dict(sender=source, case=case, edges=trace["edges"], octets=trace["octets"],
                wait_us=wait, recovery_us=recovery, retained_us=retained,
                compared_bytes=row["compared_bytes"])


def read(folder, source, case):
    require(source in ("python", "go") and case in CASES, "case selection")
    path = Path(folder)/f"{source}-{case}"
    for item in (path.with_suffix(".json"), path.with_suffix(".pcap")):
        require(item.is_file() and not item.is_symlink(), "expected a regular file")
    try:
        row = document(bounded(path.with_suffix(".json"), 128*1024))
        require(type(row) is dict and (row.get("sender"), row.get("case")) == (source, case),
                "case filename")
        return audit(row, bounded(path.with_suffix(".pcap"), 499_999))
    except RecursionError as exc:
        raise ValueError("JSON nesting") from exc


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: audit12.py EVIDENCE_DIR SENDER CASE")
    try:
        print(json.dumps(read(*sys.argv[1:]), sort_keys=True))
    except (OSError, ValueError) as error:
        sys.exit(f"invalid STREAM-012 record: {error}")
