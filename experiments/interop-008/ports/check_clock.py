"""Replay INTEROP-008 relay stops against elapsed sender and observer clocks."""
from pathlib import Path
import sys

from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_frames
import check_links as links
from check_outage import Interrupted, PLANNED
from fixture import BATCH, CASES, FILES, GRANT, TOTAL, require


EXTENDED = 6_700_000
EVENT_FIELDS = {
    "batch": "op at seen lane first deadline",
    "accepted": "op at seen end digest",
    "granted": "op at seen lane until",
}


def timeline(timing, final):
    """Bound the unknown start offset using every observation of this sender."""
    links.fields(timing, "events stopped renewed finished")
    events = timing["events"]
    require(type(events) is list and len(events) == (12 if final else 11), "event count")
    require(type(timing["stopped"]) is int and type(timing["finished"]) is int, "observer times")
    if final:
        require(type(timing["renewed"]) is int and 2_500_000 <= timing["renewed"] < GRANT
                and timing["stopped"] < timing["renewed"], "renewal time")
    else:
        require(timing["renewed"] is None, "unexpected renewal")

    at = seen = 0
    offset = 150_000
    for event in events:
        require(type(event) is dict and type(event.get("op")) is str
                and event["op"] in EVENT_FIELDS, "event type")
        links.fields(event, EVENT_FIELDS[event["op"]])
        require(all(type(event[k]) is int for k in event.keys() - {"op", "digest"}),
                "event integers")
        require(at <= event["at"] and seen <= event["seen"], "event order")
        at, seen = event["at"], event["seen"]
        require(0 <= seen-at <= 150_000, "event delay")
        offset = min(offset, seen-at)
    require(seen < timing["finished"] <= 10_000_000, "completion time")
    # The observer started first. Even the quickest pipe reply includes the
    # start offset. Allow one microsecond for rounding across the two clocks.
    return iter(events), offset+1


def windows(source, fault, timing):
    """Assign each attempt its admissible observer interval, independent of PCAP."""
    require((source, fault) in CASES, "unknown scenario")
    final = fault == "final"
    events, offset = timeline(timing, final)
    stopped = timing["stopped"]
    cut = 40_960 if final else 20_480
    grants = [GRANT, GRANT]
    intervals = {}
    for lane, _, first in check_frames.schedule(fault):
        end = min(first+BATCH, TOTAL)
        batch = next(events)
        require(batch["op"] == "batch" and (batch["lane"], batch["first"]) == (lane, first),
                "batch order")
        require(batch["at"] < grants[lane], "batch grant")
        if lane == 1 and first == cut:
            limit = interrupted["at"] + (7_000_000 if final else 2_000_000)
            require(interrupted["deadline"] <= batch["at"] < limit, "retry time")
            require(stopped < min(batch["seen"], batch["at"]+offset), "stop after retry")
        else:
            limit = batch["at"] + (5_000_000 if end == TOTAL else 1_000_000)
        require(batch["deadline"] == limit, "batch deadline")

        if lane == 0 and first == cut:
            interrupted = batch
            require(batch["seen"] < stopped < min(limit+offset, GRANT), "stop time")
            last = stopped-1
            if final:
                grant = next(events)
                require(grant["op"] == "granted" and grant["lane"] == 1
                        and grant["until"] == EXTENDED, "alternate grant")
                require(grant["at"] < GRANT and EXTENDED-grant["at"] <= 4_500_000,
                        "grant lifetime")
                require(timing["renewed"] < grant["seen"]
                        and timing["renewed"] <= grant["at"]+offset, "grant order")
                grants[1] = EXTENDED
        else:
            ack = next(events)
            digest = FILES[source][1] if end == TOTAL else ""
            require(ack["op"] == "accepted" and ack["end"] == end and ack["digest"] == digest,
                    "accepted ACK")
            require(ack["at"] < min(limit, grants[lane]), "late ACK")
            # The last ingress precedes acceptance itself, even when the pipe is slow.
            last = min(ack["seen"]-1, ack["at"]+offset)
        intervals[lane, first] = batch["seen"], min(last, grants[lane]-1)
    return intervals


class Timed(Interrupted):
    def __init__(self, raw, source, fault, label, timing):
        super().__init__(raw, source, fault, label)
        self.intervals = windows(source, fault, timing)
        self.previous = 0

    def check_time(self, lane, first, at, observed):
        start, last = self.intervals[lane, first]
        require(self.previous <= observed and start < observed <= last, "ingress time")
        self.previous = observed


def read_case(raw, source, fault, label, timing):
    trace = Timed(raw, source, fault, label, timing)
    summary = check_frames.replay(trace, source, fault)
    require(trace.outage is not None, "missing interruption")
    require((summary["edges"], summary["octets"]) == PLANNED[source, fault], "outage counts")
    return dict(trace=summary, outage=trace.outage, timing=timing)


def audit(raw, source, fault, label, timing):
    return read_case(raw, source, fault, label, timing)["trace"]


def check(directory):
    return check_frames.check_results(directory, read_case, inputs=("timing",))


def check_links(directory):
    verified = check(directory)
    frames, octets = links.reconcile(directory, "INTEROP-008/clock/1")
    require(verified == frames == 1_190 and octets == 1_446_662, "planned clock traffic")
    return frames, octets


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_clock.py EVIDENCE_FOLDER")
    try:
        count, size = check_links(Path(sys.argv[1]))
    except (OSError, InvalidTag, KeyError, TypeError, ValueError, RecursionError) as error:
        sys.exit(f"invalid clock evidence: {error}")
    print(f"{count} edge frames, {size} Ethernet bytes checked across 4 timed interruptions")
