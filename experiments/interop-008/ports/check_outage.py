"""Replay the four INTEROP-008 captures interrupted at the ingress of relay 7."""
from hashlib import sha256
from pathlib import Path
import sys

from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_frames
import check_links as links
from fixture import TOTAL, require


PLANNED = {
    ("python", "prefix7"): (319, 398_813),
    ("python", "final"): (276, 325_142),
    ("go", "prefix7"): (318, 397_395),
    ("go", "final"): (277, 325_312),
}


class Interrupted(check_frames.Trace):
    """Only the prescribed DATA or ACK ends early. The retry still has seven hops."""

    def __init__(self, raw, source, fault, label):
        super().__init__(raw, source, label)
        self.trigger = (0, 29_440) if fault == "prefix7" else (1, TOTAL)
        self.outage = None

    def group(self, lane, side, at, first, position, plain):
        if lane == 1 or (side, position) != self.trigger:
            return super().group(lane, side, at, first, position, plain)
        require(self.outage is None, "repeated interruption")
        path = self.paths[0]["nodes"]
        hops = (path[::-1] if side else path).index(7)
        frame = super().group(lane, side, at, first, position, plain, hops=hops)
        # Bind the reported stop to the entire last ingress, including its link HMAC.
        # The signal is a supervisor observation and cannot be inferred from traffic.
        self.outage = dict(node=7, signal=9, side=side, input_sha256=sha256(frame).hexdigest(),
                           offset=position, ingress_hop=hops-1)
        return frame


def read_case(raw, source, fault, label):
    trace = Interrupted(raw, source, fault, label)
    summary = check_frames.replay(trace, source, fault)
    require(trace.outage is not None, "missing interruption")
    require((summary["edges"], summary["octets"]) == PLANNED[source, fault], "outage counts")
    return dict(trace=summary, outage=trace.outage)


def audit(raw, source, fault, label):
    return read_case(raw, source, fault, label)["trace"]


def check(directory):
    """Validate captures and results before the driver writes the final link report."""
    return check_frames.check_results(directory, read_case)


def check_links(directory):
    verified = check(directory)
    frames, octets = links.reconcile(directory, "INTEROP-008/outage/1")
    require(verified == frames == 1_190 and octets == 1_446_662, "planned outage traffic")
    return frames, octets


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: check_outage.py EVIDENCE_FOLDER")
    try:
        count, size = check_links(Path(sys.argv[1]))
    except (OSError, InvalidTag, KeyError, TypeError, ValueError, RecursionError) as error:
        sys.exit(f"invalid outage evidence: {error}")
    print(f"{count} edge frames, {size} Ethernet bytes checked across 4 relay interruptions")
