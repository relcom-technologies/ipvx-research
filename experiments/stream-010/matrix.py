"""One scheduled decision under two generations of IXO3 bulk grants."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-004"))
import schedule
from schedule import BATCH, CASES, NODES, TOTAL, name


def steps(source, active, hold, mode):
    checked = False
    for node, step in schedule.steps(source, active, hold, mode):
        if step["Op"] == "probe" and not checked:
            for n in NODES:
                yield n, dict(Op="stale")
            # The controller attempts both renewals after the last stale reply.
            if mode == "keep":
                for n in NODES:
                    yield n, dict(Op="regrant", Revision=2)
            checked = True
        yield node, step


def expected(step, mode, updated):
    if step["Op"] == "stale":
        return "stale"
    if step["Op"] == "regrant":
        return "ok"
    return schedule.expected(step, mode, updated)


def wire_totals(source, hold, mode):
    """Count all IXB2 and IXR4 Ethernet frames, including a stopped ingress."""
    notice = 14 * 461
    if mode == "keep":
        # Four eight-member batches, one last byte, five ACKs with one digest.
        return 280, (32 * 1418 + 139 + 4 * 138 + 170) * 7 + notice
    frames = 2 * 9 * 7 + 14
    octets = 2 * (8 * 1418 + 138) * 7 + notice
    distance = 3 if source == 1 else 4
    if hold == "data":
        return frames + 8 * distance, octets + 8 * distance * 1418
    return frames + 56 + (7 - distance), octets + 56 * 1418 + (7 - distance) * 138
