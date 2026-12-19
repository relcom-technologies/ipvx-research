"""Predeclared trial matrix and deterministic execution order."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"route-003"))
from topology import path

TOTAL, BATCH = 40961, 10240
CASES = [(source, active, hold, mode) for source in (1, 2) for active in (0, 1)
         for hold in ("data", "ack") for mode in ("keep", "data", "ack")]
NODES = sorted(set(path(3, 0)+path(23, 0)))


def name(source, active, hold, mode):
    return f"{'ab'[source-1]}-{active}-{hold}-{mode}"


def steps(source, active, hold, mode):
    """Emit the lab's local stop points. A command never supplies the expected decision."""
    lanes = (path(3, 0, source), path(23, 0, source))
    target = 3-source
    relay = (7, 27)[active]
    for node in NODES:
        yield node, dict(Op="start")
    for first in range(0, TOTAL, BATCH):
        lane = active if first else 0
        route = lanes[lane]
        p = dict(Lane=lane, First=first)
        yield source, dict(Op="send", **p)
        for kind, sequence in enumerate((route, route[::-1]), 1):
            for node in sequence[1:-1]:
                pause = first == 2*BATCH and node == relay and kind == (1 if hold == "data" else 2)
                if not pause:
                    yield node, dict(Op="pass", Kind=kind, **p)
                    continue
                yield node, dict(Op="hold", Kind=kind, **p)
                yield source, dict(Op="install")
                for i, selected in enumerate(lanes):
                    yield source, dict(Op="announce", Lane=i)
                    for n in selected[1:]:
                        yield n, dict(Op="update", Lane=i)
                for n in NODES:
                    yield n, dict(Op="probe")
                yield node, dict(Op="release")
                if mode != "keep":
                    for i in range(2):
                        yield source, dict(Op="send", Lane=i, First=first)
                    for n in NODES:
                        yield n, dict(Op="finish")
                    return
            if kind == 1:
                yield target, dict(Op="deliver", **p)
            else:
                yield source, dict(Op="receipt", **p)
    for n in NODES:
        yield n, dict(Op="finish")


def expected(cmd, mode, updated):
    op = cmd["Op"]
    if op in ("install", "update"):
        return "duplicate" if updated else mode
    if op == "probe":
        return "allowed" if mode == "keep" else "denied"
    if op == "finish":
        return "complete" if mode == "keep" else "revoked"
    if updated and op in ("release", "send") and mode != "keep":
        return "denied"
    return "ok"
