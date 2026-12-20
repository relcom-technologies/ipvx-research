"""Reproducible delivery order and separate expected outcomes for STREAM-005."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-004"))
from schedule import BATCH, NODES, TOTAL, steps as baseline
from topology import path

LIMIT = 250_000
CASES = [(source, active, hold, mode, loss) for source in (1, 2) for active in (0, 1)
         for hold in ("data", "ack") for mode in ("keep", "data", "ack") for loss in ("one", "both")]


def name(source, active, hold, mode, loss):
    return f"{'ab'[source-1]}-{active}-{hold}-{mode}-{loss}"


def steps(source, active, hold, mode, loss):
    """The holding relay receives no post-hold instruction to admit or reject."""
    stream = baseline(source, active, hold, "keep")
    for n, step in stream:
        yield n, step
        if step["Op"] == "hold":
            break
    holder = (7, 27)[active]
    lanes = (path(3, 0, source), path(23, 0, source))
    route = lanes[active]
    index = route.index(holder)
    yield source, dict(Op="install")
    yield source, dict(Op="announce", Lane=active)
    for n in route[1:index-1]:
        yield n, dict(Op="update", Lane=active)
    yield route[index-1], dict(Op="omit", Lane=active, Kind=1)
    yield source, dict(Op="announce", Lane=1-active)
    for n in lanes[1-active][1:]:
        yield n, dict(Op="update", Lane=1-active)
    for n in reversed(route[index+1:-1]):
        omit = n == route[index+1] and loss == "both"
        yield n, dict(Op="omit" if omit else "back", Lane=active, Kind=2)
    yield holder, dict(Op="collect")
    if loss == "one":
        yield route[index-1], dict(Op="back", Lane=active, Kind=2)
    for n in NODES:
        yield n, dict(Op="probe")
    if mode != "keep":
        for i in range(2):
            yield source, dict(Op="send", Lane=i, First=2*BATCH)
    if mode == "keep" and loss == "one":
        for _, step in stream:
            if step["Op"] == "release":
                break
        yield from stream
    else:
        for n in NODES:
            yield n, dict(Op="finish")


def expected(args, n, step, installed):
    source, active, hold, mode, loss = args
    op = step["Op"]
    if op in ("install", "update", "back", "omit"):
        return "duplicate" if installed else mode
    if op == "collect":
        if loss == "both":
            return "expired"
        return "released" if mode == "keep" else "refused"
    if op in ("finish", "probe") and n == (7, 27)[active] and loss == "both":
        return "expired"
    if op == "finish":
        if mode != "keep":
            return "revoked"
        return "incomplete" if loss == "both" and n <= 2 else "complete"
    if op == "probe":
        return "allowed" if mode == "keep" else "denied"
    if op == "send" and installed and mode != "keep":
        return "denied"
    return "ok"
