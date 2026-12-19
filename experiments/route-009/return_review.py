"""Read the public portion of a post-hold comparison. No worker code needed."""
from contextlib import ExitStack
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from path_review import _Paths, bounded, canonical, check, digest, document, path, view

SCHEMA = "IPvX/ROUTE-009/return/1"
FRAMES = {"timer": 218, "retain": 214, "refresh": 242}


def recording(filename):
    raw = bounded(Path(filename), 1 << 20)
    data = document(raw)
    check(canonical(data)+b"\n" == raw and set(data) == {"schema", "case", "primary", "roster", "frames"}
          and data["schema"] == SCHEMA, "post-hold record")
    i, case, rows = data["primary"], data["case"], data["frames"]
    check(type(i) is int and i in (0, 1) and case in FRAMES and type(rows) is list
          and len(rows) == FRAMES[case], "post-hold case")
    p, s, n = path(3, i), path(23, 0), 1+i
    with ExitStack() as stack:
        replay = _Paths(view(data["roster"]), rows, stack, nodes=p+s[1:-1])
        replay.run(p, s, n, "data")
        replay.choices(5250002, p, s, 8)
        if case == "timer":
            replay.exchange(5250002, n, 8, p, "data")
            replay.exchange(6250002, n, 8, s)
        else:
            replay.exchange(5250002, n, 8, s)
        if case == "refresh":
            replay.route(5375000, p)
            replay.route(5375000, p[::-1])
            replay.exchange(5500000, n, 9, p)
        lost = sum(row[1] == -1 for row in rows)
        check(len(replay.trace) == len(rows) == replay.received+lost
              and lost == 1+int(case == "timer") and replay.exchanges == 10+int(case == "refresh")
              and replay.queued == 0 and len(replay.sessions) == 14, "post-hold coverage")
        return dict(case=case, primary=i, frames=len(rows), lost=lost, exchanges=replay.exchanges,
                    trace=digest(canonical(replay.trace)).hex(), evidence=digest(raw).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: return_review.py FILE")
    print(canonical(recording(sys.argv[1])).decode("ascii"))
