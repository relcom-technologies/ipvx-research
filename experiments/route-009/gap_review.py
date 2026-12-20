"""Verify the public late-rejoin trace, including the last two announcements.

The recording can show a final exchange or its absence. It cannot establish
the local reason for that outcome, process state or decrypted delivery.
"""
from contextlib import ExitStack
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rejoin_review import _Rejoin, bounded, canonical, check, digest, document, route_path, view

SCHEMA = "IPvX/ROUTE-009/gap/1"
CASES = ("before", "equal", "after", "cancel", "withdraw", "clock")
REFRESH = 6_750_000


class _Gap(_Rejoin):
    def __init__(self, *args, case):
        super().__init__(*args)
        self.case = case

    def exchange(self, us, origin, j, nodes, loss=None):
        # Retain the late schedule through both signed refreshes. Neither
        # suffix from the original schedule runs at its original time.
        if us == 7_000_000:
            check((origin, j, loss) == (3-self.outbound[0], 1, None), "unexpected reverse exchange")
            return
        if us == 6_875_000:
            check((origin, j, loss) == (self.outbound[0], 11, None), "unexpected final block")
            if self.case != "before":
                return
            us = REFRESH
        super().exchange(us, origin, j, nodes, loss)


def recording(path):
    raw = bounded(Path(path), 1 << 20)
    data = document(raw)
    check(type(data) is dict and set(data) == {"schema", "primary", "backup", "mode", "case", "roster", "frames"}
          and data["schema"] == SCHEMA and canonical(data)+b"\n" == raw, "gap recording")
    i, j, mode, case = (data[key] for key in ("primary", "backup", "mode", "case"))
    check(type(i) is int and i == 1 and type(j) is int and j in (1, 2), "gap indices")
    check(mode in ("data", "receipt") and case in CASES, "gap case")
    rows = data["frames"]
    final = int(case == "before")
    expected = (264 if mode == "data" else 271) + 14*final
    check(type(rows) is list and len(rows) == expected, "gap frame count")
    primary, backup, origin = route_path(3, i), route_path(23, j), 1+(i+j) % 2
    with ExitStack() as stack:
        replay = _Gap(view(data["roster"]), rows, stack, primary, backup, origin, case=case)
        target = replay.rejoin(primary, backup, mode, "late")
        trace = replay.trace
        omitted = [row for row in trace if row[1] == -1]
        forward = route_path(3, i, origin if mode == "data" else 3-origin)
        check(len(omitted) == 1 and target == forward[4] and
              omitted[0][:5] == [2_250_000, -1, forward[3], target, 5 if mode == "data" else 6],
              "gap omission")
        check(len(trace) == len(rows) == replay.received+1 and not replay.waiting
              and replay.queued == 0 and replay.exchanges == 12+final and len(replay.sessions) == 16,
              "gap coverage")
        tail = [row for row in trace if row[0] >= REFRESH]
        check([row[4] for row in tail] == [4]*14 + ([5]*7 + [6]*7)*final
              and all(row[:2] == [REFRESH, REFRESH] for row in tail), "gap final delivery order")
        return dict(octets=sum(row[5] for row in trace), omitted=omitted[0][5],
                    primary=i, backup=j, mode=mode, case=case, origin=origin, target=target,
                    frames=len(rows), exchanges=replay.exchanges, lost=len(omitted),
                    trace=digest(canonical(trace)).hex(), evidence=digest(raw).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: gap_review.py RECORDING")
    print(canonical(recording(sys.argv[1])).decode("ascii"))
