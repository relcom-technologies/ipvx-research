"""Public timing inputs for the ROUTE-009 publication exercise."""
from dataclasses import dataclass
from itertools import product
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_contracts import BACKUP, PRIMARY, check

T = 6_750_000
HOP = 10_000
NODES = tuple(sorted(PRIMARY+BACKUP[1:-1]))
CHANGES = ("enroll", "unused", "forward", "reverse")


@dataclass(frozen=True)
class Case:
    number: int
    src: int
    change: str
    updates: tuple

    @property
    def path(self):
        return PRIMARY if self.src == 1 else PRIMARY[::-1]

    def line(self):
        times = {n: t for t, n in self.updates}
        return " ".join(map(str, (self.number, self.src, self.change, *(times[n] for n in NODES))))+"\n"


def cases():
    matrix = product((1, 2), (1, -1), CHANGES, range(16), (0, 1))
    for number, (src, direction, change, step, offset) in enumerate(matrix, 1):
        p, b = (route[::1 if src == 1 else -1] for route in (PRIMARY, BACKUP))
        middle = tuple(n for pair in zip(p[1:-1], b[1:-1], strict=True) for n in pair)
        order = ((src,)+middle+(3-src,))[::direction]
        actor = (p+p[::-1])[step]
        first = T + step*HOP + offset - 4_000*order.index(actor)
        updates = tuple((first+4_000*i, n) for i, n in enumerate(order))
        check(first > 6_500_001 and updates[-1][0] < 7_000_000, "update range")
        yield Case(number, src, change, updates)


def inputs():
    return "".join(case.line() for case in cases()).encode("ascii")


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: propagation_cases.py NEW_INPUT")
    with Path(sys.argv[1]).open("xb") as dest:
        dest.write(inputs())
