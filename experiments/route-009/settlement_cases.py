"""Public schedule and the client-only input stream, without the answers."""
from dataclasses import dataclass
from itertools import product
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_contracts import BACKUP, PRIMARY
from profile8 import message

T = 6_750_000
UPDATE = 2_200_000
POLL = (1_999_999, 2_000_000, 2_000_001, UPDATE, 2_250_000, 2_400_000,
        2_500_000, 2_750_000, 4_100_000, 4_100_001)


@dataclass(frozen=True)
class Case:
    number: int
    src: int
    phase: int
    p: int
    b: int
    withdraw: bool

    @property
    def y(self):
        return "B" if 0 <= self.b <= 2_000_000 else "P"

    def nodes(self, branch):
        path = {"P": PRIMARY, "B": BACKUP}[branch]
        return path if self.src == 1 else path[::-1]

    def identifier(self, which):
        return message(self.src, {"X": 11, "Y": 12}[which])

    def arrivals(self):
        for at, which, branch, phase in sorted(((self.p, "X", "P", self.phase),
                                                (self.b, "X", "B", 2),
                                                (2_500_000, "Y", self.y, 2))):
            if at >= 0:
                refused = self.withdraw and at >= UPDATE
                yield [at, which, branch, phase, "POLICY_DENIED" if refused else "RECEIPT"]


def cases():
    matrix = product((1, 2), "PB", (1_999_999, 2_000_000, 2_000_001, 2_250_000, -1),
                     (1, 2), (False, True), (False, True))
    for n, (src, branch, at, phase, other, withdraw) in enumerate(matrix, 1):
        p = at if branch == "P" else (2_400_000 if other else -1)
        b = at if branch == "B" else (2_750_000 if other else -1)
        yield Case(n, src, phase, p, b, withdraw)


def client_events(case, arrivals):
    events = [(0, "START", "X"), (1_000_000, "RETRY", "X"), (2_100_000, "START", "Y")]
    events.extend((t, "ACCEPTED" if phase == 1 else "COMPLETED", which)
                  for t, which, _, phase, action in arrivals if action == "RECEIPT")
    events.extend((t, "TICK", "-") for t in POLL)
    for t, op, name in sorted(events, key=lambda event: event[0]):
        ident = "-" if name == "-" else case.identifier(name).hex()
        yield f"{case.number} {t} {op} {ident}\n"


def inputs():
    return "".join(line for c in cases() for line in client_events(c, c.arrivals())).encode("ascii")


if __name__ == "__main__":
    with Path(sys.argv[1]).open("xb") as dest:
        dest.write(inputs())
