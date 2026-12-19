"""A separate ROUTE-009 queue. Reschedule one original delivery, never copy a frame."""
from contextlib import contextmanager
from dataclasses import dataclass
from heapq import heappush
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import router_port as port
import mixed_mesh as mesh
from profile8 import FAIL, canonical, check
from bcp.wire import digest

SCHEMA = "IPvX/ROUTE-009/delay/1"
MODES = ("single", "passive", "cross")
KINDS = {"challenge": 2, "confirm": 3}
PHASES = ("pending", "installed", "forwarding")
PAIR = [7, 13]


@dataclass(frozen=True)
class Case:
    mode: str
    reply: str
    phase: str

    def __post_init__(self):
        check(self.mode in MODES and self.reply in KINDS and self.phase in PHASES, "schedule")

    @property
    def label(self):
        return "-".join((self.mode, self.reply, self.phase))

    @property
    def initiator(self):
        return 13 if self.mode == "passive" else 7

    @property
    def receiver(self):
        return self.initiator if self.reply == "challenge" else 20-self.initiator

    @property
    def normal(self):
        return 20_500_700 if self.reply == "challenge" else 20_500_800

    @property
    def arrival(self):
        return {"pending": self.normal + 3_199_950, "installed": 23_700_950,
                "forwarding": 25_410_000}[self.phase]


CASES = tuple(Case(mode, kind, phase) for mode in MODES for kind in KINDS for phase in PHASES)


@contextmanager
def schedule(case):
    # The original scheduler has a single heap with a serial tie-breaker.
    # Preserve serial, addresses and frame key. Disable the loss fixture
    # only in this isolated queue instance. Never edit the original packages.
    moved = []

    def enqueue(jobs, job):
        at, serial, target, action, arg = job
        if (action == "rx" and at == case.normal and target == case.receiver
                and arg[0] == 20-target):
            moved.append(arg[1])
            job = case.arrival, serial, target, action, arg
        heappush(jobs, job)

    with patch.object(mesh.queue, "heappush", enqueue), \
            patch.object(mesh, "fixture", lambda descriptor, router: router):
        yield
    check(len(moved) == 1, "wrong rescheduled delivery count")


def reference(case):
    samples = []
    with schedule(case):
        _, rows, wires = mesh.queue.simulate(case.mode, router=port.observed(PAIR, samples))
    return samples, mesh.trace(rows, wires)


def record(case, path):
    check(not path.exists() and not path.is_symlink(), "new file required")
    with schedule(case):
        data = port.record(case.mode, "pair")
    data.update(schema=SCHEMA, schedule=case.label)
    raw = canonical(data)+b"\n"
    check(len(raw) <= port.LIMIT, "record too large")
    with path.open("xb") as out:
        out.write(raw)
    # done means the queue finished. Acceptance is a separate offline decision.
    return dict(done=True, nodes=PAIR, mode=case.mode, schedule=case.label,
                restored=sorted(FAIL[case.mode]), evidence=digest(raw).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 5 and sys.argv[1] == "run" and sys.argv[3] == "pair", "arguments")
    port.send_value(record(Case(*sys.argv[2].split("-")), Path(sys.argv[4])))
