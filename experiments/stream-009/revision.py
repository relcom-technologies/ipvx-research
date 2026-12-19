"""Serialized IXO3 policy checks with a public synthetic registry."""
from copy import copy
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"stream-007"), str(HERE.parent/"stream-004")]
from native import NativeControl
from objects import checksum_for
import policy
from control import Control
from exchange import MemoryCircuit, OfflineControl
from mesh import elapsed
from topology import PEERS, PROFILE, check, path


LEASE_US = 4_500_000
CEILING_US = 190_000_000


class EthernetControl(NativeControl):
    """Authorize one command at a time on the supplied STREAM-010 circuit."""

    def __init__(self, source, circuit, stack):
        super().__init__(source, circuit, stack)
        self.report["schema"] = "STREAM-010/control/1"
        self.view = policy.synthetic(source, "base")
        self.gate = None
        self._grants = {}
        self._last_us = 0

    def us(self):
        # Match the worker commands' integer microsecond origin exactly.
        return time.monotonic_ns()//1000 - self.start//1000

    def _consistent(self):
        check(self.view is not None and self.view.packet == self.snap and
              set(self.cores) == set(PEERS) and
              all(core is not None and core.local_nft == n and core.state == self.view
                  for n, core in self.cores.items()), "inconsistent BCP view")
        now = self.us()
        check(type(now) is int and now >= self._last_us and
              (not self.observed or now >= self.observed[-1]), "controller clock")
        self.view.check(PROFILE, self.snap.checkpoint, elapsed(now)["now"])
        # Even a grant check at its exclusive expiry observes the clock.
        self._last_us = now

    def prepare(self, total, checksum):
        check(total == 40961 and checksum == checksum_for(total), "IXO3 policy fixture")
        self._consistent()
        lanes, size, digest = super().prepare(total, checksum)
        self.contexts = tuple(lane["context"] for lane in lanes)
        self.initial = policy.issue(self.source, self.contexts, "base")
        gate = policy.Gate(self.source, self.contexts, self.snap.checkpoint.encode(), policy.PUBLIC)
        check(gate.install(self.initial) == "base", "initial policy")
        self.gate = gate
        return lanes, size, digest

    def _active(self):
        self._consistent()
        check(self.gate is not None and self.gate.revision == self.view.latest.checkpoint.number
              and self.paths == [path(base, 0, self.source) for base in (3, 23)],
              "unbound controller")
        check(self.gate.allowed, "withdrawn connection")
        mode = "base" if self.gate.revision == 1 else "keep"
        check(self.view == policy.synthetic(self.source, mode) and
              all(policy.rights(self.source, mode)), "inconsistent permission")

    def install(self, raw):
        """Stage both checks before committing the successor to all cores."""
        self._active()
        candidate = copy(self.gate)
        mode = candidate.install(raw)
        # A signed projection alone cannot establish the synthetic state root.
        # Reconstruct both rules and the complete deterministic issuer record.
        view = policy.synthetic(self.source, mode)
        check(raw == policy.issue(self.source, self.contexts, mode) and
              view.packet == self.snap and candidate.revision == view.latest.checkpoint.number,
              "inconsistent synthetic projection")
        view.check(PROFILE, self.snap.checkpoint, elapsed(self.us())["now"])
        for core in self.cores.values():
            core.state = view
        self.view, self.gate = view, candidate
        # Keep previous deadlines to prevent revival. Their revision is stale.
        return mode

    def transmit(self, a, b, frame, expected):
        if self.gate is None or frame.kind != 4:
            return super().transmit(a, b, frame, expected)
        # Only post-opening advertisements may use the advanced latest view.
        # Core.receive still authenticates the link and signed suffix against
        # the pinned packet checkpoint and checks the latest policy.
        decision = Control.transmit(self, a, b, frame, expected)
        check(decision.frame.fields["checkpoint"] == self.snap.checkpoint and
              self.cores[b].state == self.view, "renewal checkpoint")
        return decision

    def renew(self, index):
        """Authorize both directions before publishing a revision-bound grant."""
        check(type(index) is int and index in (0, 1), "path index")
        self._active()
        revision, start = self.gate.revision, self.us()
        until = start + LEASE_US
        previous = self._grants.get(index)
        check(until <= CEILING_US and (previous is None or start < previous[1] < until),
              "invalid grant window")
        nodes = self.paths[index]
        before = len(self.frames)
        self._announce(nodes[::-1])
        self._announce(nodes)
        forward = self._choose(nodes[0], self.us(), 0, 144, via=nodes)
        reverse = self._choose(nodes[-1], self.us(), 1, (154, 186)[index], via=nodes[::-1])
        check(len(self.frames) == before + 14 and forward and forward.nodes == nodes and
              reverse and reverse.nodes == nodes[::-1], "incomplete renewal")
        self._active()
        end = self.us()
        check(self.gate.revision == revision and end < start+500_000 and
              (previous is None or end < previous[1]), "stale renewal")
        self._grants[index] = revision, until
        self.report["renewals"].append(dict(index=index, start_us=start, end_us=end))
        return start

    def permitted(self, index, grant_revision, until):
        """Check the latest actual grant for this lane at the controller clock."""
        if not (type(index) is int and index in (0, 1) and type(grant_revision) is int and
                type(until) is int and self._grants.get(index) == (grant_revision, until)):
            return False
        try:
            self._active()
        except ValueError:
            return False
        return self.gate.revision == grant_revision and self.us() < until <= CEILING_US


class RevisionControl(OfflineControl, EthernetControl):
    """STREAM-009 retains its in-memory links, synthetic clock and HELLO spacing."""

    def __init__(self, source, stack):
        super().__init__(source, MemoryCircuit(), stack)
        self.report["schema"] = "STREAM-009/control/1"
