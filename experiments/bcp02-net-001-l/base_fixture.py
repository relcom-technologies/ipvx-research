"""Play the F scenarios in memory on the three NET-001-L state ports. Tests only.

One process and one queue that delivers every frame at once and in order. This is
the fast variant for the many fault tests. process_fixture.py runs the same node
in separate processes. Its capture is a list kept beside the queue.
"""
from collections import deque
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from base_cases import portable
from integration.bcp02.tests.cycle_fixture import encryption, signing
from runners.bcp02 import node as pinned
from runners.bcp02.common import NEIGHBORS, NODES, Events
from runners.bcp02.scenarios import SCRIPTS, observed
from runners.bcp02.verifier import tables
from stand_node import LiveNode, live_state, numbering

TICK = 0.05
IFINDEX = dict(a0=1, r0=2, r1=3, b0=4)


class CaseLab:
    """One case at a time. The caller owns the clock and calls tick() after moving it by TICK."""

    def __init__(self, ports, selection, *, run_id, wall, monotonic):
        self.ports, self.selection, self.run_id = ports, selection, run_id
        self.wall, self.monotonic = wall, monotonic
        self.ids = dict(zip("ARB", selection.nfts, strict=True))
        self.stack = None

    def start(self, case):
        self.case, self.nodes, self.events, self.queue = case, {}, [], deque()
        self.relay_stopped, self.done = None, False
        self.stack = ExitStack()
        self.directory = Path(self.stack.enter_context(TemporaryDirectory()))
        self.frames = dict(L1=[], L2=[])
        self.ready = self.monotonic()
        self.stack.enter_context(patch.multiple(pinned, **numbering(self.selection)))
        self.stack.enter_context(patch("runners.bcp02.common.time",
                                       SimpleNamespace(time=self.wall, monotonic=self.monotonic)))
        for role in NODES:
            self.open(role)
        self._script = self.play(SCRIPTS[case])

    def open(self, role, *, defer=False):
        folder = self.directory / role
        folder.mkdir(exist_ok=True)
        slot = "ARB".index(role) + 1
        key = dict(nft=self.ids[role], signing=signing(slot).private_bytes_raw().hex(),
                   encryption=encryption(slot).private_bytes_raw().hex())
        events = Events(folder / "events.jsonl", self.run_id, role, self.events.append)
        self.nodes[role] = LiveNode(role, self.run_id, self.case, live_state(self.ports[role]), key,
                                    {p: self.port(p) for p in NODES[role][1]}, events, self.clock,
                                    directory=folder, defer_handshake=defer)
        events.emit("READY", role="node", interfaces={p: IFINDEX[p] for p in NODES[role][1]})

    def port(self, name):
        peer = NEIGHBORS[name][1]
        target = next(role for role, (_, ports) in NODES.items() if peer in ports)

        def send(raw):
            self.frames["L1" if name in ("a0", "r0") else "L2"].append([self.wall(), raw.hex()])
            self.queue.append((target, peer, raw))
        return SimpleNamespace(ifindex=IFINDEX[name], send=send)

    def clock(self):
        return dict(now=int(self.wall()), monotonic=self.monotonic(), clock_trusted=True)

    def close(self, role):
        self.nodes.pop(role).close()

    def play(self, script):
        """The steps of F's controller. Every yield lets one tick pass."""
        def until(condition, cursor=0):
            while not observed(self.events[cursor:], condition):
                yield

        for role in self.nodes:
            self.command(role, "START")
        yield from until("ROUTES")
        cursor = 0
        for target, stage in script:
            if target == "WAIT":
                yield from until(stage, cursor if stage == "N09-route" else 0)
            elif target == "STOP":
                self.close(stage)
                if stage == "R":
                    self.relay_stopped = self.monotonic()
            elif target == "RESTART":
                self.open(stage, defer=True)
                self.command(stage, "START")
            elif target != "BARRIER":
                if stage == "HANDSHAKE":
                    cursor = len(self.events)
                self.command(target, stage)
            yield
        end = self.monotonic() + 0.3
        while self.monotonic() < end:
            yield

    def command(self, role, stage):
        self.nodes[role].command(self.case + ":" + stage)

    def tick(self):
        if self.stack is None or self.done:
            return
        self.done = next(self._script, True) is True
        for node in list(self.nodes.values()):
            node.tick()
        for _ in range(500):
            if not self.queue:
                return
            role, port, raw = self.queue.popleft()
            if role in self.nodes:
                self.nodes[role].handle(port, raw)
        raise AssertionError("unbounded memory transport loop")

    def stop(self):
        for role in list(self.nodes):
            self.close(role)
        journals = {role: portable(tables(self.directory / role / "core.sqlite")) for role in NODES}
        self.stack.close()
        self.stack = None
        captures = {link: dict(ready=self.ready, packets=len(frames), drops=0, unfiltered=True, frames=frames)
                    for link, frames in self.frames.items()}
        return self.events, journals, self.relay_stopped, captures
