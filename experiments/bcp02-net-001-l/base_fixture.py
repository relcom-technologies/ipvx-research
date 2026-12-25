"""Play the F scenarios in memory on the three NET-001-L state ports. Tests only.

The pinned F node is reused. It names nodes 1 and 2 and reads its own fixture
bank, so three methods and its state source are replaced here. The queue
delivers every frame at once and in order. It is no Ethernet link and no capture.
"""
from collections import deque
from contextlib import ExitStack
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from base_cases import portable
from bcp import build
from bcp.wire import Reject, digest, require, uint
from integration.bcp02.tests.cycle_fixture import encryption, signing
from runners.bcp02 import node as pinned
from runners.bcp02.common import NEIGHBORS, NODES, Events, sha
from runners.bcp02.node import Node, payload
from runners.bcp02.scenarios import SCRIPTS, observed
from runners.bcp02.verifier import tables

TICK = 0.05
IFINDEX = dict(a0=1, r0=2, r1=3, b0=4)


class LiveNode(Node):
    """The three F methods that name nodes 1 and 2, with the registered numbers instead."""

    def prepare(self, index=0):
        a, _, b = self.chain.selection.nfts
        size = {"P02": 568, "N01": 569}.get(self.case, 128)
        plain = payload(self.run, self.case, index, size)
        message = digest(f"{self.run}/{self.case}/{self.variant}/{index}".encode())
        if self.case != "N01":
            self.cores["a0"].stage(message, plain, b, **self.clock())
        self.events.emit("ISSUED", message_id_override=message.hex(), payload_sha256=sha(plain), ordinal=index,
                         payload_bytes=len(plain), variant=self.variant)
        path, edges = self.route("a0", b)
        sid = self.session("a0")
        frame = self.cores["a0"].prepare_data(
            plaintext=plain, path=path, edges=edges, connection=self.chain.connections["ab"], session=sid,
            sequence=self.seq(sid), message=message, packet_id=digest(message+b"data"), key=self.key,
            expires=self.clock()["now"]+60, **self.clock())
        self.last_data = frame
        return frame, plain

    def response(self, data, kind=6, phase=2, result=b"", message=None):
        a = self.chain.selection.nfts[0]
        f = data.fields
        path, edges = self.route("b0", a)
        sid = self.session("b0")
        msg = f["message"] if message is None else message
        plain = (build.receipt_plaintext(a, msg, f["request_hash"], phase, result) if kind == 6
                 else build.error_plaintext(a, msg, f["request_hash"], 18))
        return self.cores["b0"].send_packet(kind, plain, msg, os.urandom(32), f["request_hash"], path, edges,
                                            self.chain.connections["ba"], sid, self.seq(sid), self.key, **self.clock())

    def received_receipt(self, frame, plaintext):
        a, _, b = self.chain.selection.nfts
        message = frame.fields["message"]
        key = uint(a, 32), message
        row = self.journal.db.execute("SELECT phase,result FROM receipts WHERE source=? AND message=?", key).fetchone()
        if not row or row[0] != 2:
            return
        plain, = self.journal.db.execute("SELECT plaintext FROM requests WHERE source=? AND message=?", key).fetchone()
        require(row[1] == digest(digest(plain)), "INVALID_PAYLOAD")
        if frame.kind == 7 or plaintext[96] != 2:
            self.events.emit("RECEIPT_RETAINED", frame, result_matches=True, variant=self.variant)
            return
        self.events.emit("COMPLETED", frame, result_matches=True, variant=self.variant)
        if self.scheduler.pending and self.scheduler.pending["message"] == message:
            self.scheduler.finish(message)
            self.finished += 1
        if self.case == "N05" and not self.duplicates_sent:
            self.duplicates_sent = True
            self.retry_last()
        if self.case == "N10":
            try:
                self.cores["a0"].stage(message, plain+b"conflict", b, **self.clock())
            except Reject as err:
                self.events.emit("REJECT", frame, reject=err.code, variant=self.variant)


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
        by_role = {port: self.ids[role] for role, (_, ports) in NODES.items() for port in ports}
        for target, name, value in (
                (pinned, "NODES", {role: (self.ids[role], ports) for role, (_, ports) in NODES.items()}),
                (pinned, "NEIGHBORS", {p: (by_role[peer], peer) for p, (_, peer) in NEIGHBORS.items()}),
                (pinned, "FixtureChain", lambda state: state)):
            self.stack.enter_context(patch.object(target, name, value))
        self.stack.enter_context(patch("runners.bcp02.common.time",
                                       SimpleNamespace(time=self.wall, monotonic=self.monotonic)))
        for role in NODES:
            self.open(role)
        self._script = self.play(SCRIPTS[case])

    def open(self, role, *, defer=False):
        folder = self.directory / role
        folder.mkdir(exist_ok=True)
        state = SimpleNamespace(binding=self.ports[role].binding, selection=self.selection, mode="active",
                                connections=dict(zip(("ab", "ba"), self.selection.connections, strict=True)),
                                adapter=lambda store: self.ports[role])
        slot = "ARB".index(role) + 1
        key = dict(nft=self.ids[role], signing=signing(slot).private_bytes_raw().hex(),
                   encryption=encryption(slot).private_bytes_raw().hex())
        events = Events(folder / "events.jsonl", self.run_id, role, self.events.append)
        self.nodes[role] = LiveNode(role, self.run_id, self.case, state, key,
                                    {p: self.port(p) for p in NODES[role][1]}, events, self.clock,
                                    directory=folder, defer_handshake=defer)
        events.emit("READY", role="node", interfaces={p: IFINDEX[p] for p in NODES[role][1]})

    def port(self, name):
        peer = NEIGHBORS[name][1]
        target = next(role for role, (_, ports) in NODES.items() if peer in ports)
        return SimpleNamespace(ifindex=IFINDEX[name], send=lambda raw: self.queue.append((target, peer, raw)))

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
        return self.events, journals, self.relay_stopped
