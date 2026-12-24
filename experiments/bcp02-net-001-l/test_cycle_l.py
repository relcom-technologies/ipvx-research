"""Use Solidity results from a single EVM run at the light-client I/O boundary.

The header envelopes and elapsed times are synthetic. Signing keys are public
test vectors. No Sepolia requests, real Ether, sockets or capture claims.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from adapters.bcp02.binding import Selection
from adapters.bcp02.codec import hexdata, hx
from adapters.bcp02.store import Store
from bcp import build
from bcp.wire import Reject
from integration.bcp02.journal import BoundJournal
from integration.bcp02.runtime import AdapterCore
from integration.bcp02.tests.cycle_fixture import Harness, encryption, h, mac, signing
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
from lightclient.bcp02.tests.test_light import LightChain
from reader import WindowReader
from snapshots import SnapshotPort
from decision import check_copy
from review import encode
from test_decision import claimed
from state_pipe import PipePort, Publisher, SIZE, publication_fds

HERE = Path(__file__).resolve().parent
A, R, B = 1, 2, 3


@contextmanager
def fixture_process(args, inherited):
    code = ("import sys; sys.path.insert(0,sys.argv.pop(1)); "
            "import runpy; runpy.run_module('pipe_fixture', run_name='__main__')")
    child = subprocess.Popen([sys.executable, "-B", "-c", code, str(HERE), *map(str, args)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             cwd=HERE.parents[1], pass_fds=tuple(inherited))
    try:
        yield child
    finally:
        child.stdin.close()
        if child.poll() is None:
            child.kill()
        child.wait(timeout=10)
        child.stdout.close()


def drive(child, message):
    child.stdin.write(json.dumps(message).encode("ascii") + b"\n")
    child.stdin.flush()
    if not select.select([child.stdout], [], [], 10)[0]:
        raise TimeoutError("state process did not reply")
    return child.stdout.readline(200).decode("ascii").strip()


class Registry(LightChain):
    def __init__(self, data):
        super().__init__()
        self.data = data
        self.edges = {k: hexdata(v) for k, v in data["edges"].items()}
        self.connections = {k: hexdata(v) for k, v in data["connections"].items()}
        self.binding = replace(self.light, addresses=tuple(map(hexdata, data["addresses"])),
                               runtime_hashes=tuple(map(hexdata, data["hashes"])))
        self.selection = Selection((A, R, B), tuple(self.edges.values()), tuple(self.connections.values()))
        self.points = [self.points[0]]
        self.states = {}
        for stage in ("setup", "N07b", "N07a", "N06"):
            last = self.points[-1]
            cp = replace(last, number=last.number + 32, timestamp=last.timestamp + 384,
                         block_hash=h("synthetic block " + stage), state_root=h("synthetic state " + stage))
            self.points.append(cp)
            self.el[hx(cp.block_hash)] = dict(number=hex(cp.number), hash=hx(cp.block_hash),
                stateRoot=hx(cp.state_root), timestamp=hex(cp.timestamp), parentHash=hx(h("parent " + stage)))
            self.states[hx(cp.block_hash)] = data["stages"][stage]

    def exchange(self, transport, method, path, body, timeout):
        requests = json.loads(body)
        if not all(q["method"] in ("eth_call", "eth_getCode") for q in requests):
            return self.light_exchange(transport, method, path, body, timeout)
        replies = []
        for q in requests:
            target, pin = q["params"]
            assert set(pin) == {"blockHash", "requireCanonical"} and pin["requireCanonical"] is True
            reads = self.states[pin["blockHash"]]
            if q["method"] == "eth_getCode":
                result = self.data["codes"][target]
            else:
                result = reads[target["to"] + ":" + target["data"]]
            replies.append(dict(jsonrpc="2.0", id=q["id"], result=result))
        return replies[::-1]


class Cycle(Harness):
    def __init__(self, directory, registry):
        self.registry = registry
        super().__init__(directory)
        self.now = registry.points[2].timestamp + 780

    def open_node(self, n):
        self.chain = self.registry
        binding = self.chain.binding
        journal = self.journals[n] = BoundJournal(self.directory / f"core-{n}.sqlite", binding.profile, n)
        store = self.stores[n] = Store(self.directory / f"lc-{n}.sqlite", binding.fingerprint)
        self.nodes[n] = AdapterCore(LightAdapter(binding, store), journal, self.chain.selection,
                                    n, mac(n), decryption_key=encryption(n))

    def advance(self, seconds):
        self.mono += seconds
        self.now += seconds

    def clock(self):
        # AdapterCore includes actual read duration. Keep the synthetic
        # schedule as an offset, including explicit finality waits.
        tick = super().clock()
        tick["monotonic"] += time.monotonic()
        return tick

    def data(self, label):
        session = self.session(A, R)
        return self.nodes[A].prepare_data(plaintext=b"public test", path=(A, R, B),
            edges=tuple((self.chain.edges[k], 1) for k in ("ar", "rb")),
            connection=self.chain.connections["ab"], session=session, sequence=self.sequence(session, A),
            message=h("message " + label), packet_id=h("packet " + label), key=signing(A),
            expires=self.now + 60, **self.clock())

    def probe(self, data=None):
        """A valid receipt, or an intentionally unauthorized first-hop key probe."""
        reverse = data is not None
        src, dst, kind = (B, A, 6) if reverse else (A, B, 5)
        view = self.state(src).packet
        msg = data.fields["message"] if reverse else h("negative only")
        digest = data.fields["request_hash"] if reverse else None
        plain = build.receipt_plaintext(A, msg, digest, 1, b"") if reverse else b"negative only"
        session = self.session(src, R)
        return build.packet(self.chain.binding.profile, kind, view.checkpoint, view.nodes[src], view.nodes[dst],
            view.connections[self.chain.connections["ba" if reverse else "ab"]], msg, h("probe"), plain,
            (src, R, dst), tuple((self.chain.edges[k], 1) for k in (("br", "ra") if reverse else ("ar", "rb"))),
            session, self.sequence(session, src), 0, signing(src), signing(src), encryption(dst).public_key(),
            issued=self.now, expires=self.now + 60, request_hash=digest)

    def transfer(self, sender, destination, frame):
        relay = self.receive(R, sender, frame, "relay")
        assert relay.action == "FORWARD" and relay.plaintext is None
        session = self.session(R, destination)
        out = build.rewrap(relay.frame, session, self.sequence(session, R), 1, signing(R))
        assert out.fields["immutable"] == frame.fields["immutable"]
        return self.receive(destination, R, out, "destination")


class CumulativeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(subprocess.check_output(
            ["node", "--import", "./contracts/bcp02/test/offline.mjs", str(HERE / "capture.mjs")],
            cwd=HERE.parents[1], timeout=120))

    def setUp(self):
        for target in ("socket.create_connection", "socket.socket.connect"):
            self.enterContext(patch(target, side_effect=AssertionError("network forbidden")))
        chain = self.chain = Registry(self.data)
        self.enterContext(patch.object(LoopbackHTTP, "_exchange", lambda conn, *args: chain.exchange(conn, *args)))
        self.cycle = Cycle(self.enterContext(tempfile.TemporaryDirectory()), chain)
        self.addCleanup(self.cycle.close)

    def refusal(self, reason, fn, *args, **kwargs):
        with self.assertRaises(Reject) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, reason)

    def test_journal_replays_24_checked_evm_calls(self):
        # Replay the verified fixture digests with synthetic hours and fees.
        points = self.chain.points
        start = points[0].timestamp + 780
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        slot = claimed(directory, points[0], start, self.chain.binding.fingerprint)
        self.addCleanup(slot.close)
        for i, row in enumerate(self.data["checked"]):
            stage = row["stage"]
            n = max(0, i - 20)
            now = start + (i if i < 21 else 384 * n + 20)
            tx = hexdata(row["transaction"])
            slot.reserve(now, stage=stage, transaction=tx, gas=int(row["gas"]), fee_per_gas=int(row["fee"]))
            slot.included(now, transaction=tx, receipt=hexdata(row["receipt"]),
                          gas_used=int(row["used"]), gas_price=int(row["price"]), status=row["status"])
            if i >= 20:
                slot.observed(start + (n + 1) * 384, stage=stage, point=points[n + 1],
                              evidence=sha256(encode(self.data["stages"][stage])).digest())
        events = check_copy((directory / "public-fixture.jsonl").read_bytes(), slot.tip)
        self.assertEqual(len(events), 53)
        self.assertEqual([e["stage"] for e in events if e["event"] == "observed"],
                         ["setup", "N07b", "N07a", "N06"])
        self.assertEqual(events[-2]["spent_wei"], 480)
        with self.assertRaisesRegex(ValueError, "closed"):
            slot.reserve(now, stage="N06", transaction=tx, gas=50, fee_per_gas=2)

    def local_pipe(self):
        x = self.cycle
        scope = self.chain.selection
        source = SnapshotPort(x.nodes[A].adapter, scope, wall=lambda: x.now, monotonic=lambda: x.mono)
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        handle = os.fdopen(writer, "wb", buffering=0)
        self.addCleanup(handle.close)
        sender = Publisher(source, [writer])
        port = PipePort(reader, sender.public, self.chain.binding, scope,
                        wall=lambda: x.now, monotonic=lambda: x.mono)
        return sender, port, handle

    def pipe_read(self, port, **kwargs):
        return port.read(self.chain.selection, clock_trusted=True, now=self.cycle.now, **kwargs)

    def local_fanout(self):
        x = self.cycle
        scope = self.chain.selection
        source = SnapshotPort(x.nodes[A].adapter, scope, wall=lambda: x.now, monotonic=lambda: x.mono)
        publication, markers = self.enterContext(publication_fds())
        pipes = [os.pipe() for _ in markers]
        for read_fd, write_fd in pipes:
            self.addCleanup(os.close, read_fd)
            self.addCleanup(os.close, write_fd)
        sender = Publisher(source, [w for _, w in pipes], publication=publication)
        ports = {}
        for nft, (fd, _), marker in zip((A, R, B), pipes, markers):
            ports[nft] = PipePort(fd, sender.public, self.chain.binding, scope, publication=marker,
                                  wall=lambda: x.now, monotonic=lambda: x.mono)
        return sender, ports

    def test_second_marker_read_detects_a_concurrent_publication(self):
        sender, ports = self.local_fanout()
        first = sender.poll(clock_trusted=True)
        peer = ports[R]
        self.assertEqual(self.pipe_read(peer).view.latest.checkpoint, first)
        self.chain.head = 2
        self.cycle.advance(5)
        read_marker = peer._committed
        calls = 0

        def interleave():
            nonlocal calls
            calls += 1
            if calls == 2:
                sender.poll(clock_trusted=True, barrier=True)
            return read_marker()

        with patch.object(peer, "_committed", interleave):
            self.refusal("STATE_UNAVAILABLE", self.pipe_read, peer)
        self.assertEqual(calls, 2)
        for port in ports.values():
            # A and B have both records queued. R saw publication 1 previously.
            self.assertEqual(self.pipe_read(port).view.latest.checkpoint, self.chain.points[2])

    def test_prepared_receipt_waits_for_the_published_withdrawal(self):
        x = self.cycle
        sender, ports = self.local_fanout()
        for nft, port in ports.items():
            x.nodes[nft].adapter = port
        first = sender.poll(clock_trusted=True)
        x.handshake(A, R)
        x.handshake(R, B)
        data = x.data("before withdrawal")
        x.transfer(A, B, data)
        receipt = x.probe(data)
        self.chain.head = 2
        x.advance(5)
        publish = os.pwrite

        def before_commit(fd, marker, offset):
            self.refusal("STATE_UNAVAILABLE", x.receive, R, B, receipt, "pending")
            self.assertEqual(x.journals[R].saved_checkpoint(), first)
            return publish(fd, marker, offset)

        with patch("os.pwrite", side_effect=before_commit) as commit:
            sender.poll(clock_trusted=True, barrier=True)
        commit.assert_called_once()
        self.refusal("POLICY_DENIED", x.receive, R, B, receipt, "withdrawn")

    def test_suspension_at_last_marker_check_cannot_extend_the_lease(self):
        sender, ports = self.local_fanout()
        sender.poll(clock_trusted=True)
        peer = ports[A]
        self.cycle.advance(5)
        read_marker = peer._committed

        def resume_late():
            if peer._sequence == 1:
                self.cycle.advance(2)
            return read_marker()

        with patch.object(peer, "_committed", resume_late):
            self.refusal("STATE_UNAVAILABLE", self.pipe_read, peer)
        self.assertEqual(peer._sequence, 1)
        sender.poll(clock_trusted=True)
        self.assertEqual(self.pipe_read(peer).view.latest.checkpoint, self.chain.points[1])

    def test_partial_marker_and_missing_gate_never_authorize(self):
        sender, ports = self.local_fanout()
        self.refusal("STATE_UNAVAILABLE", Publisher, sender.port, sender.outputs)
        self.refusal("STATE_UNAVAILABLE", Publisher, sender.port, sender.outputs,
                     publication=ports[A].publication)
        with self.assertRaises(OSError):
            os.pwrite(ports[R].publication, b"x", 0)
        unguarded = PipePort(ports[A].fd, sender.public, self.chain.binding, self.chain.selection,
                             wall=lambda: self.cycle.now, monotonic=lambda: self.cycle.mono)
        sender.poll(clock_trusted=True)
        self.refusal("STATE_UNAVAILABLE", self.pipe_read, unguarded)
        for peer in (R, B):
            self.pipe_read(ports[peer])
        publish = os.pwrite
        with patch("os.pwrite", side_effect=lambda fd, record, at: publish(fd, record[:-1], at)):
            self.refusal("STATE_UNAVAILABLE", sender.poll, clock_trusted=True)
        self.refusal("STATE_UNAVAILABLE", sender.poll, clock_trusted=True)
        for peer in (R, B):
            self.refusal("STATE_UNAVAILABLE", self.pipe_read, ports[peer])
            self.assertEqual(ports[peer]._sequence, 1)

    def test_pipe_rejects_replay_changed_data_and_missing_record(self):
        for tag in ("replay", "gap", "tamper", "short", "wrong key", "wrong order"):
            with self.subTest(tag=tag):
                sender, port, handle = self.local_pipe()
                out = handle.fileno()
                sender.poll(clock_trusted=True)
                first = os.read(port.fd, SIZE)
                self.assertEqual(len(first), 1041)
                self.assertEqual(len(first), SIZE)
                if tag == "wrong key":
                    other, _, _ = self.local_pipe()
                    port = PipePort(port.fd, other.public, self.chain.binding, self.chain.selection,
                                    wall=lambda: self.cycle.now, monotonic=lambda: self.cycle.mono)
                if tag == "wrong order":
                    changed = replace(self.chain.selection, nfts=(3, 2, 1))
                    port = PipePort(port.fd, sender.public, self.chain.binding, changed,
                                    wall=lambda: self.cycle.now, monotonic=lambda: self.cycle.mono)
                if tag == "replay":
                    os.write(out, first)
                    self.pipe_read(port)
                if tag == "gap":
                    sender.poll(clock_trusted=True)
                else:
                    if tag == "tamper":
                        first = first[:80] + bytes([first[80] ^ 1]) + first[81:]
                    if tag == "short":
                        first = first[:-1]
                    os.write(out, first)
                reason = "STATE_CONFLICT" if tag in ("gap", "replay") else "STATE_UNAVAILABLE"
                def read():
                    return port.read(port.selection, clock_trusted=True, now=self.cycle.now)
                self.refusal(reason, read)
                sender.poll(clock_trusted=True)
                self.refusal(reason, read)

    def test_pipe_does_not_extend_probe_or_assume_restart_ancestry(self):
        sender, port, _ = self.local_pipe()
        self.refusal("STATE_UNAVAILABLE", self.pipe_read, port)
        first = sender.poll(clock_trusted=True)
        self.cycle.advance(4)
        sender.poll(clock_trusted=True)
        self.assertEqual(self.pipe_read(port).view, sender.port.read(
            port.selection, now=self.cycle.now, clock_trusted=True).view)
        self.cycle.advance(3)
        self.refusal("STATE_UNAVAILABLE", self.pipe_read, port)
        self.chain.syncing = {"currentBlock": "0x1"}
        self.assertEqual(sender.poll(clock_trusted=True), first)
        self.assertEqual(self.pipe_read(port).view.latest.checkpoint, first)
        self.refusal("STATE_UNAVAILABLE", self.pipe_read, port,
                     confirmed_core_checkpoint=self.chain.points[0])
        self.refusal("FINALITY_REQUIRED", self.pipe_read, port, packet_checkpoint=self.chain.points[0])

    def test_pipe_loses_writer_and_cannot_use_old_state(self):
        sender, port, writer = self.local_pipe()
        sender.poll(clock_trusted=True)
        self.pipe_read(port)
        writer.close()
        self.refusal("STATE_UNAVAILABLE", self.pipe_read, port)

    def test_pipe_clock_jump_is_terminal(self):
        sender, port, _ = self.local_pipe()
        sender.poll(clock_trusted=True)
        self.pipe_read(port)
        self.cycle.now += 6
        self.refusal("TIME_UNTRUSTED", self.pipe_read, port)
        self.cycle.now -= 6
        self.refusal("TIME_UNTRUSTED", self.pipe_read, port)

    def test_pipe_outage_code_applies_while_writer_remains_open(self):
        sender, port, _ = self.local_pipe()
        sender.poll(clock_trusted=True)
        self.pipe_read(port)
        self.chain.syncing = {"currentBlock": "0x1"}
        self.refusal("STATE_UNAVAILABLE", sender.poll, clock_trusted=True, barrier=True)
        self.refusal("STATE_UNAVAILABLE", self.pipe_read, port)
        self.chain.syncing = False
        self.refusal("STATE_UNAVAILABLE", sender.poll, clock_trusted=True)
        self.refusal("STATE_UNAVAILABLE", self.pipe_read, port)

    def test_pipe_forwards_latest_change_before_a_frame(self):
        sender, port, _ = self.local_pipe()
        first = sender.poll(clock_trusted=True)
        self.pipe_read(port)
        self.chain.head = 2
        self.cycle.advance(384)
        new = sender.poll(clock_trusted=True)
        view = self.pipe_read(port, packet_checkpoint=first, confirmed_core_checkpoint=first).view
        self.assertEqual(view.latest.checkpoint, new)
        self.assertEqual(view.packet.checkpoint, first)
        self.assertTrue(view.attestation.latest_extends_saved)
        self.assertEqual(view, sender.port.read(self.chain.selection, now=self.cycle.now, clock_trusted=True,
                         packet_checkpoint=first, confirmed_core_checkpoint=first).view)

    def test_reader_process_to_three_cores_and_n08(self):
        x = self.cycle
        ends = [os.pipe() for _ in range(3)]
        for read_fd, _ in ends:
            self.addCleanup(os.close, read_fd)
        outputs = [write_fd for _, write_fd in ends]
        publication, markers = self.enterContext(publication_fds())
        try:
            handles = [publication, *outputs]
            child = self.enterContext(fixture_process(handles, handles))
        finally:
            for fd in outputs:
                os.close(fd)

        key = bytes.fromhex(drive(child, self.data))
        for peer, (fd, _), marker in zip((A, R, B), ends, markers):
            x.nodes[peer].adapter = PipePort(fd, key, self.chain.binding, self.chain.selection,
                                             publication=marker,
                                             wall=lambda: x.now, monotonic=lambda: elapsed)

        def update(head, syncing=False):
            reply = drive(child, [x.now, elapsed, head, syncing, False])
            self.assertEqual(reply, self.chain.points[head].encode().hex())
            for peer in (A, R, B):
                self.assertEqual(x.state(peer).latest.checkpoint, self.chain.points[head])

        elapsed = 0
        with patch.object(LoopbackHTTP, "_exchange", side_effect=AssertionError("RPC in core")):
            update(1)
            x.handshake(A, R)
            x.handshake(R, B)
            data = x.data("pipe")
            self.assertEqual(x.transfer(A, B, data).plaintext, b"public test")
            self.assertEqual(x.transfer(B, A, x.probe(data)).disposition, "RECEIPT")
            # Move to a fresh session before the snapshot changes. The test
            # clock advances by 384 s while the cores are idle.
            for head, stage in [(2, "N07b"), (3, "N07a"), (4, "N06")]:
                x.advance(380)
                elapsed += 380
                update(head-1, syncing=True)
                x.handshake(A, R)
                if head < 4:
                    x.handshake(R, B)
                if head == 2:
                    data = x.data("last receipt")
                    x.transfer(A, B, data)
                    probe = x.probe(data)
                elif head == 3:
                    probe = x.data("last edge")
                else:
                    probe = x.probe()
                x.advance(5)
                elapsed += 5
                update(head)
                self.refusal("KEY_REVOKED" if head == 4 else "POLICY_DENIED",
                             x.receive, R, B if head == 2 else A, probe, stage)
            self.assertEqual(drive(child, [x.now, elapsed, 4, True, True]), "STATE_UNAVAILABLE")
            self.assertEqual(child.wait(timeout=5), 0)
            for peer in (A, R, B):
                self.refusal("STATE_UNAVAILABLE", x.state, peer)
            delta = self.chain.points[4].timestamp + 1801 - x.now
            x.advance(delta)
            elapsed += delta
            for peer in (A, R, B):
                self.refusal("STATE_STALE", x.state, peer)

    def test_separate_cores_during_and_after_each_possible_fanout_stop(self):
        chain = self.chain
        first, second = chain.points[1:3]
        now = self.cycle.now
        for stopped in (None, A, R, B, "writer"):
            with self.subTest(stopped=stopped), ExitStack() as children:
                reads, writes = [], []
                with ExitStack() as parent_fds:
                    for _ in (A, R, B):
                        r, w = os.pipe()
                        parent_fds.callback(os.close, r)
                        parent_fds.callback(os.close, w)
                        reads.append(r)
                        writes.append(w)
                    publication, markers = parent_fds.enter_context(publication_fds())
                    handles = [publication, *writes]
                    source = children.enter_context(fixture_process(["--staged", *handles], handles))
                    public = drive(source, self.data)
                    peers = {}
                    for nft, fd, marker in zip((A, R, B), reads, markers):
                        peer = children.enter_context(fixture_process(["--peer", fd, marker], [fd, marker]))
                        config = dict(public=public, profile=chain.binding.profile.hex(),
                                      binding=chain.binding.fingerprint.hex(), local_nft=nft,
                                      addresses=[a.hex() for a in chain.binding.addresses],
                                      nfts=chain.selection.nfts, edges=[e.hex() for e in chain.selection.edges],
                                      connections=[c.hex() for c in chain.selection.connections])
                        self.assertEqual(drive(peer, config), "ready")
                        peers[nft] = peer
                self.assertEqual(drive(source, [now, 0, 1, False, False]), first.encode().hex())
                for peer in peers.values():
                    # The prior lease still permits a normal read at t=5.
                    for elapsed in (0, 5):
                        self.assertEqual(json.loads(drive(peer, [now + elapsed, elapsed])),
                                         ["ACCEPT", first.number, first.number])
                if stopped in peers:
                    departed = peers.pop(stopped)
                    departed.stdin.close()
                    self.assertEqual(departed.wait(timeout=10), 0)
                reply = drive(source, [now + 5, 5, 2, False, True])
                unavailable = ["STATE_UNAVAILABLE", first.number, first.number]
                for position, nft in enumerate((A, R, B), 1):
                    self.assertEqual(reply, "failed" if nft == stopped else f"written {position}")
                    for peer in peers.values():
                        self.assertEqual(json.loads(drive(peer, [now + 5, 5])), unavailable)
                    if stopped == "writer" and position == 2:
                        source.kill()
                        self.assertLess(source.wait(timeout=10), 0)
                        break
                    reply = drive(source, "continue")
                    if nft == stopped:
                        break
                if stopped is None:
                    self.assertEqual(reply, second.encode().hex())
                elif stopped != "writer":
                    self.assertEqual(reply, "STATE_UNAVAILABLE")
                    self.assertEqual(source.wait(timeout=10), 0)
                expected = ["ACCEPT", second.number, second.number] if stopped is None else unavailable
                for peer in peers.values():
                    for elapsed in (5, 6):
                        self.assertEqual(json.loads(drive(peer, [now + elapsed, elapsed])), expected)
                if stopped is None:
                    # The complete marker survives writer exit. EOF on the
                    # individual pipes must still stop all cached uses.
                    source.stdin.close()
                    self.assertEqual(source.wait(timeout=10), 0)
                    for peer in peers.values():
                        self.assertEqual(json.loads(drive(peer, [now + 6, 6])),
                                         ["STATE_UNAVAILABLE", second.number, second.number])

    def test_delivery_and_cumulative_revocations(self):
        x = self.cycle
        x.handshake(A, R)
        x.handshake(R, B)
        data = x.data("control")
        self.assertEqual(x.transfer(A, B, data).plaintext, b"public test")
        self.assertEqual(x.transfer(B, A, x.probe(data)).disposition, "RECEIPT")
        data = x.data("N07b")
        self.assertEqual(x.transfer(A, B, data).disposition, "NEW")
        receipt = x.probe(data)
        self.chain.head = 2
        self.refusal("POLICY_DENIED", x.receive, R, B, receipt, "N07b")
        self.assertEqual(x.stores[R].get().execution, self.chain.points[2])

        x.advance(384)
        x.handshake(A, R)
        x.handshake(R, B)
        self.assertEqual(x.transfer(A, B, x.data("still allowed")).disposition, "NEW")
        frame = x.data("N07a")
        self.chain.head = 3
        self.refusal("POLICY_DENIED", x.receive, R, A, frame, "N07a")
        self.assertEqual(x.stores[R].get().execution, self.chain.points[3])

        x.advance(384)
        x.handshake(A, R)
        self.refusal("POLICY_DENIED", x.handshake, R, B)
        self.refusal("POLICY_DENIED", x.data, "blocked path")
        self.refusal("POLICY_DENIED", x.receive, R, A, x.probe(), "N06-control")
        frame = x.probe()
        self.chain.head = 4
        self.refusal("KEY_REVOKED", x.receive, R, A, frame, "N06")
        self.assertEqual(x.stores[R].get().execution, self.chain.points[4])

    def test_expired_frame_cannot_demonstrate_withdrawal(self):
        x = self.cycle
        x.handshake(A, R)
        data = x.data("too early")
        x.advance(65)
        self.chain.head = 3
        self.refusal("EXPIRED", x.receive, R, A, data, "expired")

    def test_core_uses_verified_cache_between_windows_and_checks_new_tip(self):
        x = self.cycle
        ports = []
        for node in x.nodes.values():
            node.adapter = SnapshotPort(node.adapter, self.chain.selection,
                                        wall=lambda: x.now, monotonic=lambda: x.mono)
            node.adapter.poll(clock_trusted=True)
            ports.append(node.adapter)
        x.advance(5)
        self.chain.syncing = {"currentBlock": "0x1"}
        for port in ports:
            self.assertIsNone(port.poll(clock_trusted=True))
        with patch.object(LoopbackHTTP, "_exchange", side_effect=AssertionError("RPC during forwarding")):
            x.handshake(A, R)
            x.handshake(R, B)
            data = x.data("syncing")
            self.assertEqual(x.transfer(A, B, data).disposition, "NEW")
            receipt = x.probe(data)
        self.chain.head = 2
        self.chain.syncing = False
        x.advance(5)
        self.assertEqual(x.nodes[R].adapter.poll(clock_trusted=True), self.chain.points[2])
        self.refusal("POLICY_DENIED", x.receive, R, B, receipt, "N07b-cached")

    def test_unavailable_then_stale(self):
        x = self.cycle
        node = x.nodes[R]
        reader = WindowReader(node.adapter, self.chain.selection, wall=lambda: x.now, monotonic=lambda: x.mono)
        cp = reader.poll(clock_trusted=True).latest.checkpoint
        self.chain.syncing = {"currentBlock": "0x1"}
        self.refusal("STATE_UNAVAILABLE", lambda: reader.poll(clock_trusted=True, confirmed_core_checkpoint=cp))
        x.advance(cp.timestamp + 1800 - x.now)
        self.refusal("STATE_UNAVAILABLE", lambda: reader.current(clock_trusted=True))
        x.advance(1)
        self.refusal("STATE_STALE", lambda: reader.current(clock_trusted=True))
