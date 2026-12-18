"""Use Solidity results from a single EVM run at the light-client I/O boundary.

The header envelopes and elapsed times are synthetic. Signing keys are public
test vectors. No Sepolia requests, real Ether, sockets or capture claims.
"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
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

HERE = Path(__file__).resolve().parent
A, R, B = 1, 2, 3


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

    def refusal(self, reason, fn, *args):
        with self.assertRaises(Reject) as caught:
            fn(*args)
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
