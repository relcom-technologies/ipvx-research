"""Connect the L1 clock to local EVM state and actual relay decisions.

All event times, inclusion heights and finalized headers are synthetic. The
offline fixture supplies the transaction identifiers and contract results.
This tests local decisions only, without an interface, capture or live chain.
"""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from adapters.bcp02.codec import hexdata
from adapters.bcp02.store import Store
from bcp.wire import Reject, decode_ethernet, ethernet
from integration.bcp02.journal import BoundJournal
from integration.bcp02.runtime import AdapterCore
from integration.bcp02.tests.cycle_fixture import encryption, mac
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
import test_cycle_l as fixture
from test_cycle_l import A, R, B
from timeline import Timeline, TimelineError


class MemoryCycle(fixture.Cycle):
    ms = 0

    def open_node(self, n):
        self.chain = self.registry
        binding = self.chain.binding
        journal = self.journals[n] = BoundJournal(":memory:", binding.profile, n)
        store = self.stores[n] = Store(":memory:", binding.fingerprint)
        self.nodes[n] = AdapterCore(LightAdapter(binding, store), journal, self.chain.selection,
                                    n, mac(n), decryption_key=encryption(n))

    def clock(self):
        return dict(now=self.now, monotonic=self.ms / 1000, clock_trusted=True)

    def at(self, ms):
        if ms < self.ms:
            raise ValueError("clock reversal")
        self.ms = ms
        self.now = self.chain.points[1].timestamp + 120 + ms // 1000
        return ms


class L1CycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.CumulativeCases.setUpClass()
        cls.data = fixture.CumulativeCases.data

    def setUp(self):
        for target in ("socket.create_connection", "socket.socket.connect"):
            self.enterContext(patch(target, side_effect=AssertionError("network forbidden")))
        chain = self.chain = fixture.Registry(self.data)
        self.enterContext(patch.object(LoopbackHTTP, "_exchange",
                                       lambda conn, *args: chain.exchange(conn, *args)))
        x = self.x = MemoryCycle(".", chain)
        self.addCleanup(x.close)
        self.timeline = Timeline(x.at(0))
        # Reads and decisions take zero simulated time within each event.
        clock = SimpleNamespace(monotonic=lambda: x.ms / 1000)
        for module in ("integration.bcp02.runtime", "lightclient.bcp02.light", "adapters.bcp02.reader"):
            self.enterContext(patch(module + ".time", clock))
        store = Store(":memory:", chain.binding.fingerprint)
        self.addCleanup(store.close)
        self.reader = LightAdapter(chain.binding, store)
        self.assertEqual(self.read_head(), chain.points[1])

    def read_head(self):
        bundle = self.reader.read(self.chain.selection, now=self.x.now, clock_trusted=True)
        return bundle.view.latest.checkpoint

    def prepare(self, case):
        x = self.x
        x.handshake(A, R)
        if case == "N06":
            # The R-B link is already gone. Isolate the subsequent key change.
            with self.assertRaises(Reject) as before:
                x.receive(R, A, x.probe(), "N06-control")
            self.assertEqual(before.exception.code, "POLICY_DENIED")
            return A, x.probe()
        x.handshake(R, B)
        data = x.data(case)
        if case == "N07b":
            self.assertEqual(x.transfer(A, B, data).disposition, "NEW")
            self.assertEqual(x.trace[-2]["action"], "FORWARD")
            return B, x.probe(data)
        return A, data

    def change(self, delay, *, age=1_000, unavailable=False):
        x, chain, timeline = self.x, self.chain, self.timeline
        index = chain.head
        row = self.data["checked"][20 + index]
        case, tx = row["stage"], hexdata(row["transaction"])
        point = chain.points[index + 1]
        observed = index * 384_000
        timeline.submitted(x.at(observed - 300_000), case, tx)
        timeline.included(x.at(observed - 132_000), tx, point.number - 1)

        x.at(observed - age)
        peer, frame = self.prepare(case)
        raw = ethernet(mac(R), mac(peer), frame.encode())
        _, _, packet = decode_ethernet(raw, chain.binding.profile)
        self.assertEqual(packet.fields["checkpoint"], chain.points[index])
        self.assertEqual(x.journals[R].saved_checkpoint(), chain.points[index])

        x.at(observed - 500)
        chain.head += 1
        timeline.finalized(x.ms, point)
        x.at(observed - 100)
        timeline.accepted(x.ms, self.read_head())
        self.assertEqual(x.journals[R].saved_checkpoint(), chain.points[index])
        x.at(observed)
        timeline.observed(x.ms, x.state(R).latest.checkpoint)
        self.assertEqual(x.journals[R].saved_checkpoint(), point)

        if unavailable:
            chain.syncing = {"currentBlock": "0x1"}
        x.at(observed + delay)
        # Harness.receive records returned decisions, including the successful
        # forward above. Count only those following the changed state at R.
        start = len(x.trace)
        with self.assertRaises(Reject) as refusal:
            x.receive(R, peer, packet, case)
        self.assertEqual(x.trace[start:], [])
        self.reason = refusal.exception.code
        timeline.rejected(x.ms, node="R", kind=packet.kind, reason=self.reason,
                          checkpoint=x.journals[R].saved_checkpoint())
        forwards = sum(d["action"] == "FORWARD" for d in x.trace[start:])
        timeline.close_case(x.ms, forbidden_frames=forwards)
        return packet.kind, self.reason

    def test_three_changes_including_exact_deadline(self):
        self.assertEqual(self.change(20_000), (6, "POLICY_DENIED"))
        self.assertEqual(self.change(750), (5, "POLICY_DENIED"))
        self.assertEqual(self.change(1_250), (5, "KEY_REVOKED"))
        self.assertEqual(self.timeline.phase, "outage")
        self.assertEqual([(m.case, m.l1_ms, m.rejected - m.observed)
                          for m in self.timeline.measurements],
                         [("N07b", 320_000, 20_000), ("N07a", 300_750, 750),
                          ("N06", 301_250, 1_250)])

    def test_valid_refusal_one_ms_late(self):
        with self.assertRaisesRegex(TimelineError, "first rejection deadline"):
            self.change(20_001)
        self.assertEqual(self.reason, "POLICY_DENIED")
        self.assertEqual(self.timeline.measurements, [])

    def test_expired_frame_does_not_count(self):
        with self.assertRaisesRegex(TimelineError, "wrong refusal"):
            self.change(500, age=65_000)
        self.assertEqual(self.reason, "EXPIRED")
        self.assertEqual(self.timeline.measurements, [])

    def test_reader_failure_does_not_count(self):
        with self.assertRaisesRegex(TimelineError, "wrong refusal"):
            self.change(500, unavailable=True)
        self.assertEqual(self.reason, "STATE_UNAVAILABLE")
        self.assertEqual(self.timeline.measurements, [])
