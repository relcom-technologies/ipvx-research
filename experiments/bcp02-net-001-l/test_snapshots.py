from dataclasses import replace
import socket
import unittest
from unittest.mock import patch

from adapters.bcp02.binding import Selection
from adapters.bcp02.store import Store
from bcp.wire import Reject
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
from lightclient.bcp02.tests.test_light import LightChain
from snapshots import SnapshotPort


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.chain = chain = LightChain()
        self.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
        self.enterContext(patch.object(LoopbackHTTP, "_exchange",
                                       lambda _, *args: chain.light_exchange(_, *args)))
        self.store = Store(":memory:", chain.light.fingerprint)
        self.addCleanup(self.store.close)
        self.adapter = LightAdapter(chain.light, self.store)
        self.t = 0
        self.origin = chain.points[1].timestamp + 815
        self.port = self.open()
        self.cp = self.port.poll(clock_trusted=True)

    def open(self):
        return SnapshotPort(self.adapter, self.chain.selection,
                            wall=lambda: self.origin + self.t, monotonic=lambda: self.t)

    def read(self, **kw):
        return self.port.read(self.chain.selection, clock_trusted=True, now=self.origin + self.t, **kw)

    def test_strict_scope_and_durable_ancestry(self):
        self.assertEqual(self.read().request_count, 0)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.port.read(Selection(), now=self.origin, clock_trusted=True)
        other = replace(self.cp, state_root=b"f"*32)
        with self.assertRaisesRegex(Reject, "FINALITY_REQUIRED"):
            self.read(packet_checkpoint=other)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.read(confirmed_core_checkpoint=other)
        self.assertEqual(self.read().view.latest.checkpoint, self.cp)

    def test_restart_must_reverify_saved_ancestry_and_loses_old_packet_state(self):
        self.chain.head = 2
        self.port = self.open()
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.read()
        self.port.poll(clock_trusted=True, resume=self.cp)
        self.assertTrue(self.read(confirmed_core_checkpoint=self.cp).view.attestation.latest_extends_saved)
        with self.assertRaisesRegex(Reject, "FINALITY_REQUIRED"):
            self.read(packet_checkpoint=self.cp)

    def test_overdue_scheduler_cannot_serve_a_fresh_tip(self):
        self.t = 7
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.read()
        self.port.poll(clock_trusted=True)
        self.assertEqual(self.read().view.latest.checkpoint, self.cp)

    def test_old_c_expires_even_when_l_is_fresh(self):
        self.t = 986
        self.chain.head = 2
        self.port.poll(clock_trusted=True)
        self.assertEqual(self.read().view.latest.checkpoint, self.chain.points[2])
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.read(packet_checkpoint=self.cp)

    def test_historical_c_expires_on_elapsed_time_despite_lagging_utc(self):
        self.chain.head = 2
        self.t = 985
        latest = self.port.poll(clock_trusted=True)
        self.assertEqual(self.read(packet_checkpoint=self.cp).view.latest.checkpoint, latest)
        self.port._reader.wall = lambda: self.origin + 985
        self.t = 986
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.port.read(self.chain.selection, clock_trusted=True, now=self.origin+985,
                           packet_checkpoint=self.cp)
        result = self.port.read(self.chain.selection, clock_trusted=True, now=self.origin+985)
        self.assertEqual(result.view.packet.checkpoint, latest)

    def test_other_writer_invalidates_entire_chain(self):
        self.chain.head = 2
        self.adapter.read(self.chain.selection, now=self.origin, clock_trusted=True)
        for action in (self.read, lambda: self.port.poll(clock_trusted=True)):
            with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
                action()

    def test_n08_forces_read_and_retains_first_failure(self):
        self.chain.syncing = {"currentBlock": "0x1"}
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.port.poll(clock_trusted=True, barrier=True)
        self.chain.syncing = False
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.read()
        self.t = 986
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.read()

    def test_barrier_can_fail_to_block_helios_cached_read(self):
        self.assertEqual(self.port.poll(clock_trusted=True, barrier=True), self.cp)
