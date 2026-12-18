"""Exercise the actual LC reader with the offline verified-head fixture."""
from dataclasses import replace
import json
import socket
import unittest
from unittest.mock import patch

from adapters.bcp02.codec import hx
from adapters.bcp02.store import Store
from bcp.wire import Reject
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
from lightclient.bcp02.tests.test_light import LightChain
from reader import (HERE, PROBE_SECONDS, READY_SECONDS, REG, WindowReader,
                    recheck_deployment, run6_binding)


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.chain = chain = LightChain()
        self.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
        self.enterContext(patch.object(LoopbackHTTP, "_exchange",
                                       lambda _, *args: chain.light_exchange(_, *args)))
        self.store = Store(":memory:", chain.light.fingerprint)
        self.addCleanup(self.store.close)
        self.adapter = LightAdapter(chain.light, self.store)
        self.cp = chain.points[chain.head]
        self.elapsed = 0
        self.reader = WindowReader(self.adapter, chain.selection,
                                   wall=lambda: self.cp.timestamp + 815 + self.elapsed,
                                   monotonic=lambda: self.elapsed)

    def poll(self, seconds, **kwargs):
        self.elapsed = seconds
        return self.reader.poll(clock_trusted=True, **kwargs)

    def current(self, seconds):
        self.elapsed = seconds
        return self.reader.current(clock_trusted=True)

    def test_schedule_matches_plan(self):
        config = json.loads((HERE / "protocol.json").read_text())
        s = config["state_source"]
        self.assertEqual(PROBE_SECONDS, s["refresh"]["probe_period_seconds"])
        self.assertEqual(READY_SECONDS, s["refresh"]["continuous_ready_read_period_seconds"])
        self.assertEqual(s["max_state_age_seconds"], 1800)
        self.assertFalse(s["read_mode_Q_allowed"])
        self.assertFalse(config["execution_performed"])
        self.assertIsNone(config["results"])

    def test_run6_pins_are_the_lc_profile_but_bootstrap_is_new(self):
        previous = json.loads((REG / "result.json").read_text())
        binary = bytes.fromhex(previous["helios_binary_sha256"])
        binding = run6_binding(checkpoint=b"x"*32, bootstrap=self.cp, binary_sha256=binary)
        self.assertEqual(hx(binding.profile), previous["profile"])
        with self.assertRaises(Reject):
            run6_binding(checkpoint=bytes.fromhex(previous["checkpoint"][2:]),
                         bootstrap=self.cp, binary_sha256=binary)
        with self.assertRaises(Reject):
            run6_binding(checkpoint=b"x"*32, bootstrap=self.cp, binary_sha256=b"z"*32)
        with self.assertRaises(Reject):
            recheck_deployment(replace(binding, runtime_hashes=tuple(reversed(binding.runtime_hashes))),
                               self.store, clock_trusted=True)

    def test_contract_only_read_checks_all_code_and_immutable_links_at_one_hash(self):
        # Replace only the deployment pins. This synthetic chain has no Sepolia state.
        with patch("reader.run6_binding", return_value=self.chain.light):
            cp = recheck_deployment(self.chain.light, self.store, clock_trusted=True,
                                    now=lambda: self.cp.timestamp + 10)
        self.assertEqual(cp, self.cp)
        calls = [(k, p[-1]) for k, p in self.chain.log if k in ("eth_call", "eth_getCode")]
        self.assertEqual([k for k, _ in calls], ["eth_getCode"]*3 + ["eth_call"]*3)
        self.assertTrue(all(t == {"blockHash": hx(cp.block_hash), "requireCanonical": True}
                            for _, t in calls))

    def test_wrong_runtime_stops_preflight(self):
        altered = replace(self.chain.light, runtime_hashes=(b"x"*32,)*3)
        store = Store(":memory:", altered.fingerprint)
        self.addCleanup(store.close)
        with patch("reader.run6_binding", return_value=altered), self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            recheck_deployment(altered, store, clock_trusted=True, now=lambda: self.cp.timestamp + 10)
        self.assertIsNone(store.get())

    def test_single_observed_cadence_replayed_with_a_missed_window(self):
        cadence = json.loads((REG / "protocol.json").read_text())["results"]["head_cadence"]
        interval = cadence["interval_seconds"]
        window = cadence["readable_window_seconds_per_interval"]
        reads = []
        for t in range(0, 800, PROBE_SECONDS):
            ready = t % interval < window and t // interval != 1
            self.chain.syncing = False if ready else {"currentBlock": "0x1"}
            if self.poll(t) is not None:
                reads.append(t)
        self.assertEqual(reads, [0, 770])
        # Returning the same checkpoint never makes it younger.
        self.current(985)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.current(986)

    def test_continuously_ready_and_early_calls(self):
        self.assertIsNotNone(self.poll(0))
        count = len(self.chain.log)
        self.assertIsNone(self.poll(4))
        self.assertEqual(len(self.chain.log), count)
        self.assertIsNone(self.poll(295))
        self.assertIsNotNone(self.poll(300))

    def test_n08_required_read_failure_never_serves_cached_state(self):
        self.poll(0)
        self.chain.syncing = {"currentBlock": "0x2"}
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.poll(6, confirmed_core_checkpoint=self.cp)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.current(7)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.current(986)
        self.chain.syncing = False
        with self.assertRaises(Reject):
            self.poll(987)

    def test_unsynced_bootstrap_and_malformed_probe(self):
        self.chain.syncing = {"currentBlock": "0x1"}
        self.assertIsNone(self.poll(0))
        with self.assertRaises(Reject):
            self.current(1)
        self.chain.syncing = 0
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.poll(5)

    def test_expired_packet_checkpoint_cannot_use_younger_latest(self):
        self.poll(0)
        self.chain.head = 2
        view = self.poll(5, packet_checkpoint=self.cp, confirmed_core_checkpoint=self.cp)
        self.assertGreater(view.latest.checkpoint.timestamp, self.cp.timestamp)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.current(986)

    def test_clock_loss_or_reversal_invalidates_cached_reads(self):
        self.poll(1)
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.current(0)
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.current(2)

    def test_cannot_read_with_untrusted_time(self):
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.reader.poll(clock_trusted=False)
        self.assertEqual(self.chain.log, [])
