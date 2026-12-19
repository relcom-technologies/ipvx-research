"""Exercise the actual LC reader with the offline verified-head fixture."""
from dataclasses import replace
import json
import socket
import unittest
from unittest.mock import patch

from adapters.bcp02.codec import hx
from adapters.bcp02.store import Store
from bcp.wire import Reject
from diagnostics import TimedLoopback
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

    def test_diagnostics_preserve_checks_and_report_only_stages(self):
        events = []
        with patch("reader.run6_binding", return_value=self.chain.light):
            point = recheck_deployment(self.chain.light, self.store, clock_trusted=True,
                                       now=lambda: self.cp.timestamp + 10, diagnostic=events.append)
        self.assertEqual(point, self.cp)
        self.assertEqual(events[-1], {"event": "validation", "outcome": "accepted"})
        self.assertEqual(sum(r["count"] for r in events[:-1] if r["operation"] == "eth_getCode"), 3)
        self.assertNotIn(hx(point.block_hash), json.dumps(events))

    def test_rpc_failure_diagnostics_are_redacted_and_never_retried(self):
        events = []
        for outcome, response in (
                ("rpc_error", [{"jsonrpc":"2.0", "id":1, "error":{"message":"private detail"}}]),
                ("invalid_batch", []), ("transport_or_http_or_json", Reject("STATE_UNAVAILABLE"))):
            transport = TimedLoopback(self.chain.light.endpoint, events.append)
            with patch.object(LoopbackHTTP, "_exchange", side_effect=[response]) as exchange:
                with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
                    transport.batch([("eth_call", ["private parameter"])], 3.0)
                self.assertEqual(exchange.call_count, 1)
            self.assertEqual(events[-1]["outcome"], outcome)
        self.assertNotIn("private", json.dumps(events))

    def test_lost_readiness_is_distinct_from_rpc_failure(self):
        self.chain.syncing = {"currentBlock":"0x1"}
        events = []
        with patch("reader.run6_binding", return_value=self.chain.light), self.assertRaises(Reject):
            recheck_deployment(self.chain.light, self.store, clock_trusted=True,
                               now=lambda: self.cp.timestamp+10, diagnostic=events.append)
        self.assertEqual(events[-2]["outcome"], "not_ready")
        self.assertEqual(events[-1], {"event": "validation", "outcome": "STATE_UNAVAILABLE"})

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

    def test_accumulated_drift_survives_probes_and_is_latched(self):
        self.poll(0)
        self.reader.wall = lambda: self.cp.timestamp + 815
        self.current(3)
        self.assertIsNone(self.poll(5))
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.current(5.125)
        self.reader.wall = lambda: self.cp.timestamp + 815 + self.elapsed
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.poll(6)

    def test_window_expires_without_extending_a_repeated_read(self):
        self.reader.wall = lambda: self.cp.timestamp + 815.25 + min(self.elapsed, 985)
        first = self.poll(0)
        deadline = 985_750_000_000
        self.assertEqual(self.reader.current_window(clock_trusted=True), (first, deadline))
        self.assertEqual(self.poll(985.5), first)
        self.assertEqual(self.reader.current_window(clock_trusted=True), (first, deadline))
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.current(985.75)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.poll(985.75, confirmed_core_checkpoint=self.cp)

    def test_pair_uses_older_packet_and_a_forward_correction_is_sticky(self):
        self.poll(0)
        self.chain.head = 2
        self.reader.wall = lambda: self.cp.timestamp + 815 + self.elapsed + 2
        pair = self.poll(5, packet_checkpoint=self.cp)
        self.assertGreater(pair.latest.checkpoint.timestamp, self.cp.timestamp)
        self.reader.wall = lambda: self.cp.timestamp + 815 + self.elapsed
        self.current(6)
        self.assertEqual(self.reader.current_window(clock_trusted=True), (pair, 984_000_000_000))
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.current(984)
        self.assertEqual(self.poll(984).latest.checkpoint, self.chain.points[2])

    def test_failed_barrier_ages_latest_even_with_utc_lag(self):
        self.poll(0)
        self.reader.wall = lambda: self.cp.timestamp + 815 + min(self.elapsed, 985)
        self.chain.syncing = {"currentBlock": "0x2"}
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.poll(985, confirmed_core_checkpoint=self.cp)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.current(985)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.current(986)

    def test_expiry_during_full_read_prevents_return(self):
        self.poll(0)
        original = self.adapter.read

        def delayed(*args, **kwargs):
            bundle = original(*args, **kwargs)
            self.elapsed = 986
            return bundle

        self.reader.wall = lambda: self.cp.timestamp + 815 + min(self.elapsed, 985)
        with patch.object(self.adapter, "read", delayed), self.assertRaisesRegex(Reject, "STATE_STALE"):
            self.poll(985)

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
