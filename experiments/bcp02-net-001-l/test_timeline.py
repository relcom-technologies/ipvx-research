from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import unittest

from bcp.wire import Checkpoint
from timeline import CHANGES, FINALITY_SECONDS, LIMITS, Timeline, TimelineError


class TimeTests(unittest.TestCase):
    def setUp(self):
        self.run = Timeline(0)
        self.cp = Checkpoint(200, b"a"*32, b"b"*32, 5000)

    def change(self, index, start, delay=1_000_000):
        case = tuple(CHANGES)[index]
        tx = bytes([index + 1])*32
        cp = replace(self.cp, number=200 + 10*index,
                     timestamp=self.cp.timestamp + 1000*index, block_hash=bytes([10 + index])*32)
        self.run.submitted(start, case, tx)
        self.run.included(start+1, tx, cp.number-2)
        self.run.finalized(start+delay-100, cp)
        self.run.accepted(start+delay-1, cp)
        self.run.observed(start+delay, cp)
        return cp

    def outage(self, **overrides):
        for i, (case, (kind, code)) in enumerate(CHANGES.items()):
            t = i*1_030_000
            cp = self.change(i, t)
            m = self.run.rejected(t+1_020_000, node="R", kind=kind, reason=code, checkpoint=cp)
            self.assertEqual((m.l1_ms, m.case), (1_020_000, case))
            self.run.close_case(t+1_030_000, forbidden_frames=0)
        params = dict(last_checkpoint=cp, utc=7800, rules_before=b"r"*32, reader_ready=True)
        self.run.barrier(3_090_000, **(params | overrides))

    def result(self, elapsed, reason, **overrides):
        params = dict(utc=7800+elapsed, reason=reason, emitted_frames=0, replacement_ids=0,
                      forced_reads=1, blocked_packets=2)
        self.run.outage_result(3_090_000+elapsed*1000, **(params | overrides))

    def restore(self, **overrides):
        params = dict(rules_after=b"r"*32, execution_reachable=True, consensus_reachable=True)
        self.run.restored(4_092_000, **(params | overrides))

    def test_registered_limits_match(self):
        plan = json.loads(Path(__file__).with_name("protocol.json").read_text())
        self.assertEqual(list(CHANGES), plan["timing"]["state_change_order"])
        self.assertEqual(FINALITY_SECONDS, plan["timing"]["finality_wait_seconds_max"])
        self.assertEqual(LIMITS, {k: plan["limits"][k] for k in LIMITS})
        self.assertEqual(len(CHANGES)+1, LIMITS["finality_waits_max"])

    def test_active_excludes_only_waits_and_l1_includes_them(self):
        self.outage()
        self.result(1, "STATE_UNAVAILABLE")
        self.result(1001, "STATE_STALE")
        self.assertEqual(self.run.phase, "restore")
        self.assertEqual(self.run.advance(4_091_000), 90_000)
        self.restore()
        self.assertEqual(self.run.phase, "finished")
        self.assertEqual(self.run.advance(4_092_000), 91_000)

    def test_exactly_1800_is_not_stale(self):
        self.outage()
        self.result(1, "STATE_UNAVAILABLE")
        with self.assertRaisesRegex(TimelineError, "expire"):
            self.result(1000, "STATE_STALE")

    def test_outage_requires_a_ready_reader_and_baseline(self):
        for bad in (dict(reader_ready=False), dict(rules_before=bytes(32)),
                    dict(last_checkpoint=replace(self.cp, number=221, timestamp=6999))):
            self.run = Timeline(0)
            with self.subTest(bad=bad), self.assertRaises(TimelineError):
                self.outage(**bad)

    def test_no_pass_with_ambient_failure_retry_traffic_or_replacement(self):
        for bad in (dict(forced_reads=2), dict(forced_reads=True), dict(blocked_packets=0),
                    dict(emitted_frames=1), dict(replacement_ids=1), dict(replacement_ids=False)):
            self.run = Timeline(0)
            self.outage()
            with self.subTest(bad=bad), self.assertRaises(TimelineError):
                self.result(1, "STATE_UNAVAILABLE", **bad)
            with self.assertRaises(TimelineError):
                self.result(2, "STATE_UNAVAILABLE")

    def test_outage_counters_cannot_reset(self):
        self.outage()
        self.result(1, "STATE_UNAVAILABLE")
        with self.assertRaisesRegex(TimelineError, "counter rollback"):
            self.result(1001, "STATE_STALE", blocked_packets=1)

    def test_expiry_alone_cannot_finish_the_experiment(self):
        for bad in (dict(rules_after=b"x"*32), dict(consensus_reachable=False),
                    dict(execution_reachable=False), dict(consensus_reachable=1)):
            self.run = Timeline(0)
            self.outage()
            self.result(1, "STATE_UNAVAILABLE")
            self.result(1001, "STATE_STALE")
            with self.subTest(bad=bad), self.assertRaises(TimelineError):
                self.restore(**bad)
            with self.assertRaises(TimelineError):
                self.restore()

    def test_cached_first_read_and_recovery_from_archived_rehearsal(self):
        # The response, per-peer counters and cleanup come from the local Linux
        # fixture. The UTC, checkpoint and monotonic origin below are test inputs.
        case = next(row for row in json.loads(
            (Path(__file__).parent / "n08/result.json").read_bytes()
        )["cases"] if row["case"] == "cached")
        baseline = sha256(b"[]").digest()
        self.outage(rules_before=baseline)
        drops = sum(case["packets_dropped_after_read"]) - sum(case["packets_dropped_before_read"])
        with self.assertRaisesRegex(TimelineError, "first outage read"):
            self.result(0, case["first"], forced_reads=case["forced_code_batches"], blocked_packets=drops)
        self.assertEqual(self.run.first_outage_read.reason, "AVAILABLE")
        self.assertEqual(self.run.first_outage_read.blocked_packets, 0)
        failure = self.run.failure
        recovery = self.run.restored(
            3_090_000 + case["barrier_and_cleanup_ms"],
            rules_after=sha256(json.dumps(case["rules_after"]).encode()).digest(),
            execution_reachable=case["peers_after"][0], consensus_reachable=case["peers_after"][1])
        self.assertTrue(recovery.verified)
        with self.assertRaises(TimelineError):
            self.result(1, "STATE_UNAVAILABLE")
        self.assertEqual(self.run.first_outage_read.reason, "AVAILABLE")
        self.assertEqual(self.run.failure, failure)
        self.assertNotEqual(self.run.phase, "finished")

    def test_recovery_failure_preserves_both_observations(self):
        self.outage()
        with self.assertRaises(TimelineError):
            self.result(1, "AVAILABLE")
        failure = self.run.failure
        with self.assertRaisesRegex(TimelineError, "upstream"):
            self.restore(consensus_reachable=False)
        self.assertFalse(self.run.recovery.verified)
        self.assertEqual(self.run.failure, failure)
        with self.assertRaisesRegex(TimelineError, "already recorded"):
            self.restore()
        self.assertFalse(self.run.recovery.consensus_reachable)

    def test_early_recovery_cannot_complete_outage(self):
        self.outage()
        with self.assertRaises(TimelineError):
            self.restore()
        self.assertTrue(self.run.recovery.verified)
        self.assertIsNone(self.run.first_outage_read)
        self.assertNotEqual(self.run.phase, "finished")

    def test_timeouts_are_latched_without_an_event(self):
        self.run.submitted(5000, "N07b", b"v"*32)
        self.assertEqual(self.run.advance(1_505_000), 5000)
        for t in (1_505_001, 1_506_000):
            with self.assertRaisesRegex(TimelineError, "finality"):
                self.run.advance(t)

    def test_rejection_clock_starts_at_relay_not_submission(self):
        self.change(0, 0)
        with self.assertRaisesRegex(TimelineError, "first rejection"):
            self.run.advance(1_020_001)

    def test_expired_frame_is_not_a_revocation(self):
        cp = self.change(0, 0)
        with self.assertRaisesRegex(TimelineError, "wrong refusal"):
            self.run.rejected(1_002_000, node="R", kind=6, reason="EXPIRED", checkpoint=cp)

    def test_forbidden_forward_overrides_correct_rejection(self):
        cp = self.change(0, 0)
        self.run.rejected(1_002_000, node="R", kind=6, reason="POLICY_DENIED", checkpoint=cp)
        with self.assertRaisesRegex(TimelineError, "forwarding"):
            self.run.close_case(1_003_000, forbidden_frames=1)

    def test_outage_without_loss_is_inconclusive(self):
        self.outage()
        with self.assertRaisesRegex(TimelineError, "first outage"):
            self.result(5, "AVAILABLE")

    def test_active_budget_wall_budget_and_invalid_clock(self):
        for t, reason in ((1_200_001, "active"), (7_200_001, "wall"), (-1, "clock"), (True, "clock")):
            with self.subTest(t=t), self.assertRaisesRegex(TimelineError, reason):
                Timeline(0).advance(t)

    def test_no_reorder_or_resubmission(self):
        with self.assertRaisesRegex(TimelineError, "order"):
            self.run.submitted(1, "N07a", b"x"*32)
        self.run = Timeline(0)
        self.run.submitted(1, "N07b", b"x"*32)
        with self.assertRaisesRegex(TimelineError, "included"):
            self.run.submitted(2, "N07b", b"x"*32)
