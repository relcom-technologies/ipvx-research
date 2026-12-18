from dataclasses import replace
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

    def outage(self):
        for i, (case, (kind, code)) in enumerate(CHANGES.items()):
            t = i*1_030_000
            cp = self.change(i, t)
            m = self.run.rejected(t+1_020_000, node="R", kind=kind, reason=code, checkpoint=cp)
            self.assertEqual((m.l1_ms, m.case), (1_020_000, case))
            self.run.close_case(t+1_030_000, forbidden_frames=0)
        self.run.barrier(3_090_000, last_checkpoint=cp, utc=7800)

    def test_registered_limits_match(self):
        plan = json.loads(Path(__file__).with_name("protocol.json").read_text())
        self.assertEqual(list(CHANGES), plan["timing"]["state_change_order"])
        self.assertEqual(FINALITY_SECONDS, plan["timing"]["finality_wait_seconds_max"])
        self.assertEqual(LIMITS, {k: plan["limits"][k] for k in LIMITS})
        self.assertEqual(len(CHANGES)+1, LIMITS["finality_waits_max"])

    def test_active_excludes_only_waits_and_l1_includes_them(self):
        self.outage()
        self.run.outage_result(3_091_000, utc=7801, reason="STATE_UNAVAILABLE", emitted_frames=0)
        self.run.outage_result(4_091_000, utc=8801, reason="STATE_STALE", emitted_frames=0)
        self.assertEqual(self.run.phase, "finished")
        self.assertEqual(self.run.advance(4_091_000), 90_000)

    def test_exactly_1800_is_not_stale(self):
        self.outage()
        self.run.outage_result(3_091_000, utc=7801, reason="STATE_UNAVAILABLE", emitted_frames=0)
        with self.assertRaisesRegex(TimelineError, "expire"):
            self.run.outage_result(4_090_000, utc=8800, reason="STATE_STALE", emitted_frames=0)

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
            self.run.outage_result(3_095_000, utc=7805, reason="AVAILABLE", emitted_frames=0)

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
