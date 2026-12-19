"""Use retained 012 frames and disposable local clocks without running a deployment."""
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest

from timesource13 import Sources
from worker13 import Worker, evaluate
from bootstrap import BODY, DOMAIN, digest
import provision


class WorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = Path(__file__).resolve().parents[1] / "bootstrap-012/evidence/chain-1.json"
        doc = json.loads(evidence.read_bytes())
        cls.local = bytes.fromhex(doc["local"])
        cls.profile = provision.parse(cls.local).profile
        cls.frames = {i: bytes.fromhex(pair[0]) for i, pair in enumerate(doc["updates"], 1)}
        cls.heads = {i: digest(DOMAIN + frame[22:22+BODY.size]) for i, frame in cls.frames.items()}
        cls.sources = Sources(cls.profile)
        cls.sources.__enter__()
        cls.addClassCleanup(cls.sources.__exit__, None, None, None)

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "clock.db"
        self.open_worker(True)

    def open_worker(self, create=False):
        if not create:
            self.w.ledger.close()
        self.w = Worker(self.path, self.local, 3, self.sources.keys, create)
        self.addCleanup(self.w.ledger.close)

    def put(self, height):
        self.w.call(dict(op="put", tick=self.w.tick, frame=self.frames[height].hex()))

    def replies(self, q, height, low, high=None):
        return [self.sources.answer(i, q, height, self.heads[height], low,
                                    low if high is None else high) for i in (4, 1, 3)]

    def observe(self, height, low, high=None, rtt=0):
        replies = self.replies(self.w.begin(), height, low, high)
        self.w.step(self.w.tick + rtt)
        self.assertEqual(self.w.finish(replies), "ACCEPT")

    def check(self, tick, guard, interval=None):
        result = self.w.call(dict(op="check", tick=tick))
        self.assertEqual(result["guard"], guard)
        self.assertEqual(result["interval"], interval)
        return result["ledger"]

    def test_cold_restart_and_persistent_lower_bound(self):
        self.put(1)
        self.check(0, "UNAVAILABLE")
        self.observe(1, 700, 750)
        saved = self.check(200, "ACTIVE", [900, 950])
        self.assertEqual(saved["floor"], 900)
        self.open_worker()
        self.assertEqual(self.check(0, "UNAVAILABLE"), saved)
        self.assertEqual(self.w.finish(self.replies(self.w.begin(), 1, 899, 950)), "REJECT")
        self.assertEqual(self.check(0, "UNAVAILABLE"), saved)
        self.observe(1, 900)
        self.check(0, "ACTIVE", [900, 900])

    def test_each_request_is_consumed_on_success_or_failure(self):
        self.put(1)
        first = bytes.fromhex(self.w.call(dict(op="begin", tick=0)))
        self.assertEqual(first[:37], b"IQT3" + self.profile + b"\x03")
        old = self.replies(first, 1, 100)
        cmd = dict(op="finish", tick=0, replies=[r.hex() for r in old])
        self.assertEqual(self.w.call(cmd), "ACCEPT")
        self.check(0, "ACTIVE", [100, 100])
        self.assertEqual(self.w.call(cmd), "NO_REQUEST")
        self.check(0, "UNAVAILABLE")
        second = self.w.begin()
        self.assertNotEqual(first, second)
        self.assertEqual(self.w.finish(old), "REJECT")
        self.assertEqual(self.w.finish(self.replies(second, 1, 100)), "NO_REQUEST")
        for invalid in (old[:2], old * 2, [b""], None):
            self.w.begin()
            self.assertEqual(self.w.finish(invalid), "REJECT")
            self.assertEqual(self.w.finish(old), "NO_REQUEST")
        self.observe(1, 100)
        self.w.begin()
        self.check(0, "UNAVAILABLE")

    def test_bad_ticks_discard_anchor_and_pending_round(self):
        self.put(1)
        self.w.step(5)
        for tick in (4, True, 5.0, 30001):
            self.observe(1, 10)
            with self.assertRaisesRegex(ValueError, "monotonic"):
                self.w.step(tick)
            self.check(5, "UNAVAILABLE")
            replies = self.replies(self.w.begin(), 1, 10)
            with self.assertRaisesRegex(ValueError, "monotonic"):
                self.w.step(tick)
            self.assertEqual(self.w.finish(replies), "NO_REQUEST")

    def test_lower_edge_is_inclusive_and_upper_edge_exclusive(self):
        self.put(1)
        self.put(2)  # 012 chain 1, H2 covers [3000, 7500) ms
        self.observe(2, 2999, 3009)
        self.check(0, "UNAVAILABLE", [2999, 3009])
        self.check(1, "ACTIVE", [3000, 3010])
        self.check(4490, "ACTIVE", [7489, 7499])
        self.check(4491, "EXPIRED", [7490, 7500])
        self.check(5000, "EXPIRED", [7999, 8009])
        self.check(5001, "UNAVAILABLE")

    def test_round_trip_and_maximum_time(self):
        self.put(1)
        self.observe(1, 4249, rtt=250)
        self.check(250, "ACTIVE", [4249, 4499])
        self.check(251, "EXPIRED", [4250, 4500])
        replies = self.replies(self.w.begin(), 1, 4250)
        self.w.step(502)
        self.assertEqual(self.w.finish(replies), "REJECT")
        self.check(502, "UNAVAILABLE")
        self.observe(1, 29999, 30000)
        self.check(502, "EXPIRED", [29999, 30000])
        self.check(503, "UNAVAILABLE")

    def test_attestation_cannot_install_or_skip_a_record(self):
        self.observe(1, 0)
        state = self.check(0, "UNAVAILABLE", [0, 0])
        self.assertEqual((state["installed"], state["attested"]), (0, 1))
        self.put(1)
        self.check(0, "ACTIVE", [0, 0])
        self.put(3)
        self.check(0, "UNAVAILABLE", [0, 0])
        self.observe(3, 5000)
        state = self.check(0, "UNAVAILABLE", [5000, 5000])
        self.assertEqual((state["installed"], state["target"], state["attested"]), (1, 3, 3))
        self.open_worker()
        self.assertEqual(self.check(0, "UNAVAILABLE"), state)
        self.assertEqual(self.w.finish(self.replies(self.w.begin(), 2, 5001)), "HEAD_REGRESSION")
        self.assertEqual(self.check(0, "UNAVAILABLE"), state)
        self.observe(3, 5000)
        self.put(2)
        self.check(0, "UNAVAILABLE", [5000, 5000])
        self.put(3)
        self.check(0, "ACTIVE", [5000, 5000])

    def test_equal_height_needs_matching_identity(self):
        self.put(1)
        q = self.w.begin()
        replies = [self.sources.answer(i, q, 1, self.heads[2], 0, 0) for i in (1, 2, 3)]
        self.assertEqual(self.w.finish(replies), "ACCEPT")
        saved = self.check(0, "UNAVAILABLE", [0, 0])
        self.assertEqual(self.w.finish(self.replies(self.w.begin(), 1, 1)), "HEAD_REGRESSION")
        self.assertEqual(self.check(0, "UNAVAILABLE"), saved)

    def test_estimator_encloses_all_viable_intersections(self):
        q = self.w.begin()

        def estimate(intervals, rtt=0, age=0, floor=0):
            timing = pack(">HHHB", rtt, age, floor, len(intervals))
            replies = [self.sources.answer(i, q, 1, self.heads[1], lo, hi)
                       for i, (lo, hi) in enumerate(intervals, 1)]
            return evaluate(b"IXT3" + self.sources.keys + q + timing + b"".join(replies))

        head = b"\x01" + self.heads[1]
        self.assertEqual(estimate([(0, 5), (5, 11), (11, 12)]), head + pack(">HH", 5, 11))
        self.assertEqual(estimate([(100, 110), (101, 120), (105, 108), (900, 900)]),
                         head + pack(">HH", 105, 108))
        same = [(24750, 24750)] * 3
        self.assertEqual(estimate(same, 250, 5000, 29750), head + pack(">HH", 29750, 30000))
        for args in [(same, 251), (same, 0, 5001), (same, 250, 5000, 29751),
                     ([(24751, 24751)] * 3, 250, 5000), ([(0, 0), (1, 1), (2, 2)],),
                     ([(0, 1)] * 2 + [(2, 3)] * 2,)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                estimate(*args)

    def test_signed_replies_must_bind_one_request_and_head(self):
        q = self.w.begin()
        prefix = b"IXT3" + self.sources.keys + q + pack(">HHHB", 0, 0, 0, 3)
        a, b, c = self.replies(q, 1, 0)
        good = prefix + a + b + c
        other = self.sources.answer(3, q, 2, self.heads[2], 0, 0)
        wrong = self.sources.answer(3, q, 1, self.heads[2], 0, 0)
        for raw in (good[:-1], good + b"x", prefix + a + b + a, prefix + a + b + other,
                    prefix + a + b + wrong, good[:168] + b"\x04" + good[169:],
                    good[:4] + good[36:68] + good[36:], good[:4] + bytes(32) + good[36:]):
            with self.assertRaises(ValueError):
                evaluate(raw)


if __name__ == "__main__":
    unittest.main()
