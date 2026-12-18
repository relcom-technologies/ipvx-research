import unittest
from unittest.mock import patch

from bcp.wire import Reject
from lightclient.bcp02.tests.test_light import LightChain
import observe


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.elapsed = 0
        self.chain = LightChain()
        self.start = self.chain.points[1].timestamp + 100
        self.probe = self.enterContext(patch.object(observe.LoopbackHTTP, "batch"))
        self.enterContext(patch.object(observe, "bootstrap", return_value=self.chain.points[0]))
        self.enterContext(patch.object(observe, "run6_binding", return_value=self.chain.light))
        self.read = self.enterContext(patch.object(observe, "recheck_deployment", return_value=self.chain.points[1]))

    def wait(self, seconds):
        self.elapsed += seconds

    def sample(self, **kw):
        return observe.observe(b"x"*32, b"y"*32, emit=self.events.append, clock_trusted=True,
                               wall=lambda: self.start+self.elapsed,
                               monotonic=lambda: self.elapsed, sleep=self.wait, **kw)

    def test_exactly_one_read_per_window(self):
        self.probe.side_effect = lambda *a: [False if self.elapsed % 30 < 10 else {"x": 1}]
        self.assertEqual(self.sample(), 4)
        self.assertEqual(self.read.call_count, 4)
        self.assertEqual(self.elapsed, 100)
        self.assertEqual([r["age"] for r in self.events if r["event"] == "verified"], [100,130,160,190])

    def test_no_retry_after_failed_check(self):
        self.probe.return_value = [False]
        self.read.side_effect = Reject("STATE_UNAVAILABLE")
        with self.assertRaises(Reject):
            self.sample()
        self.assertEqual(self.read.call_count, 1)
        self.assertEqual(self.elapsed, 0)

    def test_initial_startup_and_later_loss_are_different(self):
        self.probe.side_effect = [Reject("STATE_UNAVAILABLE"), [{"x": 1}], Reject("STATE_UNAVAILABLE")]
        with self.assertRaises(Reject):
            self.sample()
        self.assertEqual([r["event"] for r in self.events], ["starting", "probe"])
        self.assertEqual(self.elapsed, 10)

    def test_cutoff_is_not_a_completed_series(self):
        self.probe.return_value = [{"x": 1}]
        self.assertEqual(self.sample(seconds=13), 0)
        self.assertEqual(self.elapsed, 13)
        self.read.assert_not_called()
