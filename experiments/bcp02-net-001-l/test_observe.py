from contextlib import redirect_stdout
from io import StringIO
import json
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

    def test_four_reads_but_only_three_closed_windows(self):
        self.probe.side_effect = lambda *a: [False if self.elapsed % 30 < 10 else {"x": 1}]
        self.assertEqual(self.sample(seconds=95), 3)
        self.assertEqual(self.read.call_count, 4)
        self.assertEqual(self.events[-1]["event"], "verified")
        self.assertEqual(self.events[-1]["window"], 4)
        self.assertEqual(self.elapsed, 95)

    def test_busy_probe_returning_after_cutoff_does_not_close_the_window(self):
        def late(*args):
            if self.elapsed == 0:
                return [False]
            self.wait(2)
            return [{"busy": 1}]
        self.probe.side_effect = late
        self.assertEqual(self.sample(seconds=6, windows=1), 0)
        self.assertEqual(self.probe.call_count, 2)
        self.assertEqual(self.read.call_count, 1)
        self.assertEqual(self.events[-1]["event"], "verified")

    def test_late_ready_does_not_start_a_read(self):
        def late(*args):
            self.wait(2)
            return [False]
        self.probe.side_effect = late
        self.assertEqual(self.sample(seconds=2, windows=1), 0)
        self.read.assert_not_called()
        self.assertEqual(self.events, [])

    def test_bootstrap_overrun_cannot_start_a_runtime_check(self):
        def delayed(*args):
            self.wait(3)
            return self.chain.points[0]
        self.probe.return_value = [False]
        with patch.object(observe, "bootstrap", side_effect=delayed):
            self.assertEqual(self.sample(seconds=2), 0)
        self.read.assert_not_called()
        self.assertEqual([r["event"] for r in self.events], ["probe"])

    def test_fractional_tick_does_not_round_to_cutoff(self):
        self.probe.side_effect = [[False], [{"busy": 1}]]
        def delayed(*args, **kwargs):
            self.wait(5.9998)
            return self.chain.points[1]
        self.read.side_effect = delayed
        self.assertEqual(self.sample(seconds=6, windows=1), 1)
        self.assertEqual(self.events[-1]["elapsed_ms"], 5999)
        self.assertEqual(self.events[-2]["elapsed_ms"], 5999)

    def test_terminal_classification(self):
        args = ["observe.py", "--checkpoint", "0x"+"01"*32, "--helios-binary", __file__,
                "--clock-synchronized"]
        for n in (0, 3, 4):
            with self.subTest(closed=n), patch("sys.argv", args), \
                    patch.object(observe, "observe", return_value=n), redirect_stdout(StringIO()) as out:
                self.assertEqual(observe.main(), 0 if n == 4 else 2)
                start, terminal = map(json.loads, out.getvalue().splitlines())
                self.assertEqual(start["transactions"], 0)
                self.assertEqual(terminal.pop("event"), "end" if n == 4 else "cutoff")
                self.assertIs(type(terminal.pop("utc")), int)
                self.assertEqual(terminal, {"verified_windows" if n == 4 else "closed_windows": n})
