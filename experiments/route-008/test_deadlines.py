"""Confirm the boundary of the declared return deadline with a synthetic clock."""
import unittest

from test_eight_nodes import simulate
from profile8 import PROFILE, FAIL, best
from audit6 import lifecycle
from audit8 import schedule
from bcp.wire import decode_ethernet


def virtual(mode, offset):
    _, rows, wires = simulate(mode, skew=offset)
    boots, sent, arrivals, decision, _ = lifecycle(rows, mode, failures=FAIL, select=best,
                                                   omissions=True)
    traffic = []
    for rx, _, _, h in arrivals:
        a, b, tx = sent[h]
        frame = decode_ethernet(wires[h], PROFILE)[2]
        traffic.append((a, b, tx, rx, decision.get(h), frame))
    return schedule(mode, traffic, boots)


class Timing(unittest.TestCase):
    def test_return_inclusive_deadline(self):
        # The return trip is four frames at 100 us each. A local delay
        # of 249100 us gives the initiator its reply exactly at 23.95 s.
        for mode, initiator in (("single", 7), ("passive", 13), ("cross", 7), ("both", 7)):
            with self.subTest(mode=mode):
                limits = virtual(mode, {initiator: 249_100})
                self.assertEqual(limits["reconnect_us"][0], 3_600_400)
                with self.assertRaisesRegex(ValueError, "direct return timing"):
                    virtual(mode, {initiator: 249_101})

    def test_crossed_ports_share_an_end_time(self):
        # Cold boot times may differ. The successful proof releases the
        # same physical link for both observers even when 13 starts last.
        for delay in (249_100, 249_101):
            metrics = virtual("cross", {13: delay})
            self.assertEqual(metrics["reconnect_us"], [3_600_400, 3_600_400-delay])
            self.assertEqual(metrics["crossings"], 1)

    def test_outage_and_missing_direct_return(self):
        for delay in (249_100, 249_101):
            metrics = virtual("answer", {13: delay})
            self.assertEqual(metrics["reconnect_us"], [899_900-delay])
            self.assertEqual(metrics["ordinary_returns"], 1)
            self.assertEqual(metrics["losses"], 1)
