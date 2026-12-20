"""Exercise the same router and ingress fault with the ROUTE-007 event queue."""
from collections import Counter
import unittest

from profile8 import HALT, MODES, OMIT, best
from node8 import fixture
from test_seven_nodes import simulate as run


def simulate(mode, *, skew=None, fault=None):
    a, _, kind, count = OMIT[mode] if fault is None else fault
    router = fixture(f"{a},{kind},{count}" if count else "")
    return run(mode, skew=skew, router=router)


class ReturnEvidence(unittest.TestCase):
    def test_schedule(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                state, rows, wires = simulate(mode)
                events = [e for row in rows.values() for e in row["events"] if e[0] >= HALT]
                counts = Counter(e[1] for e in events)
                self.assertEqual(counts["loss"], OMIT[mode][3])
                self.assertEqual(counts["reject"], int(mode in ("single", "passive")))
                self.assertEqual(counts["prefer"], int(mode == "cross"))
                for n in (1, 2):
                    data = [e for e in rows[n]["events"] if e[1] == "choose" and e[3] == 5]
                    self.assertEqual([tuple(e[4:]) for e in data], [best(mode, n, j) for j in range(4)])
                    self.assertEqual(sum(e[1] == "deliver" for e in rows[n]["events"]), 6)
                from eight_protocol import verify
                self.assertEqual(verify(state, rows, wires), 6 if mode == "cross" else 4)

    def test_two_consecutive_confirm_losses_exceed_the_bound(self):
        for mode in ("single", "passive", "cross"):
            a, b, _, _ = OMIT[mode]
            with self.subTest(mode=mode):
                _, rows, wires = simulate(mode, fault=(a, b, 3, 2))
                tx = [t for t, op, *args in rows[a]["events"]
                      if t > HALT and op == "tx" and args[0] == b and wires[args[1]][20] == 3]
                self.assertEqual(tx, [20_500_700, 23_700_700, 26_900_700])
                for n in (1, 2):
                    final, = [e for e in rows[n]["events"] if e[1:4] == ["choose", 3, 5]]
                    self.assertEqual(final[-2:], [8, 11])
