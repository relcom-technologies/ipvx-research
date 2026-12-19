"""Keep the paired controls and wire totals tied to the published plan."""
from importlib import import_module
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
matrix = import_module("stream-010.matrix")


class MatrixTest(unittest.TestCase):
    def test_schedule(self):
        cases = list(product((1, 2), (0, 1), ("data", "ack"), ("keep", "data", "ack")))
        self.assertEqual(matrix.CASES, cases)
        self.assertEqual(len(set(matrix.NODES)), 14)
        prefixes = {}
        for case in cases:
            source, active, hold, mode = case
            steps = list(matrix.steps(*case))
            original = [(n, s) for n, s in steps if s["Op"] not in ("stale", "regrant")]
            self.assertEqual(original, list(matrix.schedule.steps(*case)))
            first = steps.index((source, {"Op": "install"}))
            self.assertEqual(steps[:first], prefixes.setdefault(case[:3], steps[:first]))
            self.assertEqual(steps[first-1], ((7, 27)[active], dict(
                Op="hold", Kind=1 if hold == "data" else 2, First=20480, Lane=active)))
            check = [(n, dict(Op="stale")) for n in matrix.NODES]
            if mode == "keep":
                check.extend((n, dict(Op="regrant", Revision=2)) for n in matrix.NODES)
            probe = steps.index((matrix.NODES[0], dict(Op="probe")))
            self.assertEqual(steps[probe-len(check):probe], check)
            self.assertEqual(len(steps), len(original) + len(check))
        self.assertEqual(len(prefixes), 8)

    def test_totals(self):
        denied = {(1, "data"): (164, 201234), (2, "data"): (172, 212578),
                  (1, "ack"): (200, 247162), (2, "ack"): (199, 247024)}
        counts = []
        for source, _, hold, mode in matrix.CASES:
            expected = (280, 330113) if mode == "keep" else denied[source, hold]
            totals = matrix.wire_totals(source, hold, mode)
            self.assertEqual(totals, expected)
            counts.append(totals)
        self.assertEqual(tuple(map(sum, zip(*counts))), (5180, 6272896))
