"""Exercise boundaries and separation of the publication handoffs."""
from io import BytesIO
from pathlib import Path
import sys
import unittest
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from propagation_cases import HOP, NODES, T, cases, inputs
from propagation_kit import build, shared
from propagation_review import digest, INPUT, ANSWER, summary


class Publication(unittest.TestCase):
    def test_schedule(self):
        matrix = list(cases())
        self.assertEqual(len(matrix), 512)
        self.assertEqual(len({(c.src, c.change, c.updates) for c in matrix}), 512)
        self.assertEqual(NODES, (1, 2, 3, 4, 8, 14, 19, 22, 23, 24, 28, 34, 39, 42))
        self.assertEqual((T, HOP), (6_750_000, 10_000))
        self.assertEqual(digest(inputs()).hex(), INPUT)
        for i, case in enumerate(matrix, 1):
            self.assertEqual(case.number, i)
            times, order = zip(*case.updates)
            self.assertEqual(sorted(order), list(NODES))
            self.assertTrue(all(b-a == 4_000 for a, b in zip(times, times[1:])))
            self.assertEqual(tuple(map(int, case.line().split()[3:])), tuple(times[order.index(n)] for n in NODES))

    def test_before_and_after_across_both_orders(self):
        for i, case in enumerate(cases()):
            view = {n: t for t, n in case.updates}
            first = (i % 32 + 1)//2
            for tick, node in enumerate(case.path+case.path[::-1]):
                self.assertEqual(view[node] <= T+tick*HOP, tick >= first)
                if tick == i % 32 // 2:
                    self.assertEqual(view[node] - T - tick*HOP, i % 2)

    def test_distinct_handoffs(self):
        archives = build()
        self.assertEqual(set(archives), {"exercise.zip", "review.zip", "reader.zip"})
        for name, blob in archives.items():
            with ZipFile(BytesIO(blob)) as z:
                files = {f: z.read(f) for f in z.namelist() if f != "SHA256SUMS.txt"}
                self.assertEqual(z.read("SHA256SUMS.txt"), shared.manifest(files))
                if name == "exercise.zip":
                    self.assertEqual(set(files), {"START.md", "cases.txt"})
                    self.assertEqual(files["cases.txt"], inputs())
                    self.assertEqual(files["START.md"], (HERE/"propagation-exercise.md").read_bytes())
                elif name == "review.zip":
                    self.assertEqual(set(files), {"START.md", "expected.txt"})
                    self.assertEqual(digest(files["expected.txt"]).hex(), ANSWER)
                else:
                    self.assertIn("experiments/route-009/propagation_wire.py", files)
                    self.assertFalse({"propagation.c", "propagation_run.py", "grant_evm.py", "queue.py",
                                      "expected.txt", "cases.txt"} & {Path(f).name for f in files})

    def test_journal_categories(self):
        case = next(cases())
        actions = ["START"]+["FORWARD"]*6+["NEW", "RETURN"]+["FORWARD"]*6+["RECEIPT"]
        for stop in range(17):
            steps = actions[:stop]
            if stop < 16:
                steps.append("NO_AUTHORIZED_ROUTE" if stop == 8 else "POLICY_DENIED")
            decisions = [[T+i*HOP, n, 2, a] for i, (n, a) in enumerate(zip(case.path+case.path[::-1], steps))]
            kinds = [5]*min(stop, 7) + [6]*max(0, min(stop-8, 7))
            result, totals, row = summary(case, [[0]*4+[k] for k in kinds], decisions)
            self.assertEqual(totals, [int(stop > 0), int(stop > 7), int(stop == 16), int(0 < stop < 16)])
            self.assertEqual(int(row.split()[2]), stop)
            self.assertEqual(result == "confirmed", stop == 16)
