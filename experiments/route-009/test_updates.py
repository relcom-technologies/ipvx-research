"""Check the local device boundary without assembling a full capture."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from updates_kit import cases, document, history


class Observer(unittest.TestCase):
    def setUp(self):
        self.case = next(case for case in cases() if case.number == 71)
        self.at = dict((n, us) for us, n in self.case.updates)[8]
        self.assertEqual(self.at, 6_780_000)
        self.trace = [[1, 1, 4, 8, 1], [1, 1, 8, 4, 2], [1, 1, 4, 8, 3],
                      [2, 2, 8, 14, 4], [3, 3, 19, 14, 4], [4, 4, 4, 8, 4],
                      [self.at-10_000, self.at, 4, 8, 5]]
        self.decisions = [[self.at, 8, 2, "POLICY_DENIED"]]

    def project(self):
        # The projection consumes verified records. Unique placeholders
        # stand for their wire bytes in these local structural checks.
        frames = [r[:4]+[str(i)] for i, r in enumerate(self.trace)]
        row, expected = history(self.case, 8, frames, self.trace, self.decisions)
        return document(row), expected

    def test_only_local_handshakes_and_incoming_traffic(self):
        row, expected = self.project()
        self.assertEqual(set(row), {"case", "node", "update", "events"})
        self.assertEqual([e["frame"] for e in row["events"]], ["0", "1", "2", "5", "", "6"])
        self.assertEqual([e["us"] for e in row["events"][-2:]], [self.at, self.at])
        self.assertEqual(expected, [(71, 8, 4, 4, 1, "CACHE_ROUTE"),
                                    (71, 8, self.at, 5, 2, "POLICY_DENIED")])

    def test_later_installation_excludes_the_forwarded_packet(self):
        self.case = next(case for case in cases() if case.number == 72)
        self.decisions = [[self.at, 8, 1, "FORWARD"]]
        self.trace.append([self.at, self.at+10_000, 8, 14, 5])
        row, expected = self.project()
        self.assertEqual([e["frame"] for e in row["events"][-2:]], ["6", ""])
        self.assertEqual(row["events"][-1]["us"], self.at+1)
        self.assertEqual(expected[-1], (72, 8, self.at, 5, 1, "FORWARD"))

    def test_local_view_must_agree_with_receive_time(self):
        self.decisions[0][2] = 1
        with self.assertRaisesRegex(ValueError, "local decision"):
            self.project()

    def test_next_hop_must_agree_with_recorded_decision(self):
        self.decisions[0][3] = "FORWARD"
        with self.assertRaisesRegex(ValueError, "recorded next hop"):
            self.project()
        self.decisions[0][3] = "POLICY_DENIED"
        self.trace.append([self.at, self.at+10_000, 8, 14, 5])
        with self.assertRaisesRegex(ValueError, "recorded next hop"):
            self.project()
