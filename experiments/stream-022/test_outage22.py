"""Exercise outage boundaries without opening sockets or signaling a child."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify22 as v


class ExitProof(unittest.TestCase):
    def setUp(self):
        self.events = {4: [[0, "launch", 14]], 7: [[0, "launch", 17], [101, "held"]]}
        self.rows = {7: {"end_us": 100}, 2: {"events": {"attempt": 90}}}
        self.run = dict(killed_us=110, source=2, mode="prefix7")
        self.proof = dict(leader=7, worker=17, armed_us=102, signal_us=103, leader_us=104,
                          worker_us=110, leader_exit=-9, worker_exit=-9)

    def test_complete(self):
        v.validate_exit(self.proof, self.run, self.rows, self.events)
        v.validate_exit(None, dict(mode="control"), {}, {})

    def test_both_pids_required(self):
        for name, value in [("leader", 14), ("leader", 17), ("leader", True),
                            ("worker", 18), ("worker", 17.0), ("leader_exit", 0),
                            ("worker_exit", -15), ("leader_exit", -9.0), ("extra", 0)]:
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                v.validate_exit(dict(self.proof, **{name: value}), self.run, self.rows, self.events)
        with self.assertRaises(ValueError):
            v.validate_exit(self.proof, dict(mode="control"), {}, {})

    def test_cut_boundaries(self):
        for name, value in [("armed_us", 100), ("signal_us", 101), ("leader_us", 102),
                            ("leader_us", 111), ("worker_us", 109), ("worker_us", 111)]:
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                v.validate_exit(dict(self.proof, **{name: value}), self.run, self.rows, self.events)
        deadline = 1_000_090
        with self.assertRaises(ValueError):
            v.validate_exit(dict(self.proof, worker_us=deadline), dict(self.run, killed_us=deadline),
                            self.rows, self.events)

    def test_snapshot_required(self):
        for last in ([100, "stop"], [99, "held"], [101, "held", 0], [103, "held"]):
            self.events[7][-1] = last
            with self.subTest(last=last), self.assertRaises(ValueError):
                v.validate_exit(self.proof, self.run, self.rows, self.events)


class Driver(unittest.TestCase):
    def setUp(self):
        import run22
        self.driver = run22
        self.fault = object.__new__(run22.Outage)
        self.fault.mode = "ackgroup"
        self.children = {7: Mock(pid=70), 4: Mock(pid=40)}
        self.children[7].poll.return_value = None
        self.children[7].wait.return_value = -9

    def execute(self, members, record=b"HELD 71\n", code=9):
        calls = []
        with patch.object(self.driver, "os") as system, patch.object(self.driver, "Path") as path:
            system.getpgrp.return_value = 10
            system.getpgid.return_value = 70
            system.killpg.side_effect = lambda *a: calls.append(a)
            system.waitpid.return_value = (71, code)
            system.waitstatus_to_exitcode.side_effect = lambda s: -s
            path.return_value.iterdir.return_value = [Path(str(n)) for n in members]
            try:
                result = self.fault.cut(self.children, record, 0)
                system.waitpid.assert_called_once_with(71, 0)
            finally:
                self.signals = calls
        return result

    def test_private_pair_only(self):
        proof = self.execute([70, 71])
        self.assertEqual(self.signals, [(70, 9)])
        self.assertEqual((proof["leader_exit"], proof["worker_exit"]), (-9, -9))

    def test_no_signal_for_ambiguous_group(self):
        for members, line in [([70, 71, 72], b"HELD 71\n"), ([70], b"HELD 71\n"),
                              ([70, 71], b"HELD 40\n"), ([70, 71], b"held\n")]:
            with self.subTest(members=members, line=line), self.assertRaises(ValueError):
                self.execute(members, line)
            self.assertFalse(self.signals)

    def test_wrong_exit(self):
        with self.assertRaises(ValueError):
            self.execute([70, 71], code=0)


if __name__ == "__main__":
    unittest.main()
