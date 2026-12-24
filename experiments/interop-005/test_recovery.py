"""Pin the public recovery exercise and its history-level grading rules."""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import unittest

from check_recovery import ANSWERS, DIGEST, HERE, grade, load
from prepare import answers, encode, request


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load(HERE/"cases.json")
        cls.report = load(HERE/"oracle.json")

    def test_rebuild(self):
        data = request()
        for filename, value, digest in (("cases.json", data, DIGEST),
                                        ("oracle.json", answers(data), ANSWERS)):
            with self.subTest(filename=filename):
                raw = (HERE/filename).read_bytes()
                self.assertEqual(sha256(raw).hexdigest(), digest)
                self.assertEqual(encode(value), raw)

    def test_sessions(self):
        cases = self.data["cases"]
        self.assertEqual(len(cases), 24)
        sessions = commands = 0
        stops = Counter()
        for i, (case, row) in enumerate(zip(cases, self.report["answers"], strict=True)):
            self.assertEqual((case["id"], row["id"], case["seed"]["slot"]), (i+1, i+1, i//6+1))
            for s, (inputs, outputs) in enumerate(zip(case["sessions"], row["sessions"], strict=True)):
                sessions += 1
                self.assertTrue(inputs)
                for j, (cmd, reply) in enumerate(zip(inputs, outputs, strict=True)):
                    commands += 1
                    self.assertLessEqual(len(encode(cmd)), 8192)
                    self.assertEqual(cmd["op"] == "commission", s == j == 0)
                    if cmd["stop"]:
                        self.assertEqual((cmd["op"], j), ("apply", len(inputs)-1))
                        self.assertEqual(reply, {"exit": {"before": 73, "after": 74}[cmd["stop"]]})
                        stops[cmd["stop"]] += 1
                    else:
                        self.assertEqual(set(reply), {"code", "head", "seq", "tail", "decision"})
                        if reply["head"]:
                            self.assertEqual(cmd["op"], "probe")
                            self.assertIn(reply["code"], ("INITIAL", "ACTIVE"))
                            self.assertEqual(len(bytes.fromhex(reply["head"])), 32)
        self.assertEqual((sessions, commands), (68, 256))
        self.assertEqual(stops, {"before": 8, "after": 8})

    def test_grade(self):
        result = grade(self.report)
        self.assertEqual((result["total"], result["matched"]), (24, 24))
        self.assertEqual((result["failed"], result["first_difference"]), ([], {}))
        self.assertIs(result["independent_implementation_established"], False)
        self.assertIs(result["release_approved"], False)

    def test_first_difference(self):
        report = deepcopy(self.report)
        sessions = report["answers"][0]["sessions"]
        # Expose the earlier active head after conflict, then also change
        # the preceding process exit. Only the earliest difference counts.
        sessions[1][3]["head"] = sessions[0][4]["head"]
        self.assertEqual(grade(report)["first_difference"], {"1": {"session": 2, "command": 4}})
        sessions[0][5]["exit"] = 74
        result = grade(report)
        self.assertEqual((result["matched"], result["failed"]), (23, [1]))
        self.assertEqual(result["first_difference"], {"1": {"session": 1, "command": 6}})

    def test_wrong_digest(self):
        with self.assertRaises(ValueError):
            grade(dict(self.report, request_sha256="00"*32))

    def test_invalid_submission(self):
        changes = {
            "missing history": lambda rows: rows.pop(),
            "duplicate ID": lambda rows: rows[1].update(id=1),
            "out of order": lambda rows: rows.reverse(),
            "boolean ID": lambda rows: rows[0].update(id=True),
            "extra field": lambda rows: rows[0].update(extra=""),
            "missing session": lambda rows: rows[0]["sessions"].pop(),
            "wrong session type": lambda rows: rows[0]["sessions"].__setitem__(0, {}),
            "missing command": lambda rows: rows[0]["sessions"][0].pop(),
            "missing head": lambda rows: rows[0]["sessions"][0][0].pop("head"),
            "boolean sequence": lambda rows: rows[0]["sessions"][0][0].update(seq=False),
            "boolean exit": lambda rows: rows[0]["sessions"][0][5].update(exit=True),
            "exit with reply": lambda rows: rows[0]["sessions"][0][5].update(head=""),
        }
        for label, change in changes.items():
            with self.subTest(label=label):
                report = deepcopy(self.report)
                change(report["answers"])
                with self.assertRaises(ValueError):
                    grade(report)
