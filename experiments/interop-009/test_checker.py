"""Strict input handling and diagnostics for the standalone sender reviewer."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import check_sender as review


HERE = Path(__file__).resolve().parent


class Checker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = review.load(HERE/"expected.json", review.EXPECTED)
        cls.request = review.load(HERE/"cases.json", review.REQUEST)

    def compare(self, raw, status):
        with tempfile.TemporaryDirectory() as tmp:
            answer = Path(tmp)/"sender-answer.json"
            answer.write_bytes(raw)
            result = subprocess.run([sys.executable, "-I", "-S", "-B", HERE/"check_sender.py", answer],
                                    cwd=tmp, env={}, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, status, result.stderr)
        if status == 2:
            self.assertEqual(result.stdout, b"")
            self.assertIn(b"Invalid", result.stderr)
        else:
            self.assertEqual(result.stderr, b"")
            return json.loads(result.stdout)

    def test_exact(self):
        raw = json.dumps(self.expected, sort_keys=True).encode()
        report = self.compare(raw.ljust(review.LIMIT), 0)
        self.assertEqual(report, dict(total=50, matched=50, first_difference={}, failed=[],
                                      release_approved=False, independent_implementation_established=False))

    def test_histories(self):
        cases = review.cases(self.request)
        rows = review.answers(self.expected, cases)
        for case, row in zip(cases, rows, strict=True):
            lane = confirmed = 0
            stopped = False
            for i, (event, step) in enumerate(zip(case["events"], row["steps"], strict=True), 1):
                offsets = []
                code = step["code"]
                if stopped or code == "STOP":
                    stopped = True
                    self.assertEqual(code, "STOP")
                else:
                    op = event["op"]
                    self.assertEqual(code, {"timeout": "SWITCH", "finish": "DONE"}.get(op, op.upper()))
                    if code == "ACK":
                        confirmed = event["end"]
                    elif code == "SEND":
                        offsets = list(range(confirmed, min(confirmed+10240, 40961), 1280))
                    elif code == "SWITCH":
                        self.assertEqual(lane, 0)
                        lane = 1
                    elif code == "DONE":
                        self.assertEqual((i, confirmed), (len(row["steps"]), 40961))
                self.assertEqual((step["lane"], step["confirmed"], step["offsets"]),
                                 (lane, confirmed, offsets), (row["id"], i))

    def test_first_difference_and_state_after_stop(self):
        doc = deepcopy(self.expected)
        rows = doc["answers"]
        rows[0]["steps"][1]["confirmed"] = 0
        rows[0]["steps"][2]["offsets"][0] += 1
        rows[1]["steps"][0]["offsets"].pop()
        self.assertEqual(rows[18]["steps"][0]["code"], "STOP")
        rows[18]["steps"][1]["lane"] = 1
        rows[18]["steps"][2]["code"] = "DONE"
        report = self.compare(json.dumps(doc).encode(), 1)
        self.assertEqual(report["matched"], 47)
        self.assertEqual(report["failed"], [1, 2, 19])
        self.assertEqual(report["first_difference"], {"1": 2, "2": 1, "19": 2})

    def test_invalid_envelope_and_case_order(self):
        for change in (
                lambda d: d.update(cases_sha256="0"*64), lambda d: d.update(extra=None),
                lambda d: d.update(answers={}), lambda d: d["answers"].pop(),
                lambda d: d["answers"].reverse(), lambda d: d["answers"][0].update(id=True),
                lambda d: d["answers"][1].update(id=1), lambda d: d["answers"][0].update(extra=0),
                lambda d: d["answers"][0].update(steps={}), lambda d: d["answers"][-1]["steps"].pop()):
            doc = deepcopy(self.expected)
            change(doc)
            with self.assertRaises(ValueError):
                review.check(doc)

    def test_invalid_steps_override_earlier_differences(self):
        for key, values in (
                ("code", ["OTHER", [], False, None, "ACK"]), ("extra", [0]),
                ("lane", [False, True, 0.0, -1, 2, None]), ("confirmed", [False, 0.0, -1, 40962]),
                ("offsets", [None, {}, [], [False], [True], [0.0], [-1], [40961], [0, 0], [1, 0],
                             list(range(9))])):
            for value in values:
                doc = deepcopy(self.expected)
                doc["answers"][0]["steps"][0]["lane"] = 1
                doc["answers"][1]["steps"][0][key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    review.check(doc)

    def test_invalid_files(self):
        raw = json.dumps(self.expected, separators=(",", ":")).encode()
        for bad in (raw.replace(b'"lane":0', b'"lane":false', 1),
                    raw.replace(b'"lane":0', b'"lane":0,"lane":0', 1),
                    raw.replace(b'"confirmed":0', b'"confirmed":0.0', 1),
                    raw.replace(b'"id":1,', b'"id":true,', 1),
                    raw.ljust(review.LIMIT+1), b"\xff", b"["*5000, b"{}"):
            self.assertNotEqual(bad, raw)
            self.compare(bad, 2)

    def test_reference_binding_and_shape(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(review, "HERE", Path(tmp)):
            for name in ("cases.json", "expected.json"):
                (Path(tmp)/name).write_bytes((HERE/name).read_bytes())
            for name in ("cases.json", "expected.json"):
                original = (HERE/name).read_bytes()
                (Path(tmp)/name).write_bytes(original+b" ")
                with self.assertRaisesRegex(ValueError, "digest"):
                    review.check(self.expected)
                (Path(tmp)/name).write_bytes(original)
            self.assertEqual(review.check(self.expected)["matched"], 50)
        for change in (lambda d: d.update(schema=True), lambda d: d["cases"][0].update(id=True),
                       lambda d: d["cases"][0]["events"][0].update(now=False),
                       lambda d: d["cases"][0]["events"][0].update(extra=1),
                       lambda d: d["cases"][0]["events"][1].update(digest=None)):
            inputs = deepcopy(self.request)
            change(inputs)
            with self.assertRaises(ValueError):
                review.cases(inputs)


if __name__ == "__main__":
    unittest.main()
