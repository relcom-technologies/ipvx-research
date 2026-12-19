"""Validate public input generation, frozen outputs and the bounded comparison."""
import json
from pathlib import Path
import tempfile
import unittest

import check7
from exercise7 import generate, digest, encode, HERE


class Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs, cls.expected, cls.labels = generate()

    def test_exact_outputs(self):
        self.assertEqual(self.expected, (HERE/"expected.json").read_bytes())
        self.assertEqual(check7.EXPECTED, digest(self.expected))
        self.assertEqual(check7.REQUESTS, digest(self.inputs["requests.json"]))
        rows = check7.answers(self.expected)
        self.assertEqual(sum(r["code"] == "ACCEPT" for r in rows), 12)
        self.assertEqual(len(self.labels), len(rows))
        self.assertEqual(check7.compare(self.expected, self.expected),
                         json.loads((HERE/"comparison.json").read_bytes()))
        self.assertEqual(digest((HERE/"producer.cjs").read_bytes()),
                         "478fb2b886f5aacdfb74b4d14ba0281fdbd7ffee34f7d4cb25cd7ff43a69e3c9")

    def test_wrong_but_well_formed(self):
        data = json.loads(self.expected)
        data["answers"][0]["initial"] = "0"*64
        data["answers"][1]["capture"] = "0"*64
        got = check7.compare(self.expected, encode(data))
        self.assertEqual(got["matched"], 42)
        self.assertEqual(got["failed"], [dict(id=1, fields=["initial"]), dict(id=2, fields=["capture"])])

    def test_format_failures(self):
        cases = [self.expected.replace(b'"id": 1,', replacement, 1)
                 for replacement in (b'"id": true,', b'"id": 1.0,', b'"id": 1,"id": 1,',
                                     b'"id": 2,', b'"id": 1, "other": 1,')]
        cases += [self.expected.replace(b'"final": ""', b'"final": "00"', 1),
                  self.inputs["answer-template.json"], b" "*65537, b"["*5000+b"]"*5000,
                  self.expected.replace(check7.REQUESTS.encode(), b"0"*64)]
        for raw in cases:
            with self.assertRaises(ValueError):
                check7.compare(self.expected, raw)
        with self.assertRaises(ValueError):
            check7.compare(self.expected+b" ", self.expected)

    def test_non_regular_files(self):
        with tempfile.TemporaryDirectory() as work:
            alias = Path(work)/"alias"
            alias.symlink_to(HERE/"expected.json")
            with self.assertRaises((ValueError, OSError)):
                check7.read(alias)
            huge = Path(work)/"large"
            huge.write_bytes(b" "*65537)
            with self.assertRaises(ValueError):
                check7.read(huge)

    def test_series_ledger(self):
        actions = json.loads((HERE/"actions.json").read_bytes())
        report = json.loads((HERE/"review.json").read_bytes())
        self.assertEqual((actions["reopened"], actions["foreign_refusals"]), (10, 10))
        self.assertEqual([r["source"] for r in actions["runs"]], [1, 2])
        for run in actions["runs"]:
            self.assertEqual(len(run["accepted"]), 49)
            self.assertEqual(len(run["refusals"]), 36)
            self.assertEqual(len(set(run["refusals"])), 36)
            for record in report["records"]:
                if record["source"] == run["source"]:
                    for k in ("profile", "initial", "final"):
                        self.assertEqual(run[k], record[k])
                    self.assertEqual(run["local_sha256"], record["sha256"]["local.bin"])
