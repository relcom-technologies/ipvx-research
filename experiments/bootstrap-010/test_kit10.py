"""Exercise answer handling without running any submitted program."""
import json
from pathlib import Path
import tempfile
import unittest

import check10
import collect10
from cases10 import corpus, digest, exercise, encode, local_read


class Kit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = corpus(local_read)
        cls.files, reference = exercise(cls.cases)
        cls.ref = reference
        cls.doc = json.loads(reference)

    def test_inventory(self):
        self.assertEqual(len(self.cases), 176)
        self.assertEqual(sum(r is None for _, _, r in self.cases), 96)
        self.assertEqual(sum(k.startswith("release/") for k, _, _ in self.cases), 24)
        self.assertEqual(sum(k.startswith("restore/") for k, _, _ in self.cases), 16)
        self.assertEqual(self.ref, Path(__file__).with_name("expected.json").read_bytes())
        self.assertEqual(digest(self.files["cases.json"]), check10.REQUESTS)
        self.assertEqual(collect10.REQUESTS, check10.REQUESTS)
        self.assertEqual(check10.compare(self.ref, self.ref)["matched"], 176)

    def test_bad_answers(self):
        for raw in (self.ref+b"{}", self.ref.replace(b'"id": 1,', b'"id": 1, "id": 1,', 1),
                    self.ref.replace(b'"id": 1,', b'"id": true,', 1), self.files["answer-template.json"],
                    self.ref.replace(b'"REJECT"', b'"0000000G"', 1), self.ref.ljust(32769),
                    encode(dict(self.doc, answers=self.doc["answers"][:-1])),
                    encode(dict(self.doc, cases_sha256="0"*64))):
            self.assertNotEqual(raw, self.ref)
            with self.assertRaises(ValueError):
                check10.compare(self.ref, raw)

    def test_differences(self):
        for i in (0, 100, 175):
            changed = json.loads(self.ref)
            changed["answers"][i]["verdict"] = "ffffffff"
            self.assertEqual(check10.compare(self.ref, encode(changed))["failed"], [i+1])
            with self.assertRaises(ValueError):
                check10.compare(encode(changed), self.ref)

    def test_changed_input_stops_collector(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder/"cases.json").write_bytes(self.files["cases.json"])
            (folder/"case-001.bin").write_bytes(self.files["case-002.bin"])
            with self.assertRaisesRegex(ValueError, "case 1 changed"):
                collect10.collect(folder, Path(__file__).resolve())
