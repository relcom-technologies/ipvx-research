"""Check public fixtures and the separation between data submission and review."""
import json
from pathlib import Path
import tempfile
import unittest

import cases9
import check9
import collect9
import verify9


class Corpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = cases9.corpus(cases9.local_read)
        cls.files, cls.reference = cases9.exercise(cls.cases)

    def test_inventory(self):
        self.assertEqual(self.reference, (cases9.HERE/"expected.json").read_bytes())
        self.assertEqual(cases9.digest(self.files["cases.json"]), check9.REQUESTS)
        self.assertEqual(collect9.CASES, check9.REQUESTS)
        self.assertEqual(check9.compare(self.reference, self.reference)["matched"], 92)
        self.assertEqual(len([s for s, _, _, p in self.cases if not p]), 40)
        self.assertNotIn("expected.json", self.files)
        self.assertEqual(len(self.files), 94)
        for source in (1, 2):
            rows = [cases9.frames(p) for s, _, _, p in self.cases if s == source and p]
            masks = [(r[8][190], r[12][190]) for r in rows]
            self.assertEqual(len(rows), 26)
            self.assertEqual(set(masks), {(a, b) for a in cases9.MASKS for b in cases9.MASKS})
            self.assertEqual(masks.count((15, 14 if source == 1 else 7)), 2)

    def test_recovered_envelopes(self):
        for source in (1, 2):
            data, pc = cases9.recovered(cases9.local_read, source)
            self.assertEqual((len(data), len(pc)), (1945, 8269))
            raw = (cases9.HERE/f"evidence/paths-{source}.json").read_bytes()
            reports = verify9.read_paths(raw)
            for relay in ("3", "4"):
                report = reports["changes"][relay]
                self.assertEqual(bytes.fromhex(report["initial_update"])[190], 15)
                self.assertEqual(bytes.fromhex(report["update"])[190], 14 if source == 1 else 7)
            with self.assertRaises(ValueError):
                verify9.read_paths(raw.replace(b'"controls":', b'"controls": {}, "controls":'))
            with self.assertRaises(ValueError):
                verify9.read_paths(verify9.encode(dict(reports, untracked=1)))

    def test_bad_submissions_and_false_claim(self):
        for raw in (self.files["answer-template.json"], self.reference+b"{}",
                    self.reference.replace(b'"id": 1', b'"id": true', 1),
                    self.reference.replace(b'"id": 1', b'"id": 1, "id": 1', 1),
                    self.reference.replace(b'"id": 1', b'"id": 3', 1),
                    self.reference.replace(b'"id": 1', b'"id": 1, "other": 1', 1),
                    self.reference.replace(check9.REQUESTS.encode(), b"0"*64),
                    self.reference+bytes(65537)):
            self.assertNotEqual(raw, self.reference)
            with self.assertRaises(ValueError):
                check9.compare(self.reference, raw)
        doc = json.loads(self.reference)
        accepted = next(r for r in doc["answers"] if r["code"] == "ACCEPT")
        accepted["capture"] = "0"*64
        report = check9.compare(self.reference, cases9.encode(doc))
        self.assertEqual(report["matched"], 91)
        self.assertEqual(report["failed"], [dict(id=accepted["id"], fields=["capture"])])
        with self.assertRaises(ValueError):
            check9.compare(cases9.encode(doc), self.reference)

    def test_reader_refuses_nonregular_or_oversized_input(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder/"huge").write_bytes(bytes(check9.LIMIT+1))
            (folder/"link").symlink_to(cases9.HERE/"expected.json")
            for path in (folder, folder/"huge", folder/"link"):
                with self.assertRaises((ValueError, OSError)):
                    check9.read(path)
