from copy import deepcopy
from pathlib import Path
import unittest

from check_link import grade, load
from read_link import run
from inputs import encode, materials

BASE = Path(__file__).resolve().parent


class LinkCases(unittest.TestCase):
    def test_from_captures(self):
        self.assertEqual(encode(materials()),(BASE/"cases.json").read_bytes())

    def test_reference(self):
        report = run(BASE/"cases.json")
        self.assertEqual(report,load(BASE/"oracle.json"))
        self.assertEqual(sum(row["code"]=="VERIFIED" for row in report["answers"]),16)
        result = grade(report)
        self.assertEqual((result["matched"],result["failed"]),(96,[]))
        self.assertFalse(result["independent_implementation_established"] or result["release_approved"])

    def test_comparison(self):
        report = load(BASE/"oracle.json")
        for change in (lambda d:d.update(request_sha256="00"*32),
                       lambda d:d["answers"].pop(),
                       lambda d:d["answers"][0].update(id=True),
                       lambda d:d.update(extra=True)):
            bad = deepcopy(report)
            change(bad)
            with self.assertRaises(ValueError):
                grade(bad)
        report["answers"][0]["frame_sha256"] = ""
        report["answers"][95]["code"] = "VERIFIED"
        self.assertEqual(grade(report)["failed"],[1,96])
