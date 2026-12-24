from copy import deepcopy
import unittest

from kit import compare, materials, unique
from reference import run


class Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.request, cls.expected = materials()
        cls.local = run(cls.request)

    def test_reference_matches_but_does_not_certify(self):
        result = compare(self.request, self.expected, self.local)
        self.assertEqual(self.local["request_sha256"], "7351416cbe3f51c0f36666bce226d1966cad84b8807c7918658d0c7744d3d997")
        self.assertEqual((result["matched"], result["failed"]), (91, []))
        self.assertFalse(result["independent_implementation_established"])
        self.assertFalse(result["release_approved"])
        self.assertEqual(sum(r["kind"] == "NAME" for r in self.request["cases"]), 40)
        for row in self.request["cases"]:
            self.assertFalse({"code", "action", "record", "expected"} & row.keys())

    def test_wrong_output_is_visible(self):
        report = deepcopy(self.local)
        report["answers"][0]["code"] = "ACCEPT"
        report["answers"][51]["record"] = ""
        self.assertEqual(compare(self.request, self.expected, report)["failed"], [1, 52])

    def test_wrong_revision_missing_duplicate_and_coerced_id(self):
        for alter in (lambda r: r.update(request_sha256="0"*64), lambda r: r["answers"].pop(),
                      lambda r: r["answers"][0].update(id=True), lambda r: r["answers"][1].update(id=1)):
            report = deepcopy(self.local)
            alter(report)
            with self.assertRaises(ValueError):
                compare(self.request, self.expected, report)
        with self.assertRaises(ValueError):
            unique([("id",1),("id",2)])
