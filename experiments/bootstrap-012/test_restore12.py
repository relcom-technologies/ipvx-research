"""Check the stated scope of the intervention, receipts and the manual trial."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from cases12 import exercise
from matrix12 import matrix
from restore12 import check_saved
from verify12 import encode


HERE = Path(__file__).resolve().parent


class Restoration(unittest.TestCase):
    def test_only_complete_active_recovery(self):
        record = check_saved()
        self.assertEqual(len(record["changes"]), 4)
        self.assertEqual({(d["path"], d["ms"]) for d in record["changes"]},
                         {(f"2-{r}-gap.json", ms) for r in (3, 4) for ms in (20004, 20005)})
        for row in record["changes"]:
            self.assertEqual(row["before"], ["NO_AUTHORIZED_ROUTE"]*2)
            self.assertEqual(row["after"], ["SENT", "POLICY_DENIED"])
        self.assertEqual(record["review"]["late_sends"], 18)

    def test_model_coverage(self):
        result = matrix()
        self.assertEqual(encode(result), (HERE/"matrix.json").read_bytes())
        for mode, counts in result["channel_results"].items():
            self.assertEqual(counts["paths"], 1800)
            self.assertEqual(counts["changed_paths"], 492 if mode == "gap" else 0)
            self.assertEqual(counts["with_recovery"]["active_reverse_without_route"], 0)

    def test_manual_submission(self):
        files, gold = exercise(lambda name: (HERE.parents[1]/name).read_bytes())
        original = (HERE/"manual/first.json").read_bytes()
        record = json.loads((HERE/"manual/checked.json").read_bytes())
        self.assertEqual(record["submission_sha256"], sha256(original).hexdigest())
        self.assertEqual(original, gold)
        self.assertEqual(record["matched"], 164)
        self.assertEqual(len(json.loads(files["cases.json"])["cases"]), 164)
        self.assertFalse(record["independent_implementation_established"])
        self.assertEqual(sha256((HERE/"manual/reader12.mjs").read_bytes()).hexdigest(),
                         "2a91773941c3b3b67ee4bdc8842601af946b252b3e2227278215b925d1ca44ce")
