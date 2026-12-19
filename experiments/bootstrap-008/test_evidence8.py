"""Cross-check the process log against the public records. No new keys or votes."""
import json
import unittest

import verify8 as v


class Evidence(unittest.TestCase):
    def test_records(self):
        actions = json.loads((v.HERE/"actions.json").read_bytes())
        review = json.loads((v.HERE/"review.json").read_bytes())
        self.assertEqual(len(actions["runs"]), 2)
        self.assertEqual(len(review["records"]), 2)
        self.assertFalse(actions["live_withdrawal"])
        self.assertFalse(actions["independent_operators_established"])
        for source, mask in v.CASES.items():
            action = actions["runs"][source-1]
            record = review["records"][source-1]
            for k in ("source", "mask", "profile", "initial", "final"):
                self.assertEqual(action[k], record[k])
            self.assertEqual((action["source"], action["mask"]), (source, mask))
            self.assertEqual(record["initial_slots"], [1, 2, 3, 4])
            self.assertEqual(record["paired_slots"], v.selected(mask))
            self.assertEqual(set(record["initial_slots"])-set(record["paired_slots"]),
                             {action["withheld"]})
            self.assertEqual(action["witness_successes"], ["init"]*4+["initial"]*4+["withdraw"]*9)
            refused = action["expected_refusals"]
            self.assertEqual(len(refused), 16)
            self.assertEqual(set(refused), {
                "wrong pins", "bad enrollment", "unsigned initial state", "no local initial vote",
                "two initial votes", "duplicate slot", "damaged vote", "bad fourth vote",
                "wrong successor", "truncated", "too long", "two paired votes", "wrong direction",
                *(f"conflict slot {s}" for s in record["paired_slots"])})

    def test_missing_signer_still_matters_for_the_initial_file(self):
        for source, mask in v.CASES.items():
            directory = v.HERE/"evidence"
            data = v.audit7.files(directory/f"{source}-{mask}")
            first = (directory/f"{source}-first.bin").read_bytes()
            ids = v.audit7.audit(directory/f"{source}-{mask}")
            v._check_votes(data, first, source, mask, ids)
            absent, = set(range(1, 5))-set(v.selected(mask))
            with self.assertRaises(ValueError):
                v._check_votes(data, v.flip(first, absent*65-1), source, mask, ids)


if __name__ == "__main__":
    unittest.main()
