"""Keep the manufacturer inputs, journal semantics and comparison tied together."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from check_port import HERE, grade, load
from histories import request, answer, encode


class Histories(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load(HERE/"cases.json")
        cls.expected = load(HERE/"oracle.json")

    def test_rebuild(self):
        with patch("socket.socket", side_effect=AssertionError("network")):
            data = request()
            self.assertEqual(encode(data), (HERE/"cases.json").read_bytes())
            self.assertEqual(encode(answer(data)), (HERE/"oracle.json").read_bytes())
        result = grade(self.expected)
        self.assertEqual((result["matched"], result["failed"], result["first_difference"]), (40, [], {}))
        self.assertFalse(result["release_approved"] or result["independent_implementation_established"])

    def test_decisions(self):
        expected = (
            "INITIAL REJECT INITIAL WAIT_CERTIFICATE WAIT_CERTIFICATE WAIT_CERTIFICATE EXPIRED",
            "WAIT_CERTIFICATE WAIT_STATE WAIT_STATE ACTIVE ACTIVE",
            "WAIT_STATE WAIT_STATE WAIT_STATE EXPIRED REJECT EXPIRED",
            "WAIT_STATE REJECT REJECT REJECT ACTIVE ACTIVE",
            "REJECT ACTIVE REJECT ACTIVE REJECT ACTIVE",
            "WAIT_STATE CONFLICT REJECT REJECT REJECT",
            "ACTIVE ACTIVE CONFLICT REJECT REJECT",
            "WAIT_STATE WAIT_STATE WAIT_STATE ACTIVE REJECT ACTIVE",
            "WAIT_STATE WAIT_STATE ACTIVE ACTIVE ACTIVE REJECT",
            "REJECT WAIT_CERTIFICATE WAIT_STATE WAIT_STATE ACTIVE ACTIVE",
        )
        self.assertEqual(sum(len(x["events"]) for x in self.cases["cases"]), 232)
        for i, (case, row) in enumerate(zip(self.cases["cases"], self.expected["answers"], strict=True)):
            self.assertEqual((case["id"], case["slot"], row["id"]), (i+1, 1+i//10, i+1))
            self.assertEqual([s["code"] for s in row["steps"]], expected[i%10].split())
            self.assertTrue(any(event["restart"] for event in case["events"]))
            for s in row["steps"]:
                if s["code"] in ("INITIAL", "ACTIVE"):
                    self.assertEqual(len(bytes.fromhex(s["head"])), 32)
                else:
                    self.assertEqual(s["head"], "")

    def test_first_difference(self):
        bad = deepcopy(self.expected)
        bad["answers"][0]["steps"][3]["head"] = "00"*32
        bad["answers"][0]["steps"][4]["code"] = "ACTIVE"
        bad["answers"][39]["steps"][-1]["head"] = ""
        result = grade(bad)
        self.assertEqual(result["failed"], [1, 40])
        self.assertEqual(result["first_difference"], {"1": 4, "40": 6})

    def test_bad_shape(self):
        for mutation in (lambda row: row["steps"].pop(),
                         lambda row: row.update(id=True),
                         lambda row: row["steps"][0].update(extra=""),
                         lambda row: row["steps"][0].update(code=None)):
            bad = deepcopy(self.expected)
            mutation(bad["answers"][0])
            with self.assertRaises(ValueError):
                grade(bad)
