from copy import deepcopy
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

from check_boot import grade
from generate import materials
from kit import encode, load
from read_boot import run

HERE = Path(__file__).resolve().parent


class BootCorpus(unittest.TestCase):
    def test_exact_regeneration(self):
        request, expected, reasons = materials()
        self.assertEqual(len(set(reasons)), 24)
        self.assertEqual(len(request["cases"]), 48)
        self.assertEqual(len(set(map(encode, (dict(c, id=0) for c in request["cases"])))), 48)
        self.assertEqual(encode(request), (HERE/"cases.json").read_bytes())
        self.assertEqual(encode(expected), (HERE/"oracle.json").read_bytes())
        self.assertEqual(expected["request_sha256"],
                         "ab5d844588ace94b31902d4d550946d81510842d92e71ba5de25e27ebc7ad29c")
        for c in request["cases"]:
            self.assertEqual(set(c), {"id", "source", "devices", "witnesses", "trusted", "now", "pcap"})

    def test_read_without_network(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            reply = run()
        result = grade(reply)
        self.assertEqual(result["failed"], [])
        self.assertEqual(result["matched"], 48)
        self.assertFalse(result["independent_implementation_established"])
        self.assertFalse(result["release_approved"])
        self.assertEqual(sum(r["code"] == "ACCEPT" for r in reply["answers"]), 8)

    def test_comparison(self):
        oracle = load(HERE/"oracle.json")
        reply = deepcopy(oracle)
        reply["answers"][0]["initial"] = "00"*32
        reply["answers"][-1]["extra"] = True
        self.assertEqual(grade(reply)["failed"], [1, 48])
        for change in (lambda r: r["answers"].pop(),
                       lambda r: r.update(request_sha256="00"*32),
                       lambda r: r["answers"][1].update(id=1)):
            reply = deepcopy(oracle)
            change(reply)
            with self.assertRaises(ValueError):
                grade(reply)
