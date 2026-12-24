"""Reproduce the two offline files and require both readers to match each decision."""

from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import vectors


HERE = Path(__file__).resolve().parent


class RankingVectors(unittest.TestCase):
    def test_regeneration(self):
        request, response = vectors.generate()
        self.assertEqual(request, (HERE / "cases.json").read_bytes())
        self.assertEqual(response, (HERE / "expected.json").read_bytes())
        self.assertEqual(len({row["bytes"] for row in json.loads(request)["cases"]}), 56)
        outcomes = Counter((row["exit"], row["bytes"][:2]) for row in json.loads(response)["answers"])
        self.assertEqual(outcomes, {(0, "01"): 23, (0, "00"): 5, (1, ""): 28})

    def check_reader(self, command):
        cases = json.loads((HERE / "cases.json").read_bytes())["cases"]
        answers = json.loads((HERE / "expected.json").read_bytes())["answers"]
        for case, answer in zip(cases, answers, strict=True):
            with self.subTest(case=case["id"]):
                self.assertEqual(case["id"], answer["id"])
                self.compare(command, bytes.fromhex(case["bytes"]), answer["exit"],
                             bytes.fromhex(answer["bytes"]))

        # Construct the 256-record boundary here to keep the portable corpus small.
        # All full-length primary records tie until the session comparison.
        primary = [vectors.offer(3, 4, 5, 6, 7, 8, mask=1, session=i) for i in range(255, 0, -1)]
        backup = vectors.offer(9, 10, 11, 12, 13, 14)
        maximum = vectors.document(*primary, backup)
        self.assertEqual(len(maximum), 2 + 256 * 578)
        self.compare(command, maximum, 0, b"\x01\x00\xfe\x00\xff")
        self.compare(command, maximum + b"\x00", 1, b"")
        # A complete 257-record document is invalid even below the byte limit.
        excess = vectors.document(*(vectors.offer(session=i) for i in range(257)))
        self.compare(command, excess, 1, b"")

    def compare(self, command, raw, status, output):
        result = subprocess.run(command, cwd=HERE, input=raw, capture_output=True, timeout=10)
        self.assertEqual((result.returncode, result.stdout), (status, output), result.stderr[:512])

    def test_python(self):
        self.check_reader([sys.executable, "-I", "-B", "rank.py"])

    def test_go(self):
        with tempfile.TemporaryDirectory() as work:
            binary = Path(work) / "rank"
            subprocess.run(["go", "build", "-o", binary, "rank.go"], cwd=HERE, check=True, timeout=120)
            self.check_reader([binary])


if __name__ == "__main__":
    unittest.main()
