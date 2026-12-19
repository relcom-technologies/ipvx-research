"""Synthetic IXT3 distribution tests. No retained trial or external reader."""

from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from collect13 import collect
from judge13 import digest, document, judge
from kit13 import package


ROWS = [(b"a", b"x" * 37), (b"b", None)]
BINARY = Path(sys.executable).resolve()
OK = subprocess.CompletedProcess([], 0, ROWS[0][1], b"")
REFUSAL = subprocess.CompletedProcess([], 1, b"", b"REJECT\n")


class KitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.kits = package(ROWS, b"reader", b"review")
        self.results = root/"results.json"
        self.developer, self.reviewer = root/"implementer", root/"reviewer"
        for target in (self.developer, self.reviewer):
            raw = self.kits[f"bootstrap-013-{target.name}.zip"]
            with ZipFile(BytesIO(raw)) as archive:
                archive.extractall(target)

    def test_isolation_and_binding(self):
        self.assertEqual(self.kits, package(ROWS, b"reader", b"review"))
        self.assertEqual({p.name for p in self.developer.iterdir()},
                         {"index.md", "reader.md", "collect13.py", "case-0001.bin", "case-0002.bin"})
        self.assertEqual({p.name for p in self.reviewer.iterdir()},
                         {"index.md", "judge13.py", "binding.json", "expected.json"})
        self.assertNotIn(ROWS[0][1].hex().encode(), self.kits["bootstrap-013-implementer.zip"])
        binding = json.loads((self.reviewer/"binding.json").read_bytes())
        self.assertEqual(binding["implementer_sha256"],
                         digest(self.kits["bootstrap-013-implementer.zip"]))
        self.assertEqual(binding["review_sha256"], digest(b"review"))
        with self.assertRaises(ValueError):
            package([(b"input", b"short")], b"reader", b"review")

    def save(self):
        with patch("collect13.subprocess.run", side_effect=[OK, REFUSAL]):
            self.results.write_bytes(document(collect(self.developer, BINARY)))

    def test_materials(self):
        self.save()
        for path in (self.developer/"case-0002.bin", self.developer/"reader.md",
                     self.reviewer/"expected.json"):
            original = path.read_bytes()
            path.write_bytes(original+b" ")
            with self.assertRaises(ValueError):
                judge(self.developer, self.results, self.reviewer)
            path.write_bytes(original)
        (self.developer/"extra").touch()
        with self.assertRaises(ValueError):
            judge(self.developer, self.results, self.reviewer)

    def test_invalid_submission(self):
        self.save()
        original = self.results.read_bytes()
        invalid = [original + b" ", original.replace(b'"id": 1,', b'"id": 1, "id": 1,'),
                   b"{}", b"\xff", original.replace(b'"reader.md"', b'"other"')]
        for field, value in (("id", True), ("status", False), ("stdout", "ff0"),
                             ("sha256", "0"*64), ("stderr", "AB")):
            data = json.loads(original)
            data["cases"][0][field] = value
            invalid.append(document(data))
        for raw in invalid:
            self.results.write_bytes(raw)
            with self.assertRaises(ValueError):
                judge(self.developer, self.results, self.reviewer)

    @patch("collect13.subprocess.run")
    def test_all_cases_and_channels(self, run):
        for results, failed in (
            ([OK, REFUSAL], []),
            ([REFUSAL, OK], [1, 2]),
            ([subprocess.CompletedProcess([], 0, OK.stdout, b"x"), REFUSAL], [1]),
            ([OK, subprocess.CompletedProcess([], 1, b"", b"REJECT")], [2]),
            ([OK, subprocess.CompletedProcess([], 0, b"", b"REJECT\n")], [2]),
            ([subprocess.CompletedProcess([], 0, OK.stdout+b"x", b""), REFUSAL], [1]),
            ([subprocess.TimeoutExpired("reader", 10), REFUSAL], [1]),
        ):
            run.reset_mock()
            run.side_effect = results
            self.results.write_bytes(document(collect(self.developer, BINARY)))
            report = judge(self.developer, self.results, self.reviewer)
            self.assertEqual(report, dict(count=2, matched=2-len(failed), failed=failed))
            self.assertEqual([call.kwargs["input"] for call in run.call_args_list], [b"a", b"b"])
            self.assertEqual(run.call_args.kwargs["env"]["PATH"], os.environ.get("PATH", os.defpath))

    def test_separate_commands(self):
        python = [sys.executable, "-I", "-S", "-B"]
        record = python + [self.developer/"collect13.py", Path("/bin/cat").resolve(), self.results]
        compare = python + [self.reviewer/"judge13.py", self.developer, self.results]
        saved = subprocess.run(record, capture_output=True, timeout=15, check=True)
        first = self.results.read_bytes()
        self.assertEqual(saved.stdout.decode().strip(), digest(first))
        self.assertNotEqual(subprocess.run(record, capture_output=True, timeout=15).returncode, 0)
        self.assertEqual(first, self.results.read_bytes())
        # cat emits the original test octets. Neither matches these two answers.
        mismatch = subprocess.run(compare, capture_output=True, timeout=15)
        self.assertEqual(mismatch.returncode, 1)
        self.assertEqual(json.loads(mismatch.stdout)["failed"], [1, 2])
        self.save()
        subprocess.run(compare, capture_output=True, timeout=15, check=True)
        self.results.write_bytes(b"[]")
        self.assertEqual(subprocess.run(compare, capture_output=True, timeout=15).returncode, 2)


if __name__ == "__main__":
    unittest.main()
