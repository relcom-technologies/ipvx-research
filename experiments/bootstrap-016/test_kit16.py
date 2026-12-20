"""Verify the public H4 exercise and the two extracted roles."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from cases16 import cases
from rotation16 import verify_fourth
from kit16 import COUNT, NAMES, SHARED, export, package
from collect13 import collect
from judge13 import digest, document
from judge16 import judge


class Exercise(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = cases()

    def test_examples(self):
        accepted = []
        self.assertEqual(len(dict(self.rows)), 48)
        for raw, answer in self.rows:
            fields = raw[:312], raw[312], raw[313:345], raw[345:1284], raw[1284:]
            if answer is None:
                with self.assertRaises(ValueError):
                    verify_fourth(*fields)
                continue
            self.assertEqual(len(raw), 2223)
            self.assertEqual(answer, b"\x02"+sha256(b"IPvX/BOOTSTRAP-001\0"+raw[1306:1474]).digest())
            head = verify_fourth(*fields)
            self.assertEqual(answer[1:], head.checkpoint.block_hash)
            accepted.append(raw[312])
        self.assertEqual(sorted(accepted), [3, 4])
        for bad in (b"", b"\x01"+bytes(32), b"\x02"+bytes(31), b"\x02"+bytes(33), True):
            with self.assertRaises(ValueError):
                package([(self.rows[0][0], bad)]+self.rows[1:])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.inputs, self.review, self.results = root/"inputs", root/"review", root/"answers.json"
        self.kits = root/"kits"
        self.report = export(self.kits)
        for folder, role in ((self.inputs, "implementer"), (self.review, "reviewer")):
            with ZipFile(self.kits/f"bootstrap-016-{role}.zip") as z:
                z.extractall(folder)

    def test_reproducibility_and_roles(self):
        files = package(self.rows)
        self.assertEqual(files, {p.name: p.read_bytes() for p in self.kits.iterdir()})
        self.assertEqual(self.report, dict(count=48, sha256={k: digest(v) for k, v in files.items()}))
        with self.assertRaises(ValueError):
            export(self.kits)
        self.assertEqual({p.name for p in self.inputs.iterdir()},
                         {*NAMES, "index.md", "manual.md", "reader.md", "collect13.py"})
        self.assertEqual((self.inputs/"collect13.py").read_bytes(), (SHARED/"collect13.py").read_bytes())
        self.assertIn(digest((self.inputs/"manual.md").read_bytes()), (self.inputs/"reader.md").read_text())

    def test_results_and_binding(self):
        decisions = [subprocess.CompletedProcess([], 0, answer, b"") if answer else
                     subprocess.CompletedProcess([], 1, b"", b"REJECT\n") for _, answer in self.rows]
        with patch("collect13.subprocess.run", side_effect=decisions):
            data = collect(self.inputs, Path(sys.executable).resolve())
        self.results.write_bytes(document(data))
        self.assertEqual(judge(self.inputs, self.results, self.review),
                         dict(count=COUNT, matched=COUNT, failed=[]))
        for path in (self.inputs/"manual.md", self.inputs/NAMES[0],
                     self.review/"expected.json", self.review/"binding.json"):
            raw = path.read_bytes()
            path.write_bytes(raw+b"x")
            with self.assertRaises(ValueError):
                judge(self.inputs, self.results, self.review)
            path.write_bytes(raw)
        data["cases"][1].update(status="timeout", stdout="", stderr="")
        self.results.write_bytes(document(data))
        self.assertEqual(judge(self.inputs, self.results, self.review)["failed"], [2])
        data["cases"][1].update(sha256=data["cases"][0]["sha256"])
        self.results.write_bytes(document(data))
        with self.assertRaises(ValueError):
            judge(self.inputs, self.results, self.review)

    def test_standalone_commands(self):
        # A local echo program cannot produce a compliant H4 decision.
        cmd = [sys.executable, "-I", "-S", "-B"]
        run = subprocess.run([*cmd, self.inputs/"collect13.py", Path("/bin/cat").resolve(), self.results],
                             capture_output=True, check=True, timeout=15)
        self.assertEqual(run.stdout.decode().strip(), digest(self.results.read_bytes()))
        compare = [*cmd, self.review/"judge16.py", self.inputs, self.results]
        result = subprocess.run(compare, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["failed"], list(range(1, COUNT+1)))
        self.results.write_text("[]")
        self.assertEqual(subprocess.run(compare, capture_output=True, timeout=10).returncode, 2)


if __name__ == "__main__":
    unittest.main()
