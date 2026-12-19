"""Synthetic packaging and comparison tests. No trial data or external readers."""
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from kit14 import COUNT, SHARED, package
from collect13 import collect
from judge13 import digest, document
from judge14 import judge

ROWS = [(bytes([i]), bytes([i])*33 if i % 2 else None) for i in range(COUNT)]


class Distribution(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name).resolve()
        self.inputs, self.review, self.results = home/"inputs", home/"review", home/"answers.json"
        self.packages = package(ROWS)
        for dest, role in ((self.inputs, "implementer"), (self.review, "reviewer")):
            with ZipFile(BytesIO(self.packages[f"bootstrap-014-{role}.zip"])) as z:
                z.extractall(dest)

    def save(self):
        runs = [subprocess.CompletedProcess([], 0, answer, b"") if answer else
                subprocess.CompletedProcess([], 1, b"", b"REJECT\n") for _, answer in ROWS]
        with patch("collect13.subprocess.run", side_effect=runs):
            data = collect(self.inputs, Path(sys.executable).resolve())
        self.results.write_bytes(document(data))
        return data

    def test_isolation_and_binding(self):
        self.assertEqual(self.packages, package(ROWS))
        self.assertEqual({p.name for p in self.inputs.iterdir()},
                         {"manual.md", "reader.md", "index.md", "collect13.py"} |
                         {f"case-{i:04}.bin" for i in range(1, COUNT+1)})
        for root, name in ((self.inputs, "collect13.py"), (self.review, "judge13.py")):
            self.assertEqual((root/name).read_bytes(), (SHARED/name).read_bytes())
        self.assertIn(digest((self.inputs/"manual.md").read_bytes()),
                      (self.inputs/"reader.md").read_text())
        self.save()
        self.assertEqual(judge(self.inputs, self.results, self.review),
                         dict(count=56, matched=56, failed=[]))
        for path in (self.inputs/"case-0011.bin", self.inputs/"manual.md",
                     self.review/"expected.json", self.review/"binding.json"):
            raw = path.read_bytes()
            path.write_bytes(raw+b"x")
            with self.assertRaises(ValueError):
                judge(self.inputs, self.results, self.review)
            path.write_bytes(raw)

    def test_exact_success_length(self):
        for size in (32, 34, 37):
            with self.assertRaises(ValueError):
                package([(b"input", bytes(size))]*COUNT)
        data = self.save()
        for i, size in enumerate((32, 34, 37)):
            data["cases"][1+2*i]["stdout"] = "01"*size
        data["cases"][6].update(status="timeout", stderr="")
        self.results.write_bytes(document(data))
        self.assertEqual(judge(self.inputs, self.results, self.review)["failed"], [2, 4, 6, 7])

    def test_extracted_commands(self):
        # /bin/cat echoes our one-octet inputs. Every answer must differ.
        collect_cmd = [sys.executable, "-I", "-S", "-B", self.inputs/"collect13.py",
                       Path("/bin/cat").resolve(), self.results]
        def compare(status):
            reply = subprocess.run([sys.executable, "-I", "-S", "-B", self.review/"judge14.py",
                                    self.inputs, self.results], capture_output=True, timeout=10)
            self.assertEqual(reply.returncode, status, reply.stderr)
            return json.loads(reply.stdout) if reply.stdout else None

        out = subprocess.run(collect_cmd, check=True, capture_output=True, timeout=15)
        self.assertEqual(out.stdout.decode().strip(), digest(self.results.read_bytes()))
        self.assertEqual(compare(1)["failed"], list(range(1, 57)))
        data = self.save()
        self.assertEqual(compare(0)["matched"], 56)
        data["cases"][0]["id"] = True
        self.results.write_bytes(document(data))
        self.assertIsNone(compare(2))


if __name__ == "__main__":
    unittest.main()
