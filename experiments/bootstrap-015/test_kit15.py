"""Public IXQ5 examples and stand-alone archive comparison."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cases15 import cases
from kit15 import COUNT, SHARED, export, package
from collect13 import collect
from judge13 import digest, document
from judge15 import judge


class Examples(unittest.TestCase):
    def test_examples(self):
        rows = cases()
        self.assertEqual(len(dict(rows)), 48)
        self.assertEqual(rows, cases())
        accepted = Counter()
        for raw, answer in rows:
            if answer is None:
                continue
            self.assertEqual(len(raw), 180)
            self.assertEqual(raw[83:84], answer)
            self.assertEqual(raw[33:65], raw[84:116])
            self.assertTrue(any(raw[33:65]))
            self.assertEqual(raw[65:83], bytes.fromhex(
                f"0201000000050201000000{raw[0]:02x}88b5")+b"IXQ5")
            key = Ed25519PublicKey.from_public_bytes(raw[1:33])
            key.verify(raw[116:], b"IPvX/BOOTSTRAP-015/request\0"+raw[65:116])
            accepted[raw[0], raw[83]] += 1
        self.assertEqual(accepted, {(s, n): 4 for s in (3, 4) for n in (1, 2, 3)})

    def test_answer_encoding(self):
        rows = cases()
        for bad in (b"", b"\x00", b"\x04", b"2", b"\x01\n", 1, True):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                package([(rows[0][0], bad)]+rows[1:])
        with self.assertRaises(ValueError):
            package(rows[1:])


class Archives(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name).resolve()
        self.inputs, self.review, self.results = home/"inputs", home/"review", home/"answers.json"
        self.directory = home/"kits"
        self.report = export(self.directory)
        for folder, role in ((self.inputs, "implementer"), (self.review, "reviewer")):
            with ZipFile(self.directory/f"bootstrap-015-{role}.zip") as z:
                z.extractall(folder)

    def answers(self):
        runs = [subprocess.CompletedProcess([], 0, answer, b"") if answer else
                subprocess.CompletedProcess([], 1, b"", b"REJECT\n") for _, answer in cases()]
        with patch("collect13.subprocess.run", side_effect=runs):
            data = collect(self.inputs, Path(sys.executable).resolve())
        self.results.write_bytes(document(data))
        return data

    def test_isolation_and_binding(self):
        files = package(cases())
        self.assertEqual(files, {p.name: p.read_bytes() for p in self.directory.iterdir()})
        self.assertEqual(self.report, dict(count=48, sha256={k: digest(v) for k, v in files.items()}))
        with self.assertRaises(ValueError):
            export(self.directory)
        self.assertEqual({p.name for p in self.inputs.iterdir()},
                         {"manual.md", "reader.md", "index.md", "collect13.py"} |
                         {f"case-{i:04}.bin" for i in range(1, COUNT+1)})
        for root, name in ((self.inputs, "collect13.py"), (self.review, "judge13.py")):
            self.assertEqual((root/name).read_bytes(), (SHARED/name).read_bytes())
        self.assertIn(digest((self.inputs/"manual.md").read_bytes()),
                      (self.inputs/"reader.md").read_text())
        self.answers()
        self.assertEqual(judge(self.inputs, self.results, self.review),
                         dict(count=48, matched=48, failed=[]))
        for path in (self.inputs/"case-0011.bin", self.inputs/"manual.md",
                     self.review/"expected.json", self.review/"binding.json"):
            raw = path.read_bytes()
            path.write_bytes(raw+b"x")
            with self.assertRaises(ValueError):
                judge(self.inputs, self.results, self.review)
            path.write_bytes(raw)

    def test_mismatch_and_unbound(self):
        data = self.answers()
        rows = data["cases"]
        rows[0].update(status="timeout", stdout="", stderr="")
        rows[1].update(status="oversize", stdout="", stderr="")
        rows[2].update(status=0, stdout="31", stderr="")
        rows[3].update(status=0, stdout="010a", stderr="")
        self.results.write_bytes(document(data))
        self.assertEqual(judge(self.inputs, self.results, self.review)["failed"], [1, 2, 3, 4])
        for change in (dict(id=True), dict(sha256=rows[1]["sha256"]),
                       dict(stdout="01"), dict(status=False)):
            original = rows[0]
            rows[0] = dict(original, **change)
            self.results.write_bytes(document(data))
            with self.assertRaises(ValueError):
                judge(self.inputs, self.results, self.review)
            rows[0] = original

    def test_extracted_commands(self):
        def compare(code):
            run = subprocess.run([sys.executable, "-I", "-S", "-B", self.review/"judge15.py",
                                  self.inputs, self.results], capture_output=True, timeout=10)
            self.assertEqual(run.returncode, code, run.stderr)
            return json.loads(run.stdout) if run.stdout else None

        # Echoing an input never gives the expected success or rejection.
        out = subprocess.run([sys.executable, "-I", "-S", "-B", self.inputs/"collect13.py",
                              Path("/bin/cat").resolve(), self.results],
                             check=True, capture_output=True, timeout=15)
        self.assertEqual(out.stdout.decode().strip(), digest(self.results.read_bytes()))
        self.assertEqual(compare(1)["failed"], list(range(1, COUNT+1)))
        self.answers()
        self.assertEqual(compare(0)["matched"], COUNT)
        self.results.write_text("[]")
        self.assertIsNone(compare(2))


if __name__ == "__main__":
    unittest.main()
