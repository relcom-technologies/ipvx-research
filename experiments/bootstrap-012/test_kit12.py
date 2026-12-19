"""Exercise the two distributions with tiny synthetic inputs, without a reader."""
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import check12
import collect12
from export12 import digest, encode, package


HERE = Path(__file__).resolve().parent


def read(name):
    if name.endswith(".md"):
        return b"fixture guide"
    return (HERE/Path(name).name).read_bytes()


def unpack(raw):
    with ZipFile(BytesIO(raw)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


class Kits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        files = {f"case-{i:03}.bin": bytes([i]) for i in range(1, 4)}
        cases = [dict(id=i, sha256=digest(raw)) for i, raw in enumerate(files.values(), 1)]
        files["cases.json"] = encode(dict(schema="BOOTSTRAP-012/1", cases=cases))
        rows = [dict(id=i, verdict="") for i in range(1, 4)]
        doc = dict(cases_sha256=digest(files["cases.json"]), answers=rows)
        files["answer-template.json"] = encode(doc)
        rows[1]["verdict"], rows[2]["verdict"] = "ab"*380, "REJECT"
        cls.files, cls.reference = files, encode(doc)
        cls.archives = package("1"*40, read, files, cls.reference)
        cls.inputs, cls.review = map(unpack, cls.archives)
        cls.binding = cls.review["binding.json"]

    def test_isolation_and_reproduction(self):
        self.assertEqual(self.archives, package("1"*40, read, self.files, self.reference))
        shared = {"binding.json", "revision.txt", "SHA256SUMS.txt", "START.md"}
        self.assertEqual(self.inputs.keys(), shared | self.files.keys()
                         | {"collect12.py", "reader.md", "assembly.md"})
        self.assertEqual(self.review.keys(), shared | {"check12.py", "expected.json"})
        self.assertEqual(json.loads(self.binding)["inputs_sha256"], digest(self.archives[0]))
        for raw in self.inputs.values():
            self.assertNotIn(digest(self.reference).encode(), raw)
            self.assertNotIn(b"ab"*380, raw)
        for files in (dict(self.files, extra=b"private"),
                      {**self.files, "answer-template.json": self.reference},
                      {**self.files, "case-001.bin": b"changed"}):
            with self.assertRaises(ValueError):
                package("1"*40, read, files, self.reference)

    def test_invalid_answers_and_binding(self):
        def altered(verdict):
            doc = json.loads(self.reference)
            doc["answers"][0]["verdict"] = verdict
            return encode(doc)
        for value in ("0", "0000000G", "A"*8, "ff"*384, "REJECT\n", [], 0, False, None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                check12.compare(self.binding, self.reference, altered(value))
        for raw in (self.reference+b"{}", b"\xff", self.reference.ljust(check12.LIMIT+1),
                    self.reference.replace(b'"id": 1,', b'"id": 1, "id": 1,'),
                    self.reference.replace(b'"id": 1,', b'"id": true,'),
                    self.reference.replace(b'"id": 2,', b'"id": 3,'),
                    self.reference.replace(b'"cases_sha256": "', b'"cases_sha256": "0')):
            with self.assertRaises(ValueError):
                check12.compare(self.binding, self.reference, raw)
        for binding, ref in ((self.inputs["binding.json"], self.reference),
                             (self.binding, self.reference+b" "),
                             (self.binding.replace(b'"count": 3', b'"count": 3, "count": 3'),
                              self.reference)):
            with self.assertRaises(ValueError):
                check12.compare(binding, ref, self.reference)

    def test_reviewer_cli(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name, raw in self.review.items():
                (root/name).write_bytes(raw)
            command = [sys.executable, "-I", "-S", "-B", root/"check12.py", root/"answer"]
            for answer, code in ((self.reference, 0), (self.files["answer-template.json"], 1),
                                 (b"[]", 2)):
                (root/"answer").write_bytes(answer)
                run = subprocess.run(command, capture_output=True, timeout=10)
                self.assertEqual(run.returncode, code)
                if code == 1:
                    self.assertEqual(json.loads(run.stdout)["failed"], [2, 3])
            (root/"linked").symlink_to(root/"expected.json")
            run = subprocess.run(command[:-1]+[root/"linked"], capture_output=True, timeout=10)
            self.assertEqual(run.returncode, 2)

    @patch("collect12.subprocess.run")
    def test_binary_collector(self, run):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name, raw in self.inputs.items():
                (root/name).write_bytes(raw)
            program = Path(__file__).resolve()
            def result(code=0, out=b"", err=b""):
                return subprocess.CompletedProcess([], code, out, err)
            run.side_effect = [result(), result(out=b"\xab"*380), result(1, b"", b"REJECT\n")]
            self.assertEqual(encode(collect12.collect(root, program)), self.reference)
            run.side_effect = None
            for response in (result(out=b"abc"), result(out=b"x"*384), result(1),
                             result(1, b"x", b"REJECT\n"), result(err=b"warning")):
                run.return_value = response
                with self.assertRaisesRegex(ValueError, "binary interface"):
                    collect12.collect(root, program)
            run.reset_mock()
            (root/"case-001.bin").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "case 1 changed"):
                collect12.collect(root, program)
            (root/"case-001.bin").rename(root/"other")
            (root/"case-001.bin").symlink_to(root/"other")
            with self.assertRaisesRegex(ValueError, "invalid file"):
                collect12.collect(root, program)
            (root/"binding.json").write_bytes(self.inputs["binding.json"]+b"{}")
            with self.assertRaises(ValueError):
                collect12.collect(root, program)
            run.assert_not_called()
