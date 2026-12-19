"""The component answer checker accepts only the expected four byte strings."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import window_review as review


class ComponentPackages(unittest.TestCase):
    def test_inventory_and_hashes(self):
        from io import BytesIO
        from zipfile import ZipFile
        from window_kit import build

        exercise, review_zip = build()
        for blob, digest, names in (
            (exercise, "1eeeaae4f18ed11e5d5803b075d44706014fc9b44bf732f8996abb88579f014e",
             {"START.md", "PORT.md", "NOTES.md", "parameters.json", "registry.json",
              "wire-format.json", "checkpoint-example.json"}),
            (review_zip, "e85075fe79e106c4d8f5469c0bf53ecd467ae32f869be178d89fc8ab9f755463",
             {"START.md", "window_review.py", "active-window-results.json"}),
        ):
            self.assertEqual(sha256(blob).hexdigest(), digest)
            with ZipFile(BytesIO(blob)) as archive:
                self.assertEqual(archive.namelist(), sorted(names | {"SHA256SUMS.txt"}))
                expected = "".join(f"{sha256(archive.read(k)).hexdigest()}  {k}\n"
                                   for k in sorted(names)).encode()
                self.assertEqual(archive.read("SHA256SUMS.txt"), expected)


class ComponentReview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.answers = root / "answers"
        self.answers.mkdir()
        reference = root / "reference.json"
        rows = []
        for name in review.NAMES:
            raw = json.dumps([name]).encode()
            (self.answers / (name + ".json")).write_bytes(raw)
            rows.append(dict(name=name, digest=sha256(raw).hexdigest()))
        reference.write_text(json.dumps(dict(results=rows)))
        override = patch.object(review, "REFERENCE", reference)
        override.start()
        self.addCleanup(override.stop)

    def test_exact_bytes(self):
        self.assertTrue(all(review.compare(self.answers).values()))
        path = self.answers / "renew.json"
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertEqual(review.compare(self.answers),
                         dict(discovery=True, pending=True, renew=False, crossed=True))

    def test_inventory(self):
        path = self.answers / "renew.json"
        path.rename(self.answers / "other.json")
        with self.assertRaises(ValueError):
            review.compare(self.answers)
        path.symlink_to("pending.json")
        with self.assertRaises(ValueError):
            review.compare(self.answers)
        (self.answers / "other.json").rename(self.answers.parent / "other.json")
        with self.assertRaises(ValueError):
            review.compare(self.answers)

    def test_size(self):
        for size in (0, (1 << 20) + 1):
            with self.subTest(size=size):
                (self.answers / "renew.json").write_bytes(b"0" * size)
                with self.assertRaises(ValueError):
                    review.compare(self.answers)
