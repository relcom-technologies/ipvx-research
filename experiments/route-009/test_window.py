"""The component answer checker accepts only the expected four byte strings."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import window_review as review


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
        path.symlink_to("other.json")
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
