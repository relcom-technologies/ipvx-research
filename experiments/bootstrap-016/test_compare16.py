"""Same-team replay across four machines, including duplicate controls."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from compare16 import compare, encode, digest, regular

HERE = Path(__file__).resolve().parent
PORT = HERE/"portability"
FRESH = PORT/"linux-amd64"
SECOND = PORT/"second-linux"
THIRD = PORT/"third-linux"


class Review(unittest.TestCase):
    def setUp(self):
        # The CI CLI replay invokes both actual binaries separately. Use the
        # Python history checks alone here so discovery needs no built code.
        reader = patch("history16.reader")
        self.addCleanup(reader.stop)
        self.calls = reader.start()

    def test_retained(self):
        report = compare(None, [FRESH])
        self.assertEqual(self.calls.call_count, 4)
        self.assertEqual(encode(report), regular(PORT/"compared.json", 16384))
        self.assertEqual(report["distinct_including_reference"]["keys"], 72)
        self.assertEqual(report["totals_per_collection"]["events"], 156)
        self.assertFalse(report["establishes_origin"])
        self.assertFalse(report["establishes_independent_operators"])

    def test_both_guests(self):
        report = compare(None, [FRESH, SECOND])
        self.assertEqual(self.calls.call_count, 6)
        self.assertEqual(encode(report), regular(PORT/"three-hosts.json", 16384))
        self.assertEqual(report["distinct_including_reference"], dict(
            profiles=6, keys=108, nonces=108, sessions=72, packets=36, streams=36))
        initial = json.loads(regular(PORT/"compared.json", 16384))
        self.assertEqual(report["submissions"][:1], initial["submissions"])
        self.assertEqual(report["totals_per_collection"], initial["totals_per_collection"])
        self.assertFalse(report["establishes_independent_operators"])
        self.assertFalse(report["measures_latency"])
        with self.assertRaises(ValueError):
            compare(None, [SECOND, FRESH, SECOND])

    def test_three_guests(self):
        report = compare(None, [FRESH, SECOND, THIRD])
        self.assertEqual(self.calls.call_count, 8)
        self.assertEqual(encode(report), regular(PORT/"four-hosts.json", 16384))
        self.assertEqual(report["distinct_including_reference"], dict(
            profiles=8, keys=144, nonces=144, sessions=96, packets=48, streams=48))
        earlier = json.loads(regular(PORT/"three-hosts.json", 16384))
        self.assertEqual(report["submissions"][:2], earlier["submissions"])
        self.assertEqual(report["totals_per_collection"], earlier["totals_per_collection"])
        self.assertFalse(report["establishes_independent_operators"])
        self.assertFalse(report["establishes_origin"])
        with self.assertRaises(ValueError):
            compare(None, [FRESH, SECOND, THIRD, THIRD])

    def test_repeated_or_mixed_collections(self):
        for inputs in ([], [FRESH]*17, [HERE/"evidence"], [FRESH, FRESH]):
            with self.subTest(count=len(inputs)), self.assertRaises(ValueError):
                compare(None, inputs)
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for entry in FRESH.iterdir():
                original = HERE/"evidence"/entry.name
                path = original if entry.name == "1-control.json" else entry
                (folder/entry.name).write_bytes(path.read_bytes())
            with self.assertRaises(ValueError):
                compare(None, [folder])

    def test_summary_only_repeat(self):
        first = json.loads(regular(PORT/"first-repeat.json", 65536))
        reference = regular(HERE/"review.json", 65536)
        self.assertEqual(first["reference_sha256"], digest(reference))
        self.assertFalse(first["retained_repeat_frames"])
        self.assertTrue(first["repeated_invariants"])
        anchor = json.loads(reference)
        current = first["repeat"]
        for field in ("totals", "trials"):
            self.assertEqual(encode(anchor[field]), encode(current[field]))
        other = json.loads((PORT/"compared.json").read_bytes())["submissions"][0]
        local = json.loads((HERE/"repeat.json").read_bytes())["repeat"]
        for earlier in (anchor, local, other):
            self.assertTrue(set(earlier["profiles"]).isdisjoint(current["profiles"]))
            self.assertEqual(earlier["sha256"].keys(), current["sha256"].keys())
            self.assertTrue(set(earlier["sha256"].values()).isdisjoint(current["sha256"].values()))
