"""Pin public comparisons without pretending the ephemeral repeat is reproducible bytewise."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from repeat13 import decisions, encode

HERE = Path(__file__).resolve().parent


class Receipts(unittest.TestCase):
    def retained(self, prefix, nonces):
        raw = (HERE/f"{prefix}review.json").read_bytes()
        original = json.loads(raw)
        receipt = json.loads((HERE/f"{prefix}repeat.json").read_bytes())
        fresh = receipt.pop("repeat_sha256")
        self.assertRegex(fresh, "^[0-9a-f]{64}$")
        self.assertNotEqual(fresh, sha256(raw).hexdigest())
        expected = dict(reference_sha256=sha256(raw).hexdigest(), distinct_keys=64,
                        distinct_nonces=nonces, matching_results=True, fresh_profiles=True,
                        fresh_evidence_hashes=True, independent_operator=False,
                        results=decisions(original))
        self.assertEqual(encode(receipt), encode(expected))
        return original

    def test_worker_loss(self):
        report = self.retained("", 160)
        self.assertEqual((report["data_probes"], report["restarts"]), (264, 12))
        self.assertEqual(report["outcomes"],
                         dict(EXPIRED=24, UNAVAILABLE=104, POLICY_DENIED=40, SENT=96))
        self.assertEqual(report["after_withdrawal"],
                         dict(EXPIRED=12, UNAVAILABLE=24, POLICY_DENIED=40))

    def test_delayed_notice(self):
        report = self.retained("delay-", 192)
        self.assertEqual((report["data_probes"], report["restarts"]), (192, 8))
        offsets = dict(prompt=[], split=[], delayed=[0, 2, 749], last=[0, 2, 749, 750, 1499])
        self.assertEqual([(p["source"], p["mode"], p["late_offsets_ms"]) for p in report["paths"]],
                         [(src, mode, times) for src in (1, 2) for mode, times in offsets.items()])
        self.assertEqual(report["release_after_withdrawal"], 16)
        self.assertEqual(report["after_withdrawal"],
                         dict(EXPIRED=2, UNAVAILABLE=38, POLICY_DENIED=8, SENT=16))
