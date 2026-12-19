"""Check portable receipt verification without access to network interfaces."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from mixed_review import (CASES, DOMAIN, HERE, canonical, compare, controls, envelope,
                          one, segments, series, signed)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class Counters(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw()
        self.value = dict(node=7, generation=1, executable_sha256="ab"*32,
                          checkpoint="12"*80, events_sha256="cd"*32,
                          counters=dict(counts=[0, 3, 0, 2, 2, 2, 2], boots=1,
                                        installs=2, replacements=0, direct=0))

    def encode(self, value, domain=DOMAIN):
        sig = self.key.sign(domain+canonical(value))
        return canonical(dict(value, signature=sig.hex()))+b"\n"

    def test_exact_receipt(self):
        raw = self.encode(self.value)
        signed(raw, self.public, self.value)
        with self.assertRaisesRegex(ValueError, "signature"):
            signed(self.encode(self.value, b""), self.public, self.value)
        other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        with self.assertRaisesRegex(ValueError, "signature"):
            signed(raw, other, self.value)
        with self.assertRaisesRegex(ValueError, "canonical"):
            signed(raw+b"\n", self.public, self.value)

    def test_correct_signature_cannot_replace_observation(self):
        for k, v in (("generation", 0), ("node", 13), ("events_sha256", "00"*32),
                     ("executable_sha256", "ff"*32), ("checkpoint", "ff"*80),
                     ("unexpected", True), ("generation", True)):
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, "receipt mismatch"):
                signed(self.encode(dict(self.value, **{k: v})), self.public, self.value)
        for k in ("installs", "direct", "replacements", "counts", "boots"):
            changed = deepcopy(self.value)
            if k == "counts":
                changed["counters"][k][3] += 1
            else:
                changed["counters"][k] += 1
            with self.subTest(field=k), self.assertRaisesRegex(ValueError, "receipt mismatch"):
                signed(self.encode(changed), self.public, self.value)

    def test_generation_hashes_exclude_watchdog_intervals(self):
        a = [[10, "boot", 0], [15, "halt", 0]]
        b = [[20, "boot", 1], [30, "finish", 1]]
        wrapper = [[16, "down", 9], [17, "rx", 4, "01"*32], [17, "drop", 4, "01"*32]]
        self.assertEqual(segments(a+wrapper+b),
                         [sha256(canonical(part)).hexdigest() for part in (a, b)])
        for broken in (a[:1]+b, a[1:], a+b[:1]):
            with self.assertRaises(ValueError):
                segments(broken)


class Captures(unittest.TestCase):
    def test_reject_incomplete_observation(self):
        prefix = (HERE/"incomplete"/"go7-single-challenge-installed.tar.part").read_bytes()
        self.assertEqual(sha256(prefix).hexdigest(),
                         "cf19e3f9e93f04b711ea44afe176317239aae686fa5f8cf3e9763b425211acec")
        with self.assertRaisesRegex(ValueError, "truncated|envelope"):
            envelope(prefix, 2)

    def test_bad_assignments(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            with self.assertRaisesRegex(ValueError, "assignment set"):
                series(root, "00"*32)
            for name in ("go7", "go13"):
                (root/name).mkdir()
            with self.assertRaisesRegex(ValueError, "trial set"):
                series(root, "00"*32)

    def test_baseline_requires_recovery(self):
        _, expected = controls()
        for case in CASES:
            control = expected[case]
            compare(control, control)
            with self.assertRaisesRegex(ValueError, "recovery_retries"):
                compare(control, dict(control, recovery_retries=0))
            changed = deepcopy(control)
            changed["handshake_replay"]["superseded"] = 0
            with self.assertRaisesRegex(ValueError, "superseded"):
                compare(control, changed)
