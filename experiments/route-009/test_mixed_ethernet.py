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
    def test_recorded_restart_and_observed_decision(self):
        manifest = json.loads((HERE/"mixed-ethernet-results.json").read_bytes())
        case = "cross-confirm-installed"
        trial, = [r for r in manifest["trials"] if r["placement"] == 13 and r["case"] == case]
        path = HERE/"mixed-ethernet"/"go13"/(case+".tar")
        used, expected = controls()
        result = one(path, case, 13, manifest["executable_sha256"], used, expected[case])
        self.assertEqual(result, trial)
        self.assertEqual(len(used), 1008+84)
        self.assertEqual(result["router"]["superseded"], 1)
        self.assertEqual(result["router"]["restarts"], 1)
        self.assertEqual(len(result["router"]["receipt_sha256"]), 2)
        with self.assertRaisesRegex(ValueError, "generation receipt mismatch"):
            one(path, case, 13, "00"*32, set(), expected[case])

    def test_envelope_requires_exact_generations(self):
        root = HERE/"mixed-ethernet"/"go7"
        pair = (root/"single-challenge-pending.tar").read_bytes()
        single = (root/"passive-confirm-installed.tar").read_bytes()
        self.assertEqual(set(envelope(pair, 2)), {"ethernet.tar", "go-0.json", "go-1.json"})
        self.assertEqual(set(envelope(single, 1)), {"ethernet.tar", "go-0.json"})
        for raw, count in ((pair, 1), (single, 2), (pair+b"extra", 2),
                           (pair.replace(b"go-1.json", b"go-0.json", 1), 2)):
            with self.subTest(count=count), self.assertRaises(ValueError):
                envelope(raw, count)

    def test_capture_handoff_is_separate(self):
        from io import BytesIO
        from zipfile import ZipFile
        from mixed_kit import build, shared
        material = build()
        self.assertEqual(set(material), {"exercise.zip", "review.zip", "lab.zip"})
        for name, raw in material.items():
            with ZipFile(BytesIO(raw)) as archive:
                files = {f: archive.read(f) for f in archive.namelist() if f != "SHA256SUMS.txt"}
                self.assertEqual(shared.manifest(files), archive.read("SHA256SUMS.txt"))
                if name == "exercise.zip":
                    self.assertEqual(set(files), {"START.md", "TRANSIT.md", "NOTES.md", "registry.json",
                                                  "checkpoint-example.json", "parameters.json",
                                                  "wire-format.json"})
                else:
                    self.assertEqual(sum(f.endswith(".tar") for f in files),
                                     12 if name == "review.zip" else 0)
                    self.assertEqual("experiments/route-009/mixed_review.py" in files, name == "review.zip")
                    self.assertEqual("experiments/route-009/mixed-capture.sh" in files, name == "lab.zip")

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
