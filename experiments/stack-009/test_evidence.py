"""Test the six published trial records without a running network."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from verify_timed import CASES, verify, review, records, timeline

ROOT = Path(__file__).resolve().parent / "evidence"


class Evidence(unittest.TestCase):
    def test_published_assignments(self):
        self.assertEqual({p.name for p in ROOT.iterdir()}, set(CASES))
        keys = set()
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            for name in CASES:
                with self.subTest(case=name):
                    trial = ROOT / name
                    report = json.loads((trial / "report.json").read_bytes())
                    result = verify(trial, reports_only=True)
                    keys.add(report["bootstrap"]["sha256"])
                    self.assertTrue(result["signed_completion"])
                    self.assertEqual(result["retries"], 8)
                    self.assertEqual(result["duplicate_deliveries_suppressed"], 4)
                    self.assertFalse(result["independent_operators"] or result["live_finality"])
                    self.assertEqual(result["issuer_frames"], 18)
                    large = name.endswith("-1000000")
                    self.assertEqual(result["confirmed_bytes"], 1000000 if large else 8193)
                    self.assertEqual(result["data_verified"], not large)
                    if large:
                        self.assertEqual(result["verified_data_frames"], 0)
                        self.assertNotIn("observed_gaps_us", result)
                        self.assertGreater(sum(result["rounds_by_phase"]), 6)
                    else:
                        self.assertEqual(result["reannouncements"], sum(result["rounds_by_phase"]))
                        self.assertGreaterEqual(min(result["observed_gaps_us"]), 5000000)
                        self.assertEqual(result["verified_data_frames"], report["full_frames"])
        self.assertEqual(len(keys), 6)

    def test_timer_claims(self):
        for name in CASES:
            r = json.loads((ROOT / name / "report.json").read_bytes())
            for change in (
                lambda a: a["timed_rounds"].pop(0),
                lambda a: a["timed_rounds"][0].__setitem__(2, 1499),
                lambda a: a["timed_rounds"][0].__setitem__(3, 1851),
                lambda a: a["timed_rounds"][0].__setitem__(0, True),
                lambda a: a["idle"][1].__setitem__(3, a["idle"][1][2]+5399),
                lambda a: a["idle"][0].__setitem__(1, 0),
                lambda a: a.update(timed_origin=0)):
                bad = deepcopy(r)
                change(bad["actors"][str(bad["source_nft"])])
                with self.assertRaises(ValueError):
                    timeline(bad)

    def test_first_renewal_signature_and_replay(self):
        trial = ROOT / CASES[0]
        r = json.loads((trial / "report.json").read_bytes())
        boot = (trial / "boot.pcap").read_bytes()
        wire = (trial / "transfer.pcap").read_bytes()
        frames, _ = records(wire, r["full_frames"])
        routes = [f for f in frames[20:] if f[20] == 4 and f[11] == 1 and f[5] == 3]
        self.assertGreaterEqual(len(routes), 3)
        for replacement in (routes[0], routes[1][:-1] + bytes([routes[1][-1] ^ 1])):
            altered = wire.replace(routes[1], replacement, 1)
            r["pcap_sha256"] = sha256(altered).hexdigest()
            with self.assertRaises((ValueError, InvalidSignature)):
                review(r, boot, altered)

    def test_changed_tap_clock(self):
        trial = ROOT / CASES[1]
        r = json.loads((trial / "report.json").read_bytes())
        boot = (trial / "boot.pcap").read_bytes()
        wire = bytearray((trial / "transfer.pcap").read_bytes())
        frames, _ = records(wire, r["full_frames"])
        at = 24+sum(len(frame)+16 for frame in frames[:20])
        for frame in frames[20:]:
            if frame[20] == 4:
                break
            at += len(frame)+16
        # The next record is still ordered. Only move this observation
        # back to the previous DATA or receipt, well before its deadline.
        offset = 24
        while offset < at:
            prev = offset
            offset += 16+int.from_bytes(wire[offset+8:offset+12], "little")
        wire[at:at+8] = wire[prev:prev+8]
        r["pcap_sha256"] = sha256(wire).hexdigest()
        with self.assertRaisesRegex(ValueError, "timer and capture"):
            review(r, boot, bytes(wire))
