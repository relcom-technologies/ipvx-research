"""Audit local-root captures and challenge substitutions offline."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

from verify_local import parse, review, verify
from verify_timed import CASES, records

ROOT = Path(__file__).resolve().parent / "evidence"


def read_case(name):
    directory = ROOT/name
    report = json.loads((directory/"report.json").read_bytes())
    return (report, (directory/"boot.pcap").read_bytes(),
            (directory/"transfer.pcap").read_bytes(), (directory/"local.bin").read_bytes())


class LocalEvidence(unittest.TestCase):
    def setUp(self):
        for target in ("socket.socket", "socket.getaddrinfo", "socket.create_connection"):
            self.enterContext(patch(target, side_effect=AssertionError("network")))

    def test_selected_roots(self):
        self.assertEqual({p.name for p in ROOT.iterdir()}, set(CASES))
        starts, profiles, labels = set(), set(), set()
        for name in CASES:
            with self.subTest(case=name):
                trial = ROOT/name
                local = (trial/"local.bin").read_bytes()
                report = json.loads((trial/"report.json").read_bytes())
                result = verify(trial, reports_only=True)
                pins = parse(local)
                starts.add(pins.start)
                profiles.add(pins.profile)
                labels.add(local[4:56])
                self.assertEqual(result["profile"], pins.profile.hex())
                self.assertEqual(result["start"], pins.start.hex())
                self.assertEqual(result["local_sha256"], sha256(local).hexdigest())
                self.assertTrue(result["signed_completion"])
                self.assertFalse(result["live_finality"] or result["independent_operators"])
                self.assertEqual(result["issuer_frames"], 18)
                self.assertEqual(result["retries"], 8)
                self.assertEqual(result["duplicate_deliveries_suppressed"], 4)
                self.assertLessEqual(result["recovery_us"], 2000000)
                large = name.endswith("-1000000")
                self.assertEqual(result["confirmed_bytes"], 1000000 if large else 8193)
                self.assertEqual(result["data_verified"], not large)
                self.assertEqual(result["verified_data_frames"], 0 if large else report["full_frames"])
                if large:
                    self.assertNotIn("observed_gaps_us", result)
                else:
                    self.assertGreaterEqual(min(result["observed_gaps_us"]), 5000000)
        self.assertEqual((len(starts), len(profiles), len(labels)), (6, 6, 1))

    def test_external_pins(self):
        for name in CASES:
            for other in CASES:
                if other != name:
                    with self.subTest(trial=name, pins=other), self.assertRaisesRegex(ValueError, "local digest"):
                        verify(ROOT/name, reports_only=True, local_path=ROOT/other/"local.bin")
                    # Check all thirty substitutions even if the report
                    # has been rewritten to agree with the foreign file.
                    alternate = (ROOT/other/"local.bin").read_bytes()
                    pins = parse(alternate)
                    report = json.loads((ROOT/name/"report.json").read_bytes())
                    report.update(local_sha256=sha256(alternate).hexdigest(), profile=pins.profile.hex())
                    report["test_trust"]["witnesses"] = [k.hex() for k in pins.witnesses]
                    report["bootstrap"]["pins"] = {str(n): k.hex() for n,k in enumerate(pins.devices, 1)}
                    with self.subTest(trial=name, pins=other), self.assertRaisesRegex(ValueError, "challenge"):
                        review(report, (ROOT/name/"boot.pcap").read_bytes(), None, alternate)
        trial = ROOT/CASES[0]
        with tempfile.TemporaryDirectory() as work:
            external = Path(work)/"selected.bin"
            local = (trial/"local.bin").read_bytes()
            external.write_bytes(local)
            self.assertEqual(verify(trial, local_path=external), verify(trial))
            for bad in (local[:-1], local+b"!", local[:56]+local[88:120]+local[88:]):
                external.write_bytes(bad)
                with self.assertRaises(ValueError):
                    verify(trial, local_path=external)

    def test_report_cannot_replace_roots(self):
        report, boot, data, local = read_case(CASES[0])
        alternate = (ROOT/CASES[1]/"local.bin").read_bytes()
        foreign = parse(alternate)
        rebound = deepcopy(report)
        for section, key, value in (
                ("test_trust", "witnesses", [k.hex() for k in foreign.witnesses]),
                ("bootstrap", "pins", {str(i): p.hex() for i, p in enumerate(foreign.devices, 1)})):
            bad = deepcopy(report)
            bad[section][key] = value
            with self.assertRaisesRegex(ValueError, "local witness or device mismatch"):
                review(bad, boot, data, local)
            rebound[section][key] = value
        # Even with matching report metadata, the recorded enrollment
        # challenge must belong to the independently selected profile.
        rebound.update(local_sha256=sha256(alternate).hexdigest(), profile=foreign.profile.hex())
        with self.assertRaisesRegex(ValueError, "challenge"):
            review(rebound, boot, data, alternate)

        # A foreign roster alone changes the genesis predecessor but
        # leaves the profile and enrollment challenges intact.
        mixed = local[:184]+alternate[184:]
        self.assertEqual(parse(mixed).profile, parse(local).profile)
        rebound = deepcopy(report)
        rebound["local_sha256"] = sha256(mixed).hexdigest()
        rebound["bootstrap"]["pins"] = {str(i): p.hex() for i, p in enumerate(foreign.devices, 1)}
        with self.assertRaisesRegex(ValueError, "unapproved device"):
            review(rebound, boot, data, mixed)

    def test_foreign_profile_before_and_after_refresh(self):
        report, boot, data, local = read_case(CASES[0])
        foreign = parse((ROOT/CASES[1]/"local.bin").read_bytes())
        frames, _ = records(data, report["full_frames"])
        first = next(i for i, frame in enumerate(frames[20:], 20) if frame[20] == 1)
        for phase in (frames[:first], frames[first:]):
            for kind in (1, 2, 3, 4, 5, 6):
                frame = next(f for f in phase if f[20] == kind)
                altered = data.replace(frame, frame[:26]+foreign.profile+frame[58:], 1)
                report["pcap_sha256"] = sha256(altered).hexdigest()
                with self.assertRaisesRegex(ValueError, "PROFILE_MISMATCH"):
                    review(report, boot, altered, local)

    def test_changed_issuer_and_session(self):
        report, boot, data, local = read_case(CASES[0])
        frames, _ = records(boot, 18)
        for i in (8, 12, 15):
            frame = frames[i]
            # Flip a signature byte of the first witness on each height.
            pos = 22+169
            altered = boot.replace(frame, frame[:pos]+bytes([frame[pos]^1])+frame[pos+1:], 1)
            bad = deepcopy(report)
            bad["bootstrap"]["sha256"] = sha256(altered).hexdigest()
            with self.assertRaisesRegex(ValueError, "signature"):
                review(bad, altered, data, local)
        frames, _ = records(data, report["full_frames"])
        for frame in (frames[1], next(f for f in frames[20:] if f[20] == 2)):
            altered = data.replace(frame, frame[:-1]+bytes([frame[-1]^1]), 1)
            report["pcap_sha256"] = sha256(altered).hexdigest()
            with self.assertRaises(InvalidSignature):
                review(report, boot, altered, local)
