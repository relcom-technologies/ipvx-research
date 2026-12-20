"""Check the evidence offline, including the first unfinished 1 MB attempt."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from verify_delay import ASSIGNMENTS, review, verify
from verify_duplex import records, PROFILE
from verify_live import decode_ethernet

ROOT = Path(__file__).resolve().parent
BASE = ROOT / "evidence"


class Delayed(unittest.TestCase):
    def test_published_trials(self):
        names = {f"{fault}-{size}" for fault, size in ASSIGNMENTS}
        self.assertEqual({d.name for d in BASE.iterdir()}, names)
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            for name in sorted(names):
                with self.subTest(name=name):
                    result = verify(BASE / name, reports_only=True)
                    large = name.endswith("-1000000")
                    self.assertEqual(result["data_verified"], not large)
                    self.assertEqual(result["verified_data_frames"], 0 if large else 311)
                    self.assertEqual(result["confirmed_bytes"], 1000000 if large else 8193)
                    self.assertTrue(result["signed_completion"])
                    self.assertEqual((result["duplicate_receipts"], result["retries"],
                                      result["duplicate_deliveries_suppressed"]), (1, 9, 5))
                    self.assertLessEqual(result["recovery_us"], 2000000)
                    self.assertFalse(result["independent_operators"] or result["live_finality"])

    def test_reject_inconsistent_reports(self):
        folder = BASE / "silent-8193"
        report = json.loads((folder / "report.json").read_bytes())
        boot = (folder / "boot.pcap").read_bytes()
        wire = (folder / "transfer.pcap").read_bytes()
        for change in (
                lambda a: a["1"]["counts"].update(RECEIPT=66),
                lambda a: a["1"]["counts"].pop("DUPLICATE_RECEIPT"),
                lambda a: a["2"]["counts"].update(DUPLICATE=4),
                lambda a: a["3"].update(duplicate_us=998999),
                lambda a: a["3"].update(released_us=a["3"]["duplicate_us"]-1),
                lambda a: a["3"].update(held_us=a["3"]["released_us"]+1),
                lambda a: a["3"].update(lost_receipts=3),
                lambda a: a["4"].update(refusal="UNKNOWN")):
            fake = deepcopy(report)
            change(fake["actors"])
            with self.assertRaises(ValueError):
                review(fake, boot, wire)

    def test_changed_hop_with_updated_digest(self):
        folder = BASE / "carrier-8193"
        report = json.loads((folder / "report.json").read_bytes())
        boot = (folder / "boot.pcap").read_bytes()
        wire = (folder / "transfer.pcap").read_bytes()
        frames, _ = records(wire, 311)
        frame = [f for f in frames if f[20] == 6 and f[11] == 3 and f[5] == 1][1]
        bad = wire.replace(frame, frame[:-1] + bytes([frame[-1] ^ 1]), 1)
        report["pcap_sha256"] = sha256(bad).hexdigest()
        with self.assertRaises(InvalidSignature):
            review(report, boot, bad)

    def test_incomplete_capture_is_observational_only(self):
        folder = ROOT / "interrupted"
        self.assertFalse((folder / "report.json").exists())
        boot = (folder / "boot.pcap").read_bytes()
        self.assertEqual(sha256(boot).hexdigest(),
                         "41e37b73a2874c95e4ab9a473e6f220731c342d392deb3d45b65580cdcc88b88")
        records(boot, 12)
        data = (folder / "transfer.pcap").read_bytes()
        self.assertEqual(sha256(data).hexdigest(),
                         "8f3f24abb4da840981fa09acd45de03cf00b5abafe1bdac48f2743c226185411")
        frames, clock = records(data, 1924)
        self.assertEqual(sum(f[20] == 4 for f in frames), 8)
        for kind, src, count in ((5, 1, 477), (6, 2, 475)):
            lane = [(decode_ethernet(f, PROFILE)[2].fields, s*1000000+us)
                    for f, (s, us) in zip(frames, clock, strict=True) if f[20] == kind and f[11] == src]
            self.assertEqual(len(lane), count)
            self.assertEqual(len({f["packet"] for f, _ in lane}), count)
            self.assertEqual(len({f["message"] for f, _ in lane}), count-1)
            self.assertEqual(lane[0][0]["message"], lane[1][0]["message"])
            if kind == 5:
                self.assertEqual(lane[1][1]-lane[0][1], 1001729)
                self.assertEqual(clock[-1][0]*1000000+clock[-1][1]-lane[0][1], 5011580)
