from hashlib import sha256
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature
from verify_boot import check_both, verify

DATA = Path(__file__).resolve().parent/"evidence"


class Captures(unittest.TestCase):
    def test_both_directions(self):
        for slot, which in enumerate(("a", "b"), 1):
            result = verify(DATA/which)
            self.assertEqual((result["source"], result["devices"]), (slot, 4))
            self.assertEqual((result["bootstrap_frames"], result["frames"]), (15, 283))
            self.assertEqual(result["distinct_chunks"], 65)
            self.assertFalse(result["finality_verified"])
            self.assertFalse(result["independent_operator_verified"])

    def test_reject_changed_enrollment_and_combined_captures_after_rehash(self):
        report = json.loads((DATA/"a/report.json").read_bytes())
        payload = (DATA/"a/transfer.pcap").read_bytes()
        boot = (DATA/"a/boot.pcap").read_bytes()
        other = (DATA/"b/boot.pcap").read_bytes()
        damaged = bytearray(boot)
        damaged[24+16+83+16+210] ^= 1
        for change in (bytes(damaged), boot[:-1], boot+boot[24:], other):
            report["bootstrap"]["sha256"] = sha256(change).hexdigest()
            with self.assertRaises((ValueError, InvalidSignature)):
                check_both(report, change, payload)

    def test_reject_wrong_slot_even_with_recorded_pins(self):
        report = json.loads((DATA/"a/report.json").read_bytes())
        pins = report["bootstrap"]["pins"]
        pins["2"], pins["4"] = pins["4"], pins["2"]
        with self.assertRaisesRegex(ValueError, "unapproved"):
            check_both(report, (DATA/"a/boot.pcap").read_bytes(), (DATA/"a/transfer.pcap").read_bytes())
