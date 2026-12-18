"""Replay stored public evidence without any capability, network or wallet."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import struct
import unittest

from cryptography.exceptions import InvalidSignature

from replay import audit, public_state, replay, verify_endpoints

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "evidence"


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((DATA / "signed-small.json").read_bytes())
        cls.raw = (DATA / "signed-small.pcap").read_bytes()

    def test_entire_control_exchange_and_failover(self):
        result = replay(DATA / "signed-small.json", DATA / "signed-small.pcap")
        self.assertEqual((result["frames"], result["distinct_chunks"]), (283, 65))
        self.assertFalse(result["decrypted"])
        self.assertFalse(result["independent_operator_verified"])

    def test_signature_enforcement_beyond_file_digest(self):
        # Direct audit intentionally skips the external file hash check.
        altered = bytearray(self.raw)
        size = struct.unpack_from("<I", altered, 24+8)[0]
        altered[24+16+size-1] ^= 1
        with self.assertRaises(InvalidSignature):
            audit(self.report, BytesIO(altered))
        altered = bytearray(self.raw)
        altered[-1] ^= 1
        with self.assertRaises(InvalidSignature):
            audit(self.report, BytesIO(altered))

    def test_missing_or_extra_frames(self):
        first_end = 24+16+struct.unpack_from("<I", self.raw, 24+8)[0]
        for changed in (self.raw[:-1], self.raw+b"\x00", self.raw[:24]+self.raw[first_end:]):
            with self.assertRaises(ValueError):
                audit(self.report, BytesIO(changed))

    def test_false_endpoint_claims_or_missing_witness(self):
        for role in ("start", "result"):
            changed = deepcopy(self.report)
            changed["endpoint_statements"][role]["signature"] = "00"*64
            with self.assertRaises(InvalidSignature):
                audit(changed, BytesIO(self.raw))
        changed = deepcopy(self.report)
        changed["test_trust"]["witnesses"].pop()
        with self.assertRaises(ValueError):
            audit(changed, BytesIO(self.raw))

    def test_reports_cannot_change_route_loss_or_counters(self):
        for field in ("alternate_retry", "dropped_receipt"):
            changed = deepcopy(self.report)
            changed[field]["packet"] = "55"*32
            with self.assertRaises(ValueError):
                audit(changed, BytesIO(self.raw))
        changed = deepcopy(self.report)
        changed["link_deltas"]["ix13"][0] += 1
        with self.assertRaisesRegex(ValueError, "accounting"):
            audit(changed, BytesIO(self.raw))

    def test_both_large_endpoint_statements_and_report_arithmetic(self):
        # The large PCAPs are retained separately. CI checks the signed
        # statements and counter arithmetic only for those two reports.
        for letter, src, dst in (("a", 1, 2), ("b", 2, 1)):
            report = json.loads((DATA / f"signed-{letter}.json").read_bytes())
            self.assertEqual((report["source_nft"], report["destination_nft"]), (src, dst))
            state = public_state(report, src, dst)
            records = list(verify_endpoints(report, state, src, dst, 1_000_000))
            self.assertEqual(len(records), 7813)
            self.assertEqual(report["dropped_receipt"]["message"], records[3907][0].hex())
            self.assertEqual(report["alternate_retry"]["message"], records[3907][0].hex())
            self.assertNotEqual(report["alternate_retry"]["packet"], report["dropped_receipt"]["packet"])
            self.assertEqual(report["c99_kinds"], {"1":4, "2":4, "3":4, "4":8, "5":15629, "6":15626})
            self.assertEqual(report["full_frames"], 31275)
            self.assertEqual(report["ethernet_octets"], 35232234)
            self.assertEqual(len(report["link_deltas"]), 8)
            for column, total in enumerate([31275, 35232234, 31275, 35232234, 0, 0]):
                self.assertEqual(sum(r[column] for r in report["link_deltas"].values()), total)
