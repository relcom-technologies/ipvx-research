"""Verify the stored handovers and reject rehashed, internally inconsistent evidence."""
from copy import deepcopy
import json
from pathlib import Path
from struct import pack_into
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

from verify_change import EPOCH, digest, review, timing, verify
from verify_timed import CASES, records, timeline

ROOT = Path(__file__).resolve().parent/"evidence"


def altered(raw, index):
    buf = bytearray(raw)
    buf[index] ^= 1
    return bytes(buf)


def replace_frames(raw, frames, changes):
    """Replace equal-size frames by position, including repeated issuer packets."""
    out = bytearray(raw)
    pos = 24
    for i, frame in enumerate(frames):
        pos += 16
        if i in changes:
            if len(changes[i]) != len(frame):
                raise ValueError("size")
            out[pos:pos+len(frame)] = changes[i]
        pos += len(frame)
    return bytes(out)


class ChangeEvidence(unittest.TestCase):
    def setUp(self):
        for target in ("socket.socket", "socket.getaddrinfo", "socket.create_connection"):
            self.enterContext(patch(target, side_effect=AssertionError("network")))
        folder = ROOT/CASES[0]
        self.report = json.loads((folder/"report.json").read_bytes())
        self.boot, self.data, self.local, self.policy = [
            (folder/file).read_bytes() for file in ("boot.pcap", "transfer.pcap", "local.bin", "policy.bin")]
        self.frames, _ = records(self.boot, 30)

    def test_histories(self):
        self.assertEqual({p.name for p in ROOT.iterdir()}, set(CASES))
        profiles, successors = set(), set()
        for case in CASES:
            with self.subTest(case=case):
                folder = ROOT/case
                result = verify(folder, reports_only=True)
                profiles.add(result["profile"])
                successors.add((folder/"policy.bin").read_bytes()[-32:])
                self.assertEqual(result["issuer_frames"], 30)
                self.assertEqual(result["rotated_devices"], 3)
                self.assertEqual(result["retired_controls"], 9)
                self.assertEqual(result["retries"], 8)
                self.assertLessEqual(result["recovery_us"], 2000000)
                self.assertTrue(result["signed_completion"])
                self.assertFalse(result["independent_operators"] or result["live_finality"])
                long = case.endswith("-1000000")
                self.assertEqual(result["confirmed_bytes"], 1000000 if long else 8193)
                self.assertEqual(result["data_verified"], not long)
                if long:
                    self.assertEqual(result["verified_data_frames"], 0)
                    self.assertNotIn("observed_gaps_us", result)
                else:
                    self.assertGreaterEqual(min(result["observed_gaps_us"]), 5000000)
        self.assertEqual((len(profiles), len(successors)), (6, 6))

    def test_local_policy(self):
        for other in CASES[1:]:
            with self.subTest(case=other), self.assertRaises(ValueError):
                verify(ROOT/CASES[0], local_path=ROOT/other/"local.bin")
        for index in (0, 4, 43, 44, 83, 84):
            changed = altered(self.policy, index)
            report = dict(self.report, policy_sha256=digest(changed).hex())
            with self.subTest(offset=index), self.assertRaises(ValueError):
                review(report, self.boot, self.data, self.local, changed)

    def reject_capture(self, changes, report=None):
        boot = replace_frames(self.boot, self.frames, changes)
        r = deepcopy(self.report if report is None else report)
        r["bootstrap"]["sha256"] = digest(boot).hex()
        with self.assertRaises(ValueError):
            review(r, boot, self.data, self.local, self.policy)

    def test_approval_and_rejection_controls(self):
        for offset in (14, 14+316, 14+572, 14+573, -1):
            # Keep all three copies identical, including the bad fourth approval.
            with self.subTest(certificate=offset):
                self.reject_capture({i: altered(self.frames[i], offset) for i in (15, 16, 17)})
        self.reject_capture({17: self.frames[15]})
        for i in (12, 18, 24, 25, 26):
            with self.subTest(control=i):
                self.reject_capture({i: altered(self.frames[i], 191)})
        self.reject_capture({i: altered(self.frames[i], 191) for i in (12, 18)})
        self.reject_capture({i: self.frames[21] for i in (12, 18)})
        for stage, current, previous in (("refresh", 21, 12), ("withdrawal", 27, 24)):
            # An old-signed frame commits to exactly the same identity.
            # Even a matching report must not authorize it as the new state.
            r = deepcopy(self.report)
            r["test_trust"][stage]["record"] = self.frames[previous][22:-556].hex()
            with self.subTest(replacement=stage):
                self.reject_capture({current+i: self.frames[previous+i] for i in range(3)}, r)

    def test_event_claims_and_counters(self):
        r = deepcopy(self.report)
        src = r["source_nft"]
        _, stamps = records(self.boot, 30)
        def check_deadline():
            timing(r, stamps, [3-src, src, 4], [4, 3-src, src], EPOCH+9)
        r["actors"][str(src)]["ready_us"] = 12000000
        check_deadline()
        r["actors"][str(src)]["ready_us"] += 1
        with self.assertRaisesRegex(ValueError, "relay delay"):
            check_deadline()
        for event, when in (("closed", 8999999), ("closed", 9350001), ("unproved", 9000000),
                            ("buffered", 9300000), ("retired", 11000000),
                            ("activated", 10199999), ("activated", 12000001),
                            ("obsolete", 11000000)):
            r = deepcopy(self.report)
            r["actors"]["4"]["rotation"][event] = when
            with self.subTest(event=event, when=when), self.assertRaises(ValueError):
                review(r, self.boot, self.data, self.local, self.policy)
        r = deepcopy(self.report)
        r["bootstrap"]["counters"]["iba1"][0] -= 1
        with self.assertRaisesRegex(ValueError, "issuer counters"):
            review(r, self.boot, self.data, self.local, self.policy)
        r = deepcopy(self.report)
        result = r["endpoint_statements"]["result"]
        result["signature"] = altered(bytes.fromhex(result["signature"]), -1).hex()
        with self.assertRaises(InvalidSignature):
            review(r, self.boot, self.data, self.local, self.policy)

    def test_traffic_in_barrier(self):
        r = self.report
        frames, _ = records(self.data, r["full_frames"])
        positions, _ = timeline(r)
        boundary = 20+4*(r["loss_chunk"]-1)+48+8*len(positions[0])
        for i, offset in ((boundary-1, 9100000), (boundary, 10000000)):
            data = bytearray(self.data)
            pos = 24+sum(16+len(f) for f in frames[:i])
            pack_into("<II", data, pos, *divmod(r["activation_ns"]//1000+offset, 1000000))
            changed = dict(r, pcap_sha256=digest(data).hex())
            with self.subTest(index=i), self.assertRaisesRegex(ValueError, "rotation barrier"):
                review(changed, self.boot, bytes(data), self.local, self.policy)
