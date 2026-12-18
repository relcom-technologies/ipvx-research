from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import socket
from struct import pack_into, unpack_from
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from verify_mixed import GO_SHA256, check, verify, verify_report


HERE = Path(__file__).resolve().parent
BASE = HERE/"evidence"


def raw(directory):
    return (json.loads((directory/"report.json").read_bytes()),
            (directory/"boot.pcap").read_bytes(), (directory/"transfer.pcap").read_bytes())


class Network(unittest.TestCase):
    def test_short_matrix(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            for src, relay in product("ab", "rs"):
                path = BASE/f"{src}-{relay}-8193"
                report, _, _ = raw(path)
                self.assertEqual(report["go_binary_sha256"], GO_SHA256)
                observed = verify(path)
                self.assertTrue(observed["captures_verified"])
                self.assertFalse(observed["language_attribution_verified"])
                self.assertFalse(observed["replay"]["decrypted"])
                self.assertEqual(observed["sender"], "go" if src == "a" else "python")
                self.assertEqual(observed["primary"], "go" if relay == "r" else "python")
                self.assertEqual(observed["alternate"], "go" if relay == "s" else "python")
                self.assertEqual((observed["frames"], observed["delivered"]), (283, 65))

    def test_large_reports_only(self):
        hashes, seen = set(), set()
        for series, name in product(("first", "evidence"), ("a-s-1000000", "b-r-1000000")):
            path = HERE/series/name
            report = json.loads((path/"report.json").read_bytes())
            self.assertEqual(report["go_binary_sha256"], GO_SHA256)
            boot = (path/"boot.pcap").read_bytes()
            self.assertEqual(sha256(boot).hexdigest(), report["bootstrap"]["sha256"])
            hashes.add(report["source_sha256"])
            seen.add(report["pcap_sha256"])
            observed = verify_report(report)
            self.assertEqual((observed["size"], observed["frames"], observed["delivered"]),
                             (1000000, 31275, 7813))
            self.assertFalse(observed["captures_verified"])
            if series == "evidence":
                self.assertEqual(report["pcap_clock"], "wall anchor plus monotonic elapsed")
            else:
                self.assertNotIn("pcap_clock", report)
        self.assertEqual(len(seen), 4)
        self.assertEqual(hashes, {"2c030d49ec131bfbbb446ad21e7a2f12cdb4f2f4f3fda3ac709dd2e68a4646c7"})

    def test_rollback_of_capture_time_still_fails_after_rehash(self):
        report, boot, data = raw(BASE/"a-r-8193")
        changed = bytearray(data)
        sec, micros, n = unpack_from("<III", data, 24)
        earlier = sec*1000000+micros-3404
        pack_into("<II",changed,40+n,*divmod(earlier,1000000))
        report["pcap_sha256"] = sha256(changed).hexdigest()
        with self.assertRaisesRegex(ValueError, "timestamp order"):
            check(report, boot, bytes(changed))

    def test_state_and_session_mutations(self):
        report, boot, data = raw(BASE/"b-r-8193")
        for field in ("bootstrap", "transfer"):
            changed = bytearray(boot if field == "bootstrap" else data)
            changed[-1] ^= 1
            r = deepcopy(report)
            with self.assertRaises((ValueError, InvalidSignature)):
                if field == "bootstrap":
                    r["bootstrap"]["sha256"] = sha256(changed).hexdigest()
                    check(r, bytes(changed), data)
                else:
                    r["pcap_sha256"] = sha256(changed).hexdigest()
                    check(r, boot, bytes(changed))

    def test_no_inflated_claim_or_wrong_role(self):
        report, boot, data = raw(BASE/"a-s-8193")
        for modify in (lambda r: r["actors"].update({"4":"python"}),
                       lambda r: r["installed"]["2"][0].update(resolved=2),
                       lambda r: r["installed"]["4"].pop(),
                       lambda r: r.update(independent_operators=True),
                       lambda r: r.update(live_finality=True),
                       lambda r: r["alternate_retry"].update(packet=r["dropped_receipt"]["packet"]),
                       lambda r: r.update(completed_receipts=64),
                       lambda r: r.update(relay_after_withdrawal="FORWARD"),
                       lambda r: r["endpoint_statements"]["result"].update(signature="00"*64)):
            value = deepcopy(report)
            modify(value)
            with self.assertRaises((ValueError, InvalidSignature)):
                check(value, boot, data)
