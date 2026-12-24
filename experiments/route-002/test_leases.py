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
from verify_lease import check, verify

ROOT = Path(__file__).resolve().parent/"evidence"


def raw(label):
    folder = ROOT/label
    return (json.loads((folder/"report.json").read_bytes()),
            (folder/"boot.pcap").read_bytes(), (folder/"transfer.pcap").read_bytes())


def rows(data):
    pos = 24
    while pos < len(data):
        size = unpack_from("<I",data,pos+8)[0]
        yield pos,pos+16+size
        pos += 16+size


class Leases(unittest.TestCase):
    def test_six_runs(self):
        expected = {"renew":(312,65,8193), "withdraw":(156,28,3584), "expire":(164,36,4608)}
        with patch.object(socket,"socket",side_effect=AssertionError("network")):
            for src,mode in product("ab",expected):
                with self.subTest(source=src,mode=mode):
                    result = verify(ROOT/(src+"-"+mode))
                    self.assertEqual((result["source"],result["mode"]),("ab".index(src)+1,mode))
                    self.assertEqual((result["data_frames"],result["deliveries"],result["signed_prefix"]),
                                     expected[mode])
                    self.assertEqual((result["issuer_frames"],result["outstanding"]),(16,8))
                    self.assertLess(result["reported_window_us"],1000000)
                    self.assertFalse(result["independent_operators"])
                    self.assertFalse(result["live_finality"])

    def test_reject_modified_renewal_or_pending_frame_after_rehash(self):
        report,boot,data = raw("a-renew")
        positions = list(rows(data))
        renewal = next(i for i,(p,end) in enumerate(positions) if i >= 20 and data[p+16+20] == 4)
        for index in (renewal,148,155,156,311):
            bad = bytearray(data)
            bad[positions[index][1]-1] ^= 1
            reply = deepcopy(report)
            reply["pcap_sha256"] = sha256(bad).hexdigest()
            with self.assertRaises((ValueError,InvalidSignature)):
                check(reply,boot,bytes(bad))

    def test_reject_misordered_update_even_with_valid_signatures(self):
        report,boot,data = raw("b-withdraw")
        changed = bytearray(boot)
        controls = list(rows(boot))
        start = unpack_from("<II",changed,controls[11][0])
        for pos,_ in controls[12:]:
            pack_into("<II",changed,pos,*start)
        report["bootstrap"]["sha256"] = sha256(changed).hexdigest()
        with self.assertRaisesRegex(ValueError,"issuance order"):
            check(report,bytes(changed),data)

    def test_reject_forged_window_and_prefix(self):
        report,boot,data = raw("a-withdraw")
        for alter in (lambda r: r["actors"]["1"].update(outstanding_at_update=7),
                      lambda r: r["actors"]["2"].update(prefix=4608),
                      lambda r: r["actors"]["2"].update(signature="01"*64),
                      lambda r: r["actors"]["3"]["counts"].update(POLICY_DENIED=7),
                      lambda r: r["actors"]["3"].update(processed_us=0),
                      lambda r: r["actors"]["4"].update(latest="ab"*32),
                      lambda r: r["actors"]["1"]["origins_us"].append(5100000),
                      lambda r: r.update(mode="expire")):
            changed = deepcopy(report)
            alter(changed)
            with self.assertRaises((ValueError,InvalidSignature)):
                check(changed,boot,data)

    def test_expiry_too_early_or_false_renewal(self):
        report,boot,data = raw("b-expire")
        for alter in (lambda r: r["actors"]["2"].update(denied_us=4900000),
                      lambda r: r["actors"]["2"].update(refusal="POLICY_DENIED"),
                      lambda r: r["actors"]["1"].update(origins_us=[1700000]),
                      lambda r: r["actors"]["3"].update(queued_us=0),
                      lambda r: r.update(mode="renew")):
            changed = deepcopy(report)
            alter(changed)
            with self.assertRaises(ValueError):
                check(changed,boot,data)
