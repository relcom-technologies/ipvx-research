"""Offline checks for authenticated loss and recovery at a full window."""
from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"stack-006"))
from verify_duplex import check, records, verify

BASE = HERE/"evidence"


def trial(name="b-r-silent-refresh-8193"):
    path = BASE/name
    return (json.loads((path/"report.json").read_bytes()),
            (path/"boot.pcap").read_bytes(), (path/"transfer.pcap").read_bytes())


class Loss(unittest.TestCase):
    def test_short_capture_matrix(self):
        observed = set()
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            for a,r,f,h in product("ab","rs",("silent","carrier"),("refresh","withdraw")):
                path = BASE/f"{a}-{r}-{f}-{h}-8193"
                with self.subTest(case=path.name):
                    report,boot,data = trial(path.name)
                    self.assertEqual((report["source_nft"],report["fault"]), ("ab".index(a)+1,f))
                    self.assertEqual(report["languages"][str("rs".index(r)+3)], "go")
                    self.assertEqual(report["early"], h=="withdraw")
                    observed.add(report["bootstrap"]["sha256"])
                    v = verify(path, window=True)
                    self.assertTrue(v["data_verified"])
                    self.assertEqual((v["retries"],v["duplicate_deliveries_suppressed"]), (8,4))
                    self.assertLess(v["first_recovery_us"],v["recovery_us"])
                    self.assertEqual((v["verified_data_frames"],v["confirmed_bytes"],v["signed_completion"]),
                                     (307,8193,True) if h=="refresh" else (196,5120,False))
                    with self.assertRaises(ValueError):
                        check(report,boot,data)
                    with self.assertRaises(ValueError):
                        check(report,boot,window=True)
        self.assertEqual(len(observed),16)

    def test_long_issuer_and_claims_only(self):
        for a,r in product("ab","rs"):
            fault = "carrier" if r=="r" else "silent"
            path = BASE/f"{a}-{r}-{fault}-refresh-1000000"
            report = json.loads((path/"report.json").read_bytes())
            self.assertEqual((report["source_nft"],report["fault"]), ("ab".index(a)+1,fault))
            self.assertEqual(report["languages"][str("rs".index(r)+3)], "go")
            self.assertEqual((report["loss_chunk"],report["full_frames"]), (3907,31383))
            v = verify(path, reports_only=True, window=True)
            self.assertEqual((v["issuer_frames"],v["verified_data_frames"],v["data_verified"]), (18,0,False))
            self.assertEqual(v["confirmed_bytes"],1000000)

    def test_wrong_window_and_timer(self):
        r,boot,data = trial()
        for change in (
                lambda a,p: a.update(prior_base=4096),
                lambda a,p: a["retry_ms"].pop(),
                lambda a,p: a["retry_ms"].__setitem__(0,a["send_ms"][0]+999),
                lambda a,p: a["retry_ms"].__setitem__(7,a["resumed_us"]//1000+1),
                lambda a,p: a.update(first_ack_us=a["retry_us"]-1),
                lambda a,p: p.update(lost_receipts=3),
                lambda a,p: p.update(lost_data=5)):
            bad = deepcopy(r)
            change(bad["actors"]["2"],bad["actors"]["3"])
            with self.assertRaises(ValueError):
                check(bad,boot,data,window=True)

    def test_forged_counts_and_completion(self):
        r,boot,data = trial("a-s-carrier-withdraw-8193")
        for change in (
                lambda v: v["actors"]["2"]["counts"].update(DUPLICATE=3),
                lambda v: v["actors"]["1"].update(prefix=5121),
                lambda v: v["actors"]["4"]["counts"].update(FORWARD=14),
                lambda v: v["endpoint_statements"].update(result=v["endpoint_statements"]["start"]),
                lambda v: v.update(live_finality=True),
                lambda v: v.update(independent_operators=True)):
            bad = deepcopy(r)
            change(bad)
            with self.assertRaises(ValueError):
                check(bad,boot,data,window=True)

    def test_replay_one_retry_with_new_file_digest(self):
        r,boot,data = trial()
        frames,_ = records(data,r["full_frames"])
        retries = [f for f in frames[:196] if f[20]==5 and f[11]==2 and f[5]==4]
        self.assertEqual(len(retries),8)
        bad = data.replace(retries[-1],retries[0],1)
        self.assertNotEqual(data,bad)
        with self.assertRaises((ValueError,InvalidSignature)):
            check(dict(r,pcap_sha256=sha256(bad).hexdigest()),boot,bad,window=True)
