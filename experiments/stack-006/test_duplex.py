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
from verify_duplex import verify, check
from transfer import Sender


BASE = Path(__file__).resolve().parent/"evidence"


def raw(label):
    path = BASE/label
    return (json.loads((path/"report.json").read_bytes()),
            (path/"boot.pcap").read_bytes(), (path/"transfer.pcap").read_bytes())


class Duplex(unittest.TestCase):
    def test_short_roles_and_early_stop(self):
        controls = set()
        with patch.object(socket, "socket", side_effect=AssertionError("network")):
            for src, go, fault, change in product("ab","rs",("silent","carrier"),("refresh","withdraw")):
                path = BASE/f"{src}-{go}-{fault}-{change}-8193"
                with self.subTest(case=path.name):
                    r,boot,data = raw(path.name)
                    self.assertEqual((r["source_nft"],r["fault"]),("ab".index(src)+1,fault))
                    self.assertEqual(r["languages"][str("rs".index(go)+3)], "go")
                    controls.add(r["bootstrap"]["sha256"])
                    full = change=="refresh"
                    v = verify(path)
                    self.assertTrue(v["data_verified"])
                    self.assertEqual((v["signed_completion"],v["issuer_frames"],v["verified_data_frames"],
                                      v["confirmed_bytes"]), (True,18,294,8193) if full else (False,15,155,4224))
                    self.assertFalse(v["live_finality"] or v["independent_operators"])
                    with self.assertRaises(ValueError):
                        check(r,boot)
        self.assertEqual(len(controls),16)

    def test_long_report_never_claims_full_replay(self):
        observed = set()
        for src, go in product("ab","rs"):
            fault = "silent" if go=="s" else "carrier"
            path = BASE/f"{src}-{go}-{fault}-refresh-1000000"
            r = json.loads((path/"report.json").read_bytes())
            self.assertEqual((r["source_nft"], r["fault"]),("ab".index(src)+1,fault))
            self.assertEqual(r["languages"][str("rs".index(go)+3)], "go")
            review = verify(path, reports_only=True)
            self.assertEqual((review["data_verified"], review["verified_data_frames"]), (False,0))
            self.assertEqual((review["issuer_frames"], review["confirmed_bytes"]), (18,1000000))
            self.assertTrue(review["signed_completion"])
            observed.add(r["pcap_sha256"])
        self.assertEqual(len(observed),4)

    def test_timing_prefix_and_statement_changes(self):
        r,boot,data = raw("b-s-carrier-refresh-8193")
        for change in (
                lambda d: d.update(live_finality=True),
                lambda d: d.update(independent_operators=True),
                lambda d: d.update(loss_chunk=1),
                lambda d: d.update(activation_ns=1),
                lambda d: d["languages"].update({"4":"python"}),
                lambda d: d["actors"]["1"]["counts"].update(DUPLICATE=0),
                lambda d: d["actors"]["1"].update(prefix=4224),
                lambda d: d["actors"]["4"].update(refusal="FORWARD"),
                lambda d: d["actors"]["2"].update(retry_us=d["actors"]["2"]["first_us"]+998000),
                lambda d: d["actors"]["1"]["failure"].update(at_us=d["times"]["exit_us"]+500001),
                lambda d: d["actors"]["1"]["heads"].pop(),
                lambda d: d["actors"]["2"].update(complete_us=d["times"]["withdraw_us"]+1),
                lambda d: d["endpoint_statements"]["result"].update(signature="ff"*64),
                lambda d: d["link_deltas"]["ix13"].__setitem__(4,1)):
            changed = deepcopy(r)
            change(changed)
            with self.assertRaises((ValueError,InvalidSignature)):
                check(changed,boot,data)

    def test_wrong_signature_or_lost_frame_after_rehash(self):
        r,boot,data = raw("a-r-silent-refresh-8193")
        changed = bytearray(boot)
        changed[-1] ^= 1
        bad = deepcopy(r)
        bad["bootstrap"]["sha256"] = sha256(changed).hexdigest()
        with self.assertRaises((ValueError,InvalidSignature)):
            check(bad,bytes(changed),data)
        altered = bytearray(data)
        altered[-1] ^= 1
        for other in (bytes(altered),data[:-1],data+data[-100:]):
            with self.assertRaises((ValueError,InvalidSignature)):
                check(dict(r,pcap_sha256=sha256(other).hexdigest()),boot,other)

    def test_time_reversal_rejected(self):
        r,boot,data = raw("b-r-silent-withdraw-8193")
        changed = bytearray(data)
        sec, micros, size = unpack_from("<III", data, 24)
        pack_into("<II",changed,40+size,sec-1,micros)
        with self.assertRaisesRegex(ValueError,"timestamp order"):
            check(dict(r,pcap_sha256=sha256(changed).hexdigest()),boot,bytes(changed))

    def test_application_drain_preserves_retries(self):
        s = Sender(b"s"*16,b"X"*8193)
        s.window = 8
        first = s.poll(0,before=128)
        self.assertEqual(len(first),1)
        self.assertEqual(s.poll(999,before=128),[])
        self.assertEqual(s.poll(1000,before=128),first)
        with self.assertRaises(ValueError):
            s.poll(1001,before=127)
