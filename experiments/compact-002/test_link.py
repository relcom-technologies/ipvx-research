"""COMPACT-002 uses the same offline reviewers for original and changed files."""
from copy import deepcopy
from io import BytesIO
from pathlib import Path
import json
import socket
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from verify_link import MODES, digest, canonical, review, verify
from verify_duplex import records

BASE = Path(__file__).resolve().parent/"evidence"


def raw():
    folder = BASE/"b-s-silent-receipt-8193"
    return (json.loads((folder/"report.json").read_bytes()),
            (folder/"boot.pcap").read_bytes(),(folder/"transfer.pcap").read_bytes())


class LiveLinks(unittest.TestCase):
    def matrix(self, size):
        observed = set()
        for source in "ab":
            for relay,fault in (("r","carrier"),("s","silent")):
                for mode in MODES:
                    if size==1000000 and mode in ("receipt","data"):
                        if (mode=="data") != ((source,relay) in (("a","r"),("b","s"))):
                            continue
                    d = BASE/f"{source}-{relay}-{fault}-{mode}-{size}"
                    with self.subTest(case=d.name):
                        r = json.loads((d/"report.json").read_bytes())
                        self.assertEqual((r["source_nft"],r["fault"],r["codec"],r["bytes"]),
                                         ("ab".index(source)+1,fault,mode,size))
                        self.assertEqual(r["languages"][str("rs".index(relay)+3)], "go")
                        observed.add(r["pcap_sha256"])
                        v = verify(d,reports_only=True)
                        self.assertTrue(v["signed_completion"])
                        self.assertFalse(v["independent_operators"] or v["live_finality"])
                        self.assertEqual(v["data_verified"],size==8193)
                        self.assertEqual(v["verified_data_frames"],r["data_frames"] if size==8193 else 0)
                        self.assertEqual(v["confirmed_bytes"],size)
                        self.assertEqual(v["duplicate_deliveries_suppressed"],5 if mode=="receipt" else 4)
                        self.assertEqual(v["cache_recovery_us"] is None,mode in ("compact","plain"))
        self.assertEqual(len(observed),16 if size==8193 else 12)

    def test_short_offline(self):
        with patch.object(socket,"socket",side_effect=AssertionError("network")):
            self.matrix(8193)

    def test_long_issuer_and_statements_only(self):
        self.matrix(1000000)

    def test_accounting_and_timer(self):
        r,boot,data = raw()
        for change in (
                lambda a,s,d: a.update(guard_retry_ms=a["guard_send_ms"]+999),
                lambda a,s,d: a.update(guard_ack_us=s["miss_us"]+2000001),
                lambda a,s,d: s.update(restored_us=s["miss_us"]-1),
                lambda a,s,d: s.update(cpu_us=0),
                lambda a,s,d: s.update(encoded_rx=s["encoded_rx"]-1),
                lambda a,s,d: d.update(codec="plain"),
                lambda a,s,d: d.update(ethernet_octets=d["expanded_octets"]),
                lambda a,s,d: d["link_deltas"]["ix24"].__setitem__(1,999),
                lambda a,s,d: d.update(live_finality=True),
                lambda a,s,d: d.update(expanded_sha256="00"*32),
                lambda a,s,d: d["actors"]["1"]["counts"].update(DUPLICATE=4)):
            bad = deepcopy(r)
            change(bad["actors"]["2"],bad["actors"]["4"],bad)
            with self.assertRaises(ValueError):
                review(bad,boot,data)

    def test_signed_bits_even_after_rehash(self):
        r,boot,data = raw()
        frames,_ = records(data,r["data_frames"])
        first = next(f for f in frames if f[14:18]==b"IXC1")
        for pos in (-1,-65,14+188):
            changed = bytearray(first)
            changed[pos] ^= 1
            fake = data.replace(first,bytes(changed),1)
            out = BytesIO()
            info,*_ = canonical(BytesIO(fake),out,r["codec"],8193,2)
            altered = dict(r,**info,pcap_sha256=digest(fake).hex())
            with self.assertRaises(InvalidSignature):
                review(altered,boot,fake)

    def test_wrong_context_and_missing_data(self):
        r,boot,data = raw()
        frames,_ = records(data,r["data_frames"])
        first = next(f for f in frames if f[14:18]==b"IXC1")
        fake = data.replace(first,first[:18]+bytes(32)+first[50:],1)
        with self.assertRaisesRegex(ValueError,"missing tap context"):
            review(dict(r,pcap_sha256=digest(fake).hex()),boot,fake)
        with self.assertRaises(ValueError):
            review(r,boot)

    def test_timer_also_matches_captured_retry(self):
        r,boot,data = raw()
        observed = review(r,boot,data)["observed_retry_interval_us"]
        self.assertEqual(observed,1006024)
        sender = r["actors"]["2"]
        sender["guard_retry_ms"] += 5
        with self.assertRaisesRegex(ValueError,"captured guard timer"):
            review(r,boot,data)
