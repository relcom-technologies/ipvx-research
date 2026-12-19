"""Cross-check all disclosed COMPACT-004 reports and reject altered evidence."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import socket
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from verify_ready import HERE, scenarios, verify, review, digest, records, canonical

EVIDENCE = HERE/"evidence"


def raw(label="a-r-carrier-1111-none-8193"):
    root = EVIDENCE/label
    return (json.loads((root/"report.json").read_bytes()),
            *((root/name).read_bytes() for name in ("boot.pcap","ready.pcap","transfer.pcap")))


class Negotiation(unittest.TestCase):
    def test_matrix(self):
        names = set(scenarios())
        self.assertEqual(len(names),40)
        self.assertEqual({d.name for d in EVIDENCE.iterdir()}, names)
        with patch.object(socket,"socket",side_effect=AssertionError("network access")):
            for name in sorted(names):
                with self.subTest(name=name):
                    r = verify(EVIDENCE/name,reports_only=True)
                    short = name.endswith("-8193")
                    self.assertEqual(r["data_verified"],short)
                    self.assertEqual(r["readiness_verified"],short)
                    self.assertTrue(r["signed_completion"])
                    self.assertEqual(r["issuer_frames"],18)
                    self.assertEqual(r["raw_ethernet_bytes"]-r["ready_bytes"],
                                     r["full_ethernet_bytes"]-600*r["compact_records"])
                    if r["injection"]!="none" or r["support"]=="0000":
                        self.assertEqual(r["compact_records"],0)

    def test_wrong_seed_port_key_and_signature_even_after_rehash(self):
        r,boot,ctrl,data = raw()
        for i in (0, 6, 13, 14, 18, 50, 82, 145):
            altered = bytearray(ctrl)
            altered[24+16+i] ^= 1
            fake = bytes(altered)
            with self.subTest(offset=i), self.assertRaises((InvalidSignature,ValueError)):
                review(dict(r,ready_sha256=digest(fake).hex()),boot,fake,data)
        duplicate = ctrl[:-146]+ctrl[40:186]
        with self.assertRaises(ValueError):
            review(dict(r,ready_sha256=digest(duplicate).hex()),boot,duplicate,data)

    def test_activation_counter_and_mismatched_caps(self):
        r,boot,ctrl,data = raw()
        for edit in (lambda d: d.update(support="1110"),
                     lambda d: d.update(injection="ignore"),
                     lambda d: d.update(legacy_sha256="00"*32),
                     lambda d: d.update(ethernet_octets=d["ethernet_octets"]-146),
                     lambda d: d.update(outcomes={"waiting":12}),
                     lambda d: d["link_deltas"]["ix13"].__setitem__(0,1),
                     lambda d: d["link_deltas"]["ix13"].__setitem__(5,1),
                     lambda d: d["actors"]["1"].update(encoded_tx=0),
                     lambda d: d.update(live_finality=True)):
            bad = deepcopy(r)
            edit(bad)
            with self.assertRaises(ValueError):
                review(bad,boot,ctrl,data)
        for field in ("before","at","outcome"):
            bad = deepcopy(r)
            entry = next(iter(bad["actors"]["1"]["readiness"].values()))
            entry[field] = {"before":0, "at":entry["start"]+1000, "outcome":"ignored"}[field]
            with self.assertRaises(ValueError):
                review(bad,boot,ctrl,data)

    def test_changed_data_despite_matching_hashes(self):
        r,boot,ctrl,data = raw()
        frames,_ = records(data,r["data_frames"])
        first = next(f for f in frames if f[14:18]==b"IXC1")
        fake = data.replace(first,first[:-1]+bytes([first[-1]^1]),1)
        out = BytesIO()
        stats,*_ = canonical(BytesIO(fake),out,"compact",8193,1,observe=lambda *args:None)
        with self.assertRaises(InvalidSignature):
            review(dict(r,**stats,pcap_sha256=digest(fake).hex()),boot,ctrl,fake)

    def test_no_readiness_claim_on_partial_record(self):
        r,boot,ctrl,data = raw("b-s-silent-0000-none-8193")
        self.assertEqual(len(ctrl),24)
        with self.assertRaises(ValueError):
            review(r,boot,ctrl)
        with self.assertRaises(ValueError):
            review(dict(r,ready_sha256=digest(ctrl+b"x").hex()),boot,ctrl+b"x",data)

    def test_invalid_signal_never_selects_compact(self):
        r,boot,ctrl,data = raw("b-r-carrier-1111-alter-8193")
        self.assertEqual(r["outcomes"]["rejected"],6)
        self.assertEqual(review(r,boot,ctrl,data)["compact_records"],0)
        with self.assertRaises((ValueError,InvalidSignature)):
            review(dict(r,injection="none"),boot,ctrl,data)
