"""Tests of signed router lifetimes, captured bytes and the public replay."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

from audit6 import HERE, audit, canonical, identity, lifecycle
from profile6 import FAIL, GAP, MODES


EVIDENCE = HERE/"evidence"


class Captures(unittest.TestCase):
    def test_public_replay(self):
        used = set()
        for mode in MODES:
            with self.subTest(mode=mode):
                result = audit(EVIDENCE/mode, mode, used)
                resets = len(FAIL[mode])
                self.assertEqual(result["stale_probes"], 8*resets)
                self.assertEqual(result["sessions"], 52+4*resets)
                self.assertEqual(result["advertisements"], 816-78*resets)
                self.assertEqual(result["outage_drops"], 14*resets)
                self.assertEqual(result["exchanges"], 4 if resets == 2 else 6)
                self.assertEqual(result["retries"],
                                 result["preboot_drops"]+result["rate_rejections"])
        self.assertEqual(len(used), 336)
        with self.assertRaisesRegex(ValueError, "reused key"):
            identity(EVIDENCE/"left", "left", {}, used)

    def inconsistent(self, name, mutate, reason):
        with TemporaryDirectory() as d:
            folder = copytree(EVIDENCE/"left", Path(d)/"trial")
            target = folder/name
            raw = target.read_bytes()
            if name.endswith(".json"):
                obj = json.loads(raw)
                mutate(obj)
                raw = canonical(obj)+b"\n"
            else:
                raw = mutate(raw)
            target.write_bytes(raw)
            if name != "report.json":
                report = folder/"report.json"
                obj = json.loads(report.read_bytes())
                obj["files"][name] = sha256(raw).hexdigest()
                report.write_bytes(canonical(obj)+b"\n")
            with self.assertRaisesRegex(ValueError, reason):
                audit(folder, "left")

    def test_exit_signal_is_signed(self):
        def alter(row):
            next(e for e in row["events"] if e[1] == "down")[2] = 0
        self.inconsistent("node-3.json", alter, "invalid log signature")

    def test_no_relabelled_restart(self):
        self.inconsistent("node-3.json", lambda o: o.update(restart=False), "worker scope")

    def test_wrong_roster(self):
        def duplicate(setup):
            setup["roster"][1][1] = setup["roster"][0][0]
        self.inconsistent("bootstrap.json", duplicate, "repeated public key")

    def test_capture_changes(self):
        self.inconsistent("frames.pcap", lambda b: b[:-1]+bytes([b[-1] ^ 1]), "capture digest")
        self.inconsistent("frames.pcap", lambda b: b[:28]+bytes([b[28] ^ 1])+b[29:], "PCAP record")
        self.inconsistent("frames.pcap", lambda b: b+b"x", "extra captured bytes")

    def test_false_supervisor_claims(self):
        self.inconsistent("report.json", lambda o: o.update(no_ip=1), "supervisor mismatch")
        self.inconsistent("report.json", lambda o: o.update(exit_us=[0]*42), "worker time")
        self.inconsistent("report.json", lambda o: o.update(loopback_delta=[1]+[0]*5),
                          "supervisor mismatch")

    def test_timing_after_authentication(self):
        _, originals = identity(EVIDENCE/"split", "split", {}, set())
        for op, generation, difference in (("halt", 0, -500_000), ("boot", 1, -GAP//4)):
            with self.subTest(op=op):
                rows = deepcopy(originals)
                next(e for e in rows[3]["events"] if e[1:] == [op, generation])[0] += difference
                with self.assertRaisesRegex(ValueError, "window|local clock"):
                    lifecycle(rows, "split")
