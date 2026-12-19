"""Offline observations and rejecting inconsistent or transplanted evidence."""
import json
from hashlib import sha256
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

from audit_routes import audit, canonical, HERE, MODES


EVIDENCE = HERE/"evidence"


class Captures(unittest.TestCase):
    def test_public_replay(self):
        used = set()
        for mode, count, omitted in zip(MODES, (648, 609, 542), (0, 9, 18)):
            with self.subTest(mode=mode):
                folder = EVIDENCE/mode
                self.assertTrue((folder/"inputs.json").is_file())
                result = audit(folder, mode, used)
                self.assertEqual((result["frames"], result["omitted"]), (count, omitted))
        self.assertEqual(len(used), 252)
        with self.assertRaisesRegex(ValueError, "reused key"):
            audit(EVIDENCE/"full", "full", used)

    def inconsistent(self, name, mutate, reason):
        with TemporaryDirectory() as d:
            folder = copytree(EVIDENCE/"primary", Path(d)/"trial")
            target = folder/name
            raw = target.read_bytes()
            if name.endswith(".json"):
                obj = json.loads(raw)
                mutate(obj)
                raw = canonical(obj)+b"\n"
            else:
                raw = mutate(raw)
            target.write_bytes(raw)
            if name not in ("report.json", "inputs.json"):
                # Give the altered material a matching outer file digest.
                report = folder/"report.json"
                obj = json.loads(report.read_bytes())
                obj["files"][name] = sha256(raw).hexdigest()
                report.write_bytes(canonical(obj)+b"\n")
            with self.assertRaisesRegex(ValueError, reason):
                audit(folder, "primary")

    def test_changed_observation(self):
        def edit(row):
            next(event for event in row["events"] if event[1] == "choose")[-1] += 1
        self.inconsistent("node-1.json", edit, "invalid log signature")

    def test_wrong_roster(self):
        def duplicate(setup):
            setup["roster"][1][1] = setup["roster"][0][0]
        self.inconsistent("bootstrap.json", duplicate, "repeated public key")

    def test_wrong_frame(self):
        self.inconsistent("frames.pcap", lambda b: b[:-1]+bytes([b[-1] ^ 1]), "capture digest")

    def test_wrong_clock(self):
        self.inconsistent("frames.pcap", lambda b: b[:28]+bytes([b[28] ^ 1])+b[29:], "PCAP record")

    def test_wrong_counters_or_worker_lifetime(self):
        def dropped(obj):
            obj["link_deltas"]["r1p3"][4] += 1
        self.inconsistent("report.json", dropped, "supervisor mismatch")
        self.inconsistent("report.json", lambda o: o.update(loopback_delta=[1]+[0]*5), "supervisor mismatch")
        self.inconsistent("report.json", lambda o: o.update(ready_us=[0]*42), "worker time")

    def test_wrong_portable_ledger(self):
        self.inconsistent("inputs.json", lambda obj: obj["frames"].reverse(), "input ledger mismatch")
