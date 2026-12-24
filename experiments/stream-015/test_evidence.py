"""Check boundaries between the three captures and two endpoint logs."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import verify15

EVIDENCE = Path(__file__).resolve().parent/"evidence"


class Evidence(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copyfile(EVIDENCE/"input-1", self.root/"input-1")
        self.case = self.root/"1-inbound"
        shutil.copytree(EVIDENCE/self.case.name, self.case)

    def rejected(self):
        with self.assertRaises(ValueError):
            verify15.read(self.root, 1, "inbound")

    def test_mix_trials(self):
        for name in ("control.pcap", "renew.pcap", "bulk.pcap", "trial.json"):
            with self.subTest(name=name):
                shutil.copyfile(EVIDENCE/"1-outbound"/name, self.case/name)
                self.rejected()
                shutil.copyfile(EVIDENCE/self.case.name/name, self.case/name)

    def test_partial_grant_is_not_complete(self):
        path = self.case/"trial.json"
        row = json.loads(path.read_bytes())
        row["waves"]["actions"].extend(
            json.loads((EVIDENCE/"1-pass"/path.name).read_bytes())["waves"]["actions"][11:])
        path.write_text(json.dumps(row), encoding="utf-8")
        self.rejected()

    def test_trial_id_and_file(self):
        path = self.root/"input-1"
        shutil.copyfile(EVIDENCE/"input-2", path)
        self.rejected()
        shutil.copyfile(EVIDENCE/path.name, path)
        record = self.case/"trial.json"
        row = json.loads(record.read_bytes())
        row["variant"] = "pass"
        record.write_text(json.dumps(row), encoding="utf-8")
        self.rejected()

    def test_no_session_reuse(self):
        seen = set()
        result = verify15.read(self.root, 1, "inbound", seen=seen)
        self.assertEqual((result["local_grants"], result["accepted_acks"]), (4, 4))
        with self.assertRaisesRegex(ValueError, "reused"):
            verify15.read(self.root, 1, "inbound", seen=seen)
