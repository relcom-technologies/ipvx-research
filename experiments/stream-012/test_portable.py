"""Pin the handout to the audited STREAM-012 captures and both original clocks."""
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import call, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
replay12 = import_module("stream-012.portable")
ROOT = HERE/"evidence"
MATRIX = [(s, c) for s in ("python", "go") for c in ("prefix7", "final", "delayed")]


class ClockInputs(unittest.TestCase):
    def test_exact_export_requires_all_audits(self):
        with patch("socket.socket", side_effect=AssertionError), \
                patch.object(replay12.audit12, "read", wraps=replay12.audit12.read) as check:
            self.assertEqual(replay12.encode(), (ROOT/"inputs.json").read_bytes())
            self.assertEqual(check.call_args_list, [call(ROOT, s, c) for s, c in MATRIX])
        with patch.object(replay12.audit12, "read", side_effect=ValueError("invalid trial")):
            with self.assertRaisesRegex(ValueError, "invalid trial"):
                replay12.encode()
        with patch.object(replay12, "trial", return_value={"label": "01"*16}):
            with self.assertRaisesRegex(ValueError, "repeated run label"):
                replay12.encode()

    def test_clocks_only(self):
        index = json.loads((ROOT/"inputs.json").read_bytes())
        self.assertEqual(set(index), {"schema", "trials"})
        self.assertEqual(index["schema"], "STREAM-012/replay/1")
        for (sender, case), entry in zip(MATRIX, index["trials"], strict=True):
            with self.subTest(sender=sender, case=case):
                stem = f"{sender}-{case}"
                capture = ROOT/(stem+".pcap")
                row = json.loads((ROOT/(stem+".json")).read_bytes())
                times = row["timing"]
                self.assertEqual(set(entry), set("sender case label capture sha256 stopped_us "
                                                 "renewed_us finished_us exit_us sender_clock "
                                                 "receiver_clock".split()))
                self.assertEqual((entry["sender"], entry["case"], entry["label"]),
                                 (sender, case, row["label"]))
                self.assertEqual(entry["capture"], capture.name)
                self.assertEqual(entry["sha256"], sha256(capture.read_bytes()).hexdigest())
                for key in ("stopped", "renewed", "finished"):
                    self.assertEqual(entry[key+"_us"], times[key])
                self.assertEqual(entry["exit_us"], row["exit_us"])
                self.assertEqual(len(entry["sender_clock"]), 11 if case == "prefix7" else 12)
                for pair, event in zip(entry["sender_clock"], times["events"], strict=True):
                    self.assertEqual(pair, [event["at"], event["seen"]])
                self.assertEqual(len(entry["receiver_clock"]), 42 if case == "prefix7" else 38)
                for triple, event in zip(entry["receiver_clock"], row["receiver"], strict=True):
                    sent, seen, reply = event
                    self.assertEqual(triple, [sent, None if "done" in reply else reply["at"], seen])
