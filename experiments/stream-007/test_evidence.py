"""Audit only saved captures. No network, subprocess or live faults."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from audit7 import PLAN, FileReplay, verify
from audit import name, verify as legacy
from check_samples import samples
from objects import checksum_for

EVIDENCE = Path(__file__).resolve().parent/"evidence"


class FileEvidence(unittest.TestCase):
    def test_completed_grants_at_ingress(self):
        margins = []
        after = 0
        for args in PLAN:
            case = EVIDENCE/name(*args)
            control = json.loads((case/"control.json").read_bytes())
            lanes = {bytes.fromhex(g["context"]): g["index"] for g in control["opens"]}
            killed = json.loads((case/"run.json").read_bytes())["killed_us"]
            grants = control["renewals"]
            for file in case.glob("node-*.json"):
                row = json.loads(file.read_bytes())
                for at, raw in samples(row, row["node"]):
                    lane = lanes[raw[22:54]]
                    if at > killed:
                        self.assertEqual(lane, 1)
                        after += 1
                    # Ignore later or still in-progress route checks.
                    expiry = max(g["start_us"] + 4_500_000 for g in grants
                                 if g["index"] == lane and g["end_us"] <= at)
                    self.assertLess(at, expiry)
                    margins.append(expiry-at)
        self.assertEqual((len(margins), after, min(margins)), (1715, 476, 2_953_535))

    def test_planned_matrix(self):
        self.assertEqual({p.name for p in EVIDENCE.iterdir() if p.is_dir()},
                         {name(*args) for args in PLAN})
        with patch("socket.socket", side_effect=AssertionError):
            for args, totals in PLAN.items():
                with self.subTest(case=name(*args)):
                    result = verify(EVIDENCE/name(*args), *args)
                    self.assertEqual((result["bulk_frames"], result["bulk_octets"]), totals)
                    self.assertEqual(result["control_frames"], 320 + 14 * result["grants"])
                    short = args[1] == 40961
                    self.assertEqual(result["direct_bytes"], 40961 if short else 33280)
                    if short:
                        self.assertEqual(result["samples"], result["bulk_frames"])
                    final = args[2] == "final"
                    self.assertEqual(result["compared_bytes"], 1 if final else 8960)
                    self.assertGreaterEqual(result["wait_us"], (5 if final else 1)*1_000_000)
                    self.assertLess(result["receipt_us"], (7 if final else 2)*1_000_000)

    def test_no_profile_inference(self):
        args = 1, 40961, "prefix7"
        old = EVIDENCE.parents[1]/"stream-003"/"evidence"/name(*args)
        with self.assertRaisesRegex(ValueError, "supervision"):
            verify(old, *args)
        with self.assertRaisesRegex(ValueError, "supervision"):
            legacy(EVIDENCE/name(*args), *args)
        for args in [(1, 1_000_000_000, "final"), (True, 40961, "prefix7"), (1, 40961, "ack")]:
            with self.assertRaisesRegex(ValueError, "STREAM-007 case"):
                verify(EVIDENCE, *args)

    def test_regenerated_file_bytes(self):
        args = 2, 40961, "prefix7"
        with patch.object(FileReplay, "batch", side_effect=lambda first, size: bytes(size)):
            with self.assertRaises(ValueError):
                verify(EVIDENCE/name(*args), *args)

    def test_manifest_digest(self):
        args = 1, 40961, "final"
        case = EVIDENCE/name(*args)
        from check_control import verify_control
        with self.assertRaisesRegex(ValueError, "IXO3 file manifest"):
            verify_control(case, 1, 40961, checksum_for(1_000_000_000), ixo3=FileReplay.opening)

    def test_recomputed_report(self):
        args = 1, 40961, "prefix7"
        original = EVIDENCE/name(*args)
        for item, field, value in [
            ("node-1", "digest", "00"*32), ("node-2", "digest", "ff"*32),
            ("run", "reopened", "01"*32), ("control", "schema", "STREAM-002/control/1"),
            ("report", "loss", 1),
        ]:
            with self.subTest(item=item), TemporaryDirectory() as tmp:
                case = Path(tmp)
                for src in original.iterdir():
                    (case/src.name).write_bytes(src.read_bytes())
                report = json.loads((case/"report.json").read_bytes())
                if item == "report":
                    next(iter(report["links"].values()))[-1] = value
                else:
                    file = case/(item+".json")
                    data = json.loads(file.read_bytes())
                    data[field] = value
                    file.write_text(json.dumps(data))
                    report["files"][file.name] = sha256(file.read_bytes()).hexdigest()
                (case/"report.json").write_text(json.dumps(report))
                with self.assertRaises(ValueError):
                    verify(case, *args)
