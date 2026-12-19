"""Recheck both mixed transit roles including local grant observations."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from trial import trial
from replay import audit, HERE


BUILD = "de3e88b68fe016b6a92a9d65979490323dbfc31418ce49a571d1414d3e7e9784"
ROOT = HERE/"evidence"


class TransitTrials(unittest.TestCase):
    def test_long_transfers(self):
        for args in audit.LARGE:
            with self.subTest(case=args):
                row = trial(ROOT/audit.name(*args), *args, BUILD, None)
                self.assertEqual(row["total"], 1_000_000_000)
                self.assertEqual(row["direct_bytes"], 33_280)
                self.assertLess(row["samples"], row["bulk_frames"])
                self.assertGreater(row["relay_4"], 0)
                self.assertGreater(row["relay_27"], 0)
                self.assertEqual(row["duplicates"], 7 if args[0] == 1 else 2)

    def test_reject_wrong_build_and_legacy_label(self):
        args = audit.SHORT[0]
        case = ROOT/audit.name(*args)
        for build in ("0"*64, None):
            with self.subTest(build=build), self.assertRaises(ValueError):
                audit.verify(case, *args, alt_hash=build)
        with self.assertRaises(ValueError):
            audit.verify(HERE.parent/"stream-003"/"evidence"/case.name, *args, alt_hash=BUILD)

    def test_local_record_consistency_even_if_outer_hash_updated(self):
        args = audit.SHORT[-1]
        case = ROOT/audit.name(*args)
        worker = "node-27.json"
        initial = json.loads((case/worker).read_bytes())
        with tempfile.TemporaryDirectory() as output:
            copy = Path(output)
            for path in case.iterdir():
                (copy/path.name).write_bytes(path.read_bytes())
            for key in ("library", "omitted", "late", "deadline", "count", "before", "after",
                        "broken", "bool", "untimed"):
                with self.subTest(key=key):
                    data = deepcopy(initial)
                    proof = data["transit"]
                    entries = proof["grants"]
                    g = next(row for row in entries if row[2])
                    if key == "library":
                        proof["library"] = "0"*64
                    elif key == "omitted":
                        entries.pop()
                    elif key == "late":
                        entries[1][0] = entries[0][1]
                    elif key == "deadline":
                        g[1] += 1
                    elif key == "count":
                        g[2] += 1
                    elif key == "before":
                        g[3] = g[0]-1
                    elif key == "after":
                        g[4] = g[1]
                    elif key == "broken":
                        g.pop()
                    elif key == "bool":
                        g[2] = True
                    elif key == "untimed":
                        g[3] = data["samples"][0]["us"]+1
                    raw = json.dumps(data).encode()
                    (copy/worker).write_bytes(raw)
                    report = json.loads((case/"report.json").read_bytes())
                    report["files"][worker] = sha256(raw).hexdigest()
                    (copy/"report.json").write_text(json.dumps(report))
                    with self.assertRaises(ValueError):
                        audit.verify(copy, *args, alt_hash=BUILD)
