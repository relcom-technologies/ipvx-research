"""Recheck every recorded STREAM-010 transfer and reject rehashed alterations."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from audit10 import CASES, audit, name


ROOT = Path(__file__).resolve().parent/"evidence"

# Independent expected values from plan.md, in the order confirmed bytes,
# stored bytes, BCP frames, worker frames and worker Ethernet bytes.
KEEP = (40_961, 40_961, 376, 280, 330_113)
WITHDRAWN = {
    (1, "data"): (20_480, 20_480, 348, 164, 201_234),
    (2, "data"): (20_480, 20_480, 348, 172, 212_578),
    (1, "ack"): (20_480, 30_720, 348, 200, 247_162),
    (2, "ack"): (20_480, 30_720, 348, 199, 247_024),
}


class TransferEvidence(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError))

    def test_complete_matrix(self):
        expected = {name(*args) for args in CASES}
        self.assertEqual(len(expected), 24)
        self.assertEqual({p.name for p in ROOT.iterdir() if p.is_dir()}, expected)
        results, contexts = [], set()
        for args in CASES:
            source, _, hold, mode = args
            case = ROOT/name(*args)
            with self.subTest(case=case.name):
                row = audit(case, *args)
                self.assertEqual(row["case"], case.name)
                self.assertEqual((row["confirmed"], row["received"], row["control_frames"],
                                  row["frames"], row["worker_octets"]),
                                 KEEP if mode == "keep" else WITHDRAWN[source, hold])
                times = [row[k] for k in ("issuance_us", "first_observed_us", "all_observed_us",
                                          "stale_us", "decided_us")]
                if mode == "keep":
                    self.assertNotIn("first_denial_us", row)
                    self.assertNotIn("held_refusal_us", row)
                else:
                    times.extend((row["first_denial_us"], row["held_refusal_us"]))
                times.extend((row["release_us"], row["challenges_us"]))
                self.assertEqual(times, sorted(times))
                self.assertGreaterEqual(times[0], 0)
                self.assertLessEqual(times[-1], 500_000)
                run = json.loads((case/"run.json").read_bytes())
                self.assertEqual(row["remaining_us"], run["deadline"]-run["calls"][-1][-1])
                self.assertGreater(row["remaining_us"], 0)
                control = json.loads((case/"control.json").read_bytes())
                contexts.update(entry["context"] for entry in control["opens"])
                results.append(row)
        self.assertEqual(len(contexts), 48)
        self.assertEqual(tuple(sum(row[key] for row in results)
                               for key in ("control_frames", "frames", "worker_octets")),
                         (8_576, 5_180, 6_272_896))

    def reject(self, filename, change, reason, mode="keep"):
        args = 1, 0, "data", mode
        with TemporaryDirectory() as work:
            case = copytree(ROOT/name(*args), Path(work)/"case")
            path = case/filename
            record = json.loads(path.read_bytes())
            change(record)
            path.write_bytes(json.dumps(record).encode())
            # Recompute the outer hash so the replay reaches the changed claim.
            report_path = case/"report.json"
            report = json.loads(report_path.read_bytes())
            report["files"][filename] = sha256(path.read_bytes()).hexdigest()
            report_path.write_bytes(json.dumps(report).encode())
            with self.assertRaisesRegex(ValueError, reason):
                audit(case, *args)

    def test_wrong_profiles_and_prefix(self):
        self.reject("control.json", lambda c: c.update(schema="STREAM-007/control/1"),
                    "control deployment")
        self.reject("run.json", lambda r: r.update(schema="STREAM-004/run/1"), "trial identity")
        legacy = sha256(bytes(i % 251 for i in range(20_480))).hexdigest()
        self.reject("run.json", lambda r: r.update(reopened=legacy), "reopened object", "ack")

    def test_wrong_revision_and_stale_grant(self):
        def stale_revision(run):
            stale = next(row for row in run["calls"] if row[1]["Op"] == "stale")
            stale[3]["revision"] = 1

        def old_grant(run):
            regrant = next(row for row in run["calls"] if row[1]["Op"] == "regrant")
            regrant[1]["Revision"] = 1

        self.reject("run.json", lambda r: r.update(revision=r["initial"]), "signed projection", "data")
        self.reject("run.json", stale_revision, "worker progress")
        self.reject("run.json", old_grant, "command order")

    def test_invalid_renewal_and_deadlines(self):
        def before_stale(run):
            last = max(row[-1] for row in run["calls"] if row[1]["Op"] == "stale")
            run["renewal_us"] = last-1

        self.reject("run.json", before_stale, "renewal decision time")
        self.reject("run.json", lambda r: r.update(deadline=r["deadline"]+1), "grant time")
        self.reject("run.json", lambda r: r.update(new_deadline=r["new_deadline"]+1),
                    "second grant deadline")
        self.reject("run.json", lambda r: r.update(new_deadline=r["deadline"]+1),
                    "renewed withdrawn permission", "data")

    def test_missing_notice_at_holding_relay(self):
        def remove_notice(node):
            last = node["samples"].pop()
            self.assertEqual(b64decode(last["raw"])[14:18], b"IXR4")

        self.reject("node-7.json", remove_notice, "missing ingress at 7", "ack")
