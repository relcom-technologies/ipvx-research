"""Audit complete and interrupted STREAM-005 evidence, including rehashed alterations."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from audit5 import audit, CASES, LIMIT, TOTAL, checksum_for, name, verify_control
from portable5 import encode

ROOT = Path(__file__).resolve().parent
LAB = ROOT/"evidence"


def step(d, op):
    return next(row for row in d["run"]["calls"] if row[1]["Op"] == op)


class Repair(unittest.TestCase):
    def test_complete_matrix(self):
        decisions = []
        with patch("socket.socket", side_effect=AssertionError):
            for args in CASES:
                with self.subTest(case=name(*args)):
                    src, lane, hold, mode, loss = args
                    folder = LAB/name(*args)
                    row = audit(folder, *args)
                    run = json.loads((folder/"run.json").read_bytes())
                    self.assertEqual(row["remaining_us"], run["deadline"]-run["calls"][-1][-1])
                    self.assertEqual(row["signal_us"], run["settled_us"]-run["issued_us"])
                    self.assertLessEqual(row["decision_us"], row["signal_us"])
                    self.assertLessEqual(row["signal_us"], row["challenges_us"])
                    self.assertLessEqual(row["challenges_us"], 500_000)
                    self.assertEqual(row["installed"], 13 if loss == "both" else 14)
                    self.assertEqual(row["queue_us"] >= LIMIT, loss == "both")
                    decisions.append(row["decision"])
                    self.assertEqual(row["decision"], "expired" if loss == "both" else
                                     "released" if mode == "keep" else "refused")
                    if mode == "keep" and loss == "one":
                        self.assertEqual((row["confirmed"], row["received"], row["frames"]),
                                         (40961, 40961, 280))
                    else:
                        self.assertEqual(row["confirmed"], 20480)
                        self.assertEqual(row["received"], 20480 if hold == "data" else 30720)
                        hops = 3 if src == 1 else 4
                        partial = 8*hops if hold == "data" else 56+(7-hops)
                        self.assertEqual(row["frames"], 126+partial+(12 if loss == "both" else 14))
        self.assertCountEqual(decisions, ["expired"]*24+["released"]*8+["refused"]*16)

    def test_partial_control_only(self):
        case = ROOT/"stopped"
        control, _ = verify_control(case, 1, TOTAL, checksum_for(TOTAL))
        self.assertEqual(len(control["frames"]), 348)
        first, second = control["renewals"]
        self.assertEqual(second["end_us"]-first["start_us"], 509621)
        self.assertEqual(set(json.loads((case/"run.json").read_bytes())),
                         {"active", "hold", "initial", "loss", "mode", "schema", "source"})
        with self.assertRaises(ValueError):
            audit(case, 1, 0, "data", "data", "one")

    def test_superseded_summaries(self):
        for loss in ("one", "both"):
            row = json.loads((ROOT/"stopped"/f"prior-{loss}.json").read_bytes())
            args = 1, 0, "data", "keep", loss
            folder = LAB/name(*args)
            control = json.loads((folder/"control.json").read_bytes())
            run = json.loads((folder/"run.json").read_bytes())
            self.assertEqual(row["remaining_us"], run["deadline"]-control["renewals"][-1]["end_us"])
            row["remaining_us"] = run["deadline"]-run["calls"][-1][-1]
            self.assertEqual(row, audit(folder, *args))

    def test_public_inputs(self):
        for src, label in enumerate("ab", 1):
            for lane in (0, 1):
                self.assertEqual(encode(src, lane), (LAB/f"inputs-{label}-{lane}.json").read_bytes())

    def reject(self, change, reason, mode="keep", hold="data", loss="one"):
        args = 1, 0, hold, mode, loss
        folder = LAB/name(*args)
        payload = {p.stem: json.loads(p.read_bytes()) for p in folder.glob("*.json")}
        change(payload)
        report = payload.pop("report")
        with TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case/"control.pcap").write_bytes((folder/"control.pcap").read_bytes())
            for key, row in payload.items():
                (case/(key+".json")).write_bytes(json.dumps(row).encode())
            report["files"] = {p.name: sha256(p.read_bytes()).hexdigest() for p in case.iterdir()}
            (case/"report.json").write_bytes(json.dumps(report).encode())
            with self.assertRaisesRegex(ValueError, reason):
                audit(case, *args)

    def test_overlap(self):
        def change(d):
            calls = d["run"]["calls"]
            calls[1][2] = calls[0][-1]-1
        self.reject(change, "command time")

    def test_premature_expiry(self):
        def change(d):
            events = d["node-7"]["events"]
            events["expired"] = events["queued"]+LIMIT-1
        self.reject(change, "premature expiry", loss="both")

    def test_missing_settled_signal(self):
        self.reject(lambda d: d["run"].update(settled_us=step(d, "collect")[2]+1),
                    "autonomous decision")

    def test_expired_is_not_revoked(self):
        self.reject(lambda d: d["node-7"].update(status="revoked"), "worker outcome",
                    mode="data", loss="both")

    def test_unobserved_revision(self):
        self.reject(lambda d: step(d, "collect")[3].update(revision=2), "worker progress", loss="both")

    def test_false_endpoint_completion(self):
        self.reject(lambda d: d["node-1"].update(status="complete"), "worker outcome", loss="both")

    def test_refusal_changed_to_release(self):
        self.reject(lambda d: step(d, "collect")[3].update(status="released"),
                    "unexpected response", mode="ack")

    def test_notice_not_delivered(self):
        self.reject(lambda d: d["node-7"]["samples"].pop(), "missing ingress")

    def test_notice_link_authentication(self):
        def change(d):
            sample = d["node-7"]["samples"][-1]
            raw = bytearray(b64decode(sample["raw"]))
            raw[-1] ^= 1
            sample["raw"] = b64encode(raw).decode()
        self.reject(change, "notice frame", mode="data")

    def test_omit_wrong_neighbor(self):
        self.reject(lambda d: step(d, "omit")[1].update(Kind=2), "command order")

    def test_duplicate_before_ack(self):
        def change(d):
            samples = d["node-4"]["samples"]
            i = next(i for i, s in enumerate(samples) if b64decode(s["raw"])[11] == 7
                     and b64decode(s["raw"])[14:18] == b"IXR4")
            a, b = samples[i], samples[i+1]
            a["raw"], b["raw"] = b["raw"], a["raw"]
        self.reject(change, "notice frame", hold="ack")

    def test_incomplete_count(self):
        self.reject(lambda d: d["node-2"].update(bytes=30720), "worker finish", loss="both")

    def test_concealed_drop(self):
        def change(d):
            d["report"]["links"]["r7p4"][-1] = 1
        self.reject(change, "kernel counters", loss="both")

    def test_response_time(self):
        def change(d):
            command = step(d, "probe")
            command[4] = d["run"]["issued_us"]+500_001
        self.reject(change, "decision bound", loss="both")
