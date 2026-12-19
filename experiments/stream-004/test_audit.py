"""Audit the recorded STREAM-004 matrix and separately challenge each layer."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from audit import audit, CASES, name
from portable import encode

ROOT = Path(__file__).resolve().parent/"evidence"


def command(run, op):
    return next(row for row in run["calls"] if row[1]["Op"] == op)


class Withdrawal(unittest.TestCase):
    def test_matrix(self):
        with patch("socket.socket", side_effect=AssertionError):
            for args in CASES:
                with self.subTest(case=name(*args)):
                    row = audit(ROOT/name(*args), *args)
                    source, _, hold, mode = args
                    self.assertLessEqual(row["all_observed_us"], row["challenges_us"])
                    self.assertLessEqual(row["challenges_us"], 500_000)
                    if mode == "keep":
                        self.assertNotIn("held_refusal_us", row)
                        self.assertEqual((row["confirmed"], row["received"], row["frames"]),
                                         (40961, 40961, 280))
                    else:
                        self.assertLessEqual(row["first_denial_us"], row["held_refusal_us"])
                        self.assertEqual(row["confirmed"], 20480)
                        self.assertEqual(row["received"], 20480 if hold == "data" else 30720)
                        hops = 3 if source == 1 else 4
                        partial = 8*hops if hold == "data" else 56+(7-hops)
                        self.assertEqual(row["frames"], 126+14+partial)

    def test_inputs(self):
        for source, suffix in enumerate("ab", 1):
            self.assertEqual(encode(source), (ROOT/f"inputs-{suffix}.json").read_bytes())

    def reject(self, change, reason, mode="ack", hold="data"):
        args = 1, 0, hold, mode
        folder = ROOT/name(*args)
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

    def test_stale_revision(self):
        self.reject(lambda d: d["run"].update(revision=d["run"]["initial"]), "signed projection")

    def test_reordered_commands(self):
        def change(d):
            calls = d["run"]["calls"]
            calls[15], calls[16] = calls[16], calls[15]
        self.reject(change, "command order")

    def test_false_observation(self):
        self.reject(lambda d: d["node-7"]["events"].update(observed=0), "update time")

    def test_other_path_send_allowed(self):
        def change(d):
            sent = [r for r in d["run"]["calls"] if r[1]["Op"] == "send"]
            sent[-1][3].update(status="ok")
        self.reject(change, "unexpected response")

    def test_ack_held_and_claimed_confirmed(self):
        def change(d):
            sender = next(r for r in d["run"]["calls"] if r[0] == 1 and r[1]["Op"] == "probe")
            sender[3].update(bytes=30720)
        self.reject(change, "worker progress", hold="ack")

    def test_no_relay_refusal(self):
        self.reject(lambda d: d["node-7"]["events"].update(refused=0), "held refusal", "data", "ack")

    def test_revoked_endpoint_claims_success(self):
        self.reject(lambda d: d["node-2"].update(status="complete"), "worker outcome")

    def test_missing_held_chunk(self):
        self.reject(lambda d: d["node-7"]["samples"].pop(-2), "ingress")

    def test_changed_notice(self):
        def change(d):
            notice = d["node-2"]["samples"][-1]
            raw = bytearray(b64decode(notice["raw"]))
            raw[-1] ^= 1
            notice["raw"] = b64encode(raw).decode()
        self.reject(change, "notice frame")

    def test_missing_duplicate_check(self):
        def change(d):
            order = [r for r in d["run"]["calls"] if r[0] == 2 and r[1]["Op"] == "update"]
            order[1][3]["status"] = "keep"
        self.reject(change, "unexpected response", mode="keep")

    def test_first_expiry(self):
        self.reject(lambda d: d["run"].update(deadline=d["run"]["deadline"]+1), "grant time")

    def test_late_release(self):
        def change(d):
            command(d["run"], "release")[4] = d["run"]["issued_us"]+500_001
        self.reject(change, "decision bound")

    def test_false_reopened_digest(self):
        self.reject(lambda d: d["run"].update(reopened="0"*64), "reopened object")

    def test_kernel_loss(self):
        def change(d):
            d["report"]["links"]["r1p3"][-1] = 1
        self.reject(change, "kernel counters")

    def test_worker_count(self):
        def change(d):
            d["node-7"]["ports"][0]["tx"] += 1
        self.reject(change, "worker link totals")
