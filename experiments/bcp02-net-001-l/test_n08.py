"""Audit the recorded fixture offline. No Docker or firewall access in CI."""
from hashlib import sha256
import json
from pathlib import Path
import unittest


HERE = Path(__file__).resolve().parent


class OutageRecord(unittest.TestCase):
    def setUp(self):
        manifest = json.loads((HERE / "n08/manifest.json").read_bytes())
        raw = (HERE / "n08/result.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), manifest["sha256"]["experiments/bcp02-net-001-l/n08/result.json"])
        report = json.loads(raw)
        self.assertEqual(report["source_sha256"], manifest["sha256"]["experiments/bcp02-net-001-l/n08_lab.py"])
        self.assertEqual(report["net_001_l"], "NOT_RUN")
        self.assertEqual(report["chain"], "synthetic")
        self.assertEqual(report["header_age_clock"], "simulated")
        self.assertEqual(report["firewall_clock"], "monotonic")
        self.required, self.cached, self.killed = report["cases"]
        for case in report["cases"]:
            self.assertEqual(case["peers_after"], [True, True])
            self.assertEqual(case["rules_after"], [])

    def test_outage_and_cached_control(self):
        for case in (self.required, self.cached):
            self.assertEqual(case["forced_code_batches"], 1)
            self.assertEqual(case["existing_streams_blocked"], [True, True])
            self.assertEqual(case["new_connections_blocked"], [True, True])
            self.assertGreater(case["barrier_and_cleanup_ms"], 0)
            for before, after in zip(case["packets_dropped_before_read"], case["packets_dropped_after_read"],
                                     strict=True):
                self.assertGreaterEqual(before, 2)
                self.assertGreaterEqual(after, before)
                if case is self.required:
                    self.assertGreater(after, before)
        self.assertEqual(self.required["first"], "STATE_UNAVAILABLE")
        self.assertEqual(self.required["age_1800_and_1801"], ["STATE_UNAVAILABLE", "STATE_STALE"])
        self.assertEqual(self.cached["first"], "AVAILABLE")
        self.assertEqual(self.cached["age_1800_and_1801"], [])
        self.assertEqual(self.cached["verdict"], "INCONCLUSIVE")

    def test_kernel_expiry_precedes_table_cleanup(self):
        self.assertEqual(self.killed["signal"], "SIGKILL")
        self.assertGreater(min(self.killed["packets_dropped"]), 0)
        self.assertEqual(self.killed["set_timeout_ms"], 3000)
        self.assertGreaterEqual(self.killed["reachable_before_cleanup_ms"], self.killed["set_timeout_ms"])
