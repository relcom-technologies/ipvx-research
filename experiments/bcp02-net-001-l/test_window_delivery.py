"""Offline replay of the archived schedule with public synthetic identities."""
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import window_delivery as delivery


class WindowDelivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = delivery.report()

    def test_digest_before_parsing_or_opening_fixture(self):
        for raw in (b"not JSON", delivery.TRACE.read_bytes()+b"\n"):
            with patch.object(delivery, "TRACE") as trace, patch.object(delivery, "bench") as bench:
                trace.read_bytes.return_value = raw
                with self.assertRaisesRegex(ValueError, "wrong archived trace"):
                    delivery.replay()
                trace.with_name.assert_not_called()
                bench.assert_not_called()

    def test_every_probe_and_full_selection(self):
        run = self.report["replay"]
        self.assertEqual((run["probes"], run["before_first_ready"]), (234, 2))
        self.assertEqual((run["publications"], run["accepted_by_each"]), (231, 231))
        self.assertEqual(len(run["windows"]), 3)
        for w, elapsed, age in zip(run["windows"], (532, 546, 183), (798, 799, 800), strict=True):
            self.assertEqual((w["observed_elapsed_ms"], w["age_s"]), (elapsed, age))
            self.assertEqual((w["adapter_requests"], w["adapter_batches"]), (32, 13))
            self.assertEqual(w["transfer"], dict(frames=12, plaintext_checked=True,
                                                data="NEW", receipt="RECEIPT"))

    def test_transfer_requires_plaintext_and_receipt(self):
        for method, fake in (
            ("deliver", SimpleNamespace(plaintext=b"wrong", disposition="NEW")),
            ("return_response", SimpleNamespace(disposition="DUPLICATE")),
        ):
            with self.subTest(method=method), patch.object(delivery.Traffic, method, return_value=fake):
                with self.assertRaises(ValueError):
                    delivery.replay()

    def test_fourth_failure_never_serves_cached_state(self):
        self.assertEqual(self.report["replay"]["fourth"], dict(
            first_ready_ms=1165036, elapsed_ms=None, publisher="STATE_UNAVAILABLE",
            cores=dict.fromkeys(("A", "R", "B"), "STATE_UNAVAILABLE"),
            prepare_data="STATE_UNAVAILABLE"))

    def test_distinct_lease_and_next_probe_boundaries(self):
        self.assertEqual(self.report["boundary_offsets_ns"], [-1, 0, 1])
        for w, row, slack in zip(self.report["replay"]["windows"], self.report["boundaries"],
                                 (4468, 4454, 4817), strict=True):
            self.assertEqual(row["window"], w["window"])
            self.assertEqual(w["until_next_probe_ms"], slack)
            self.assertEqual(w["until_lease_limit_ms"], slack + 1000)
            delayed = row["delayed_next_poll"]
            self.assertEqual(delayed["extra_to_next_probe"], ["ACCEPT"]*3)
            for phase in ("extra_to_lease", "use_at_lease"):
                self.assertEqual(delayed[phase], ["ACCEPT", "ACCEPT", "STATE_UNAVAILABLE"])
            self.assertEqual(row["on_schedule"], dict(
                before_A="ACCEPT", during=dict.fromkeys(("A", "R", "B"), "STATE_UNAVAILABLE"),
                after_new_marker=dict.fromkeys(("A", "R", "B"), "ACCEPT")))

    def test_idle_relay_does_not_skip_stale_prefix(self):
        rows = self.report["idle_relay"]
        self.assertEqual([r["probe_ms"] for r in rows], [10000, 15000, 20001, 25001, 30001])
        self.assertEqual([r["states"]["R"] for r in rows],
                         ["ACCEPT", None, None, "TIME_UNTRUSTED", "TIME_UNTRUSTED"])
        for row in rows:
            self.assertEqual(row["relay_sequence"], 1)
            self.assertEqual([row["states"][n] for n in ("A", "B")], ["ACCEPT"]*2)

    def test_unchanged_head_saves_one_lookup_without_refreshing_header_time(self):
        self.assertEqual(self.report["continuous_ready_unchanged_head"], [
            dict(at_s=0, requests=32, batches=13, age_s=800),
            dict(at_s=300, requests=31, batches=12, age_s=1100),
        ])

    def test_report_and_input_digests(self):
        path = Path(__file__).with_name("window_delivery.json")
        self.assertEqual(json.loads(path.read_bytes(), object_pairs_hook=delivery.unique), self.report)


if __name__ == "__main__":
    unittest.main()
