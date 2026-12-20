"""Synthetic paired-stream tests. No Helios process, external state or sockets."""
from contextlib import nullcontext
from copy import deepcopy
from functools import partial
from hashlib import sha256
import unittest
from unittest.mock import patch

from audit_diagnostic import audit, report as summarize_record
import diagnostics
from preflight import bundle_contract, series
import test_series_adapter as fixture


def encode(rows):
    return "".join(series.encode(row)+"\n" for row in rows).encode()


def synthetic(damage=None):
    """Drive the existing offline deployment fixture, with deterministic timers."""
    adapter = fixture.SeriesAdapter()
    try:
        adapter.setUp()
        adapter.get.side_effect = (fixture.synthetic()[0], fixture.bundle())
        adapter.damage = damage
        timed = partial(diagnostics.TimedLoopback, monotonic=lambda: adapter.tick)
        with patch.object(diagnostics, "TimedLoopback", timed), patch.object(
                series.tempfile, "TemporaryDirectory", return_value=nullcontext("/synthetic")):
            status = adapter.invoke(bundle_contract.SHA256)
        adapter.assertEqual(status, 2 if damage else 0)
        return adapter.rows, adapter.stages
    finally:
        adapter.doCleanups()


def pair(rows, stages):
    """Update the outer hash in synthetic records to test the inner checks."""
    raw = encode(rows)
    result = dict(stages[-1], trace_sha256=sha256(raw).hexdigest())
    return raw, encode([*stages[:-1], result])


class Diagnostic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = synthetic()

    def setUp(self):
        self.rows, self.stages = deepcopy(self.good)
        self.start = self.rows[0]["utc"]
        self.reads = [i for i, r in enumerate(self.stages) if r.get("event") == "read_start"]
        self.verified = [r for r in self.rows if r["event"] == "verified"]

    def reject(self):
        with self.assertRaises(ValueError):
            audit(*pair(self.rows, self.stages))

    def terminal(self, outcome, closed, at):
        utc = self.start + at
        if outcome == "STOPPED":
            self.rows.append(dict(event="stopped", utc=utc, reason="STATE_UNAVAILABLE"))
        else:
            self.rows.append(dict(event="cutoff", utc=utc, closed_windows=closed))
        self.stages[-2]["utc"] = utc
        self.stages[-1].update(utc=utc, outcome=outcome, closed_windows=closed)

    def test_complete_real_adapter_synthetic_replies(self):
        raw, stages = encode(self.rows), encode(self.stages)
        report = audit(raw, stages)
        self.assertEqual(report["trace_sha256"], sha256(raw).hexdigest())
        self.assertEqual(report["stages_sha256"], sha256(stages).hexdigest())
        self.assertEqual(report["contract_sha256"], bundle_contract.SHA256)
        self.assertEqual(report["checkpoint"], fixture.ROOT)
        self.assertEqual(report["binding"], self.verified[0]["binding"])
        self.assertEqual(report["outcome"], "COMPLETED")
        self.assertEqual((report["closed_windows"], report["verified_windows"]), (4, 4))
        self.assertEqual(report["bootstrap"]["operations"], 2)
        openings = report["openings"]
        self.assertEqual([o["read"]["operations"] for o in openings], [12, 11, 12, 12])
        self.assertEqual([o["read"]["batches"] for o in openings], [8, 7, 8, 8])
        self.assertEqual([o["first_ready_ms"] for o in openings], [0, 385000, 770000, 1155000])
        self.assertEqual([o["first_busy_ms"] for o in openings], [5000, 390000, 775000, 1160000])

    def test_elapsed_time_uses_monotonic_ticks_instead_of_header_age(self):
        first = self.verified[0]
        first["elapsed_ms"] = 417
        record = summarize_record(*pair(self.rows, self.stages))
        window = record["openings"][0]
        self.assertEqual(window["probe_to_verified_ms"], 417)
        self.assertEqual(window["verified_to_next_probe_ms"], 4583)
        self.assertEqual(record["cadence"]["windows"][0]["age_s"], first["age"])
        self.assertEqual([g["between_ready_ms"] for g in record["sampled_gaps"]], [385000]*3)
        self.assertNotIn("rpc", window["read"])

    def test_no_invented_duration_for_a_failed_validation(self):
        rows, stages = synthetic("eth_call")
        window = summarize_record(encode(rows), encode(stages))["openings"][-1]
        self.assertIsNone(window["probe_to_verified_ms"])
        self.assertIsNone(window["verified_to_next_probe_ms"])
        self.assertEqual(window["read"]["last_outcome"], "reply")
        self.assertEqual(window["read"]["validation"], "STATE_UNAVAILABLE")

    def test_rejection_despite_all_replies(self):
        for damage, operations in (("eth_getCode", 9), ("eth_call", 12)):
            rows, stages = synthetic(damage)
            report = audit(encode(rows), encode(stages))
            self.assertEqual(report["outcome"], "STOPPED")
            self.assertEqual((report["closed_windows"], report["verified_windows"]), (3, 3))
            last = report["openings"][-1]
            self.assertEqual(last["read"]["operations"], operations)
            self.assertEqual(last["read"]["validation"], "STATE_UNAVAILABLE")
            self.assertEqual(last["read"]["rpc"][-1]["outcome"], "reply")
            self.assertIsNone(last["verified_ms"])
            self.assertIsNone(last["first_busy_ms"])
            stages[-3]["outcome"] = "accepted"
            with self.assertRaises(ValueError):
                audit(*pair(rows, stages))

    def test_timeout_during_first_bootstrap(self):
        self.rows = self.rows[:2]
        self.stages = self.stages[:8] + self.stages[-2:]
        self.stages[7].update(utc=self.start+3, outcome="transport_or_http_or_json", elapsed_ms=3004)
        self.terminal("STOPPED", 0, 3)
        report = audit(*pair(self.rows, self.stages))
        self.assertEqual(report["bootstrap"]["rpc_elapsed_ms"], 3004)
        self.assertEqual(report["bootstrap"]["over_budget_batches"], 1)
        self.assertIsNone(report["openings"][0]["read"])
        self.assertIsNone(report["binding"])
        self.stages[7]["elapsed_ms"] = 4001
        self.reject()

    def test_read_failure_partial_prefix(self):
        self.rows = self.rows[:2]
        self.stages = self.stages[:13] + self.stages[18:19] + self.stages[-2:]
        self.stages[12]["outcome"] = "not_ready"
        self.stages[13]["outcome"] = "STATE_UNAVAILABLE"
        self.terminal("STOPPED", 0, 0)
        report = audit(*pair(self.rows, self.stages))
        self.assertEqual(report["openings"][0]["read"]["batches"], 3)
        self.stages[11]["outcome"] = "rpc_error"
        self.reject()

    def test_probe_failure_after_verified_read(self):
        self.rows = self.rows[:3] + [dict(event="probe_failed", cause="rpc", elapsed_ms=5000,
                                        utc=self.start+5)]
        self.stages = self.stages[:self.reads[1]] + self.stages[-2:]
        self.terminal("STOPPED", 0, 8)
        report = audit(*pair(self.rows, self.stages))
        self.assertEqual((report["closed_windows"], report["verified_windows"]), (0, 1))
        self.assertIsNone(report["openings"][0]["first_busy_ms"])
        self.assertEqual(report["cadence"]["failed_probe"]["cause"], "rpc")

    def test_cutoff_while_open_or_before_read(self):
        self.rows = self.rows[:-2]
        self.rows.append(dict(event="probe", ready=True, utc=self.start+2095, elapsed_ms=2095000))
        self.terminal("CUTOFF", 3, 2100)
        report = audit(*pair(self.rows, self.stages))
        self.assertEqual((report["closed_windows"], report["verified_windows"]), (3, 4))
        self.assertIsNone(report["openings"][-1]["first_busy_ms"])
        self.rows = self.rows[:-4] + [dict(event="probe", ready=True, utc=self.start+2099,
                                          elapsed_ms=2099999), self.rows[-1]]
        self.stages = self.stages[:self.reads[3]] + self.stages[-2:]
        report = audit(*pair(self.rows, self.stages))
        self.assertEqual(report["verified_windows"], 3)
        self.assertIsNone(report["openings"][-1]["read"])

    def test_no_openings(self):
        self.rows = [self.rows[0], dict(event="probe", ready=False, utc=self.start, elapsed_ms=0),
                     dict(event="probe", ready=False, utc=self.start+2095, elapsed_ms=2095000)]
        self.stages = self.stages[:6] + self.stages[-2:]
        self.terminal("CUTOFF", 0, 2100)
        report = audit(*pair(self.rows, self.stages))
        self.assertEqual(report["openings"], [])
        self.assertIsNone(report["bootstrap"])
        self.stages[-1]["outcome"] = "COMPLETED"
        self.reject()

    def test_exact_stream_framing_and_hash(self):
        raw, stages = encode(self.rows), encode(self.stages)
        for data in (raw, stages):
            for bad in (data[:-1], data+b"\n", data.replace(b"\n", b"\r\n"),
                        b" "+data, b"{\"utc\":1,"+data[1:], b"\xff\n", data*100):
                with self.assertRaises(ValueError):
                    audit(bad, stages) if data is raw else audit(raw, bad)
        self.rows[-1]["utc"] += 1
        self.stages[-2]["utc"] += 1
        self.stages[-1]["utc"] += 1
        with self.assertRaises(ValueError):
            audit(encode(self.rows), encode(self.stages))
        self.assertEqual(audit(*pair(self.rows, self.stages))["outcome"], "COMPLETED")

    def test_missing_duplicate_unexpected_and_swapped_stages(self):
        clean = self.stages
        for i in range(len(clean)):
            for replacement in ([], [clean[i]]*2):
                self.stages = clean[:i] + replacement + clean[i+1:]
                with self.assertRaises(ValueError):
                    audit(encode(self.rows), encode(self.stages))
        self.stages = clean
        self.stages[2], self.stages[3] = clean[3], clean[2]
        self.reject()

    def test_corrupt_field_even_with_matching_hash(self):
        for i, field, value in (
                (0, "contract_sha256", "0"*64), (0, "contract_id", "strict-two-flags"),
                (0, "protocol_sha256", "0"*64), (1, "binary_sha256", "0"*64),
                (1, "version", "helios 0.13.0"), (2, "source", False),
                (3, "source", 1.0), (4, "root", "0x"+"cd"*32), (4, "slot", 32),
                (5, "utc", self.start+1), (6, "window", True), (7, "budget_ms", 2999),
                (8, "outcome", "null_result"), (9, "window", 2), (9, "elapsed_ms", False),
                (10, "operation", "eth_getCode"), (11, "count", True), (12, "outcome", "not_ready"),
                (13, "budget_ms", 2999), (14, "budget_ms", 3001), (15, "elapsed_ms", -1),
                (16, "count", 1), (17, "outcome", "invalid_batch"), (18, "outcome", "STATE_UNAVAILABLE"),
                (self.reads[2], "elapsed_ms", 385000), (-3, "extra", "body"),
                (-1, "outcome", "STOPPED"), (-1, "closed_windows", 4.0)):
            with self.subTest(stage=i, field=field):
                old = self.stages[i]
                self.stages[i] = {**old, field: value}
                self.reject()
                self.stages[i] = old

    def test_checkpoint_age_binding_and_height_path(self):
        point = self.stages[4]
        for epoch in (point["epoch"] + 3, point["epoch"] - 3150):
            self.stages[4] = dict(point, epoch=epoch, slot=32*epoch)
            self.reject()
        self.stages[4] = point
        row = self.verified[1]
        binding = row["binding"]
        row["binding"] = "0x"+"ab"*32
        self.reject()
        row.update(binding=binding, block=row["block"]+1, block_hash="0x"+"ab"*32,
                   header_time=row["header_time"]+1, age=row["age"]-1)
        self.reject()  # A moving head needs an extra ancestry lookup.

    def test_rounded_rpc_durations_and_probe_to_verified_interval(self):
        self.stages[7]["elapsed_ms"] = 114
        self.stages[10]["elapsed_ms"] = 301
        self.reject()
        self.verified[0]["elapsed_ms"] = 470
        report = audit(*pair(self.rows, self.stages))
        self.assertEqual(report["bootstrap"]["rpc_elapsed_ms"], 114)
        self.assertEqual(report["openings"][0]["read"]["rpc_elapsed_ms"], 301)

    def test_shared_adapter_deadline_and_decreasing_budget(self):
        self.rows = self.rows[:3] + [r for r in self.rows[3:] if r["utc"] >= self.start+30]
        self.verified[0].update(utc=self.start+29, age=829, elapsed_ms=29500)
        code, links, validation = self.stages[16:19]
        code.update(utc=self.start+28, budget_ms=2000, elapsed_ms=500)
        links.update(utc=self.start+29, budget_ms=1500, elapsed_ms=1000)
        validation["utc"] += 29
        read = audit(*pair(self.rows, self.stages))["openings"][0]["read"]
        self.assertEqual(read["rpc_elapsed_ms"], 1500)
        links["budget_ms"] = 1900  # At least 499.5 ms spent after the previous budget.
        self.reject()
        links.update(budget_ms=1500, elapsed_ms=1502, utc=self.start+30)
        validation["utc"] = self.start+30
        self.verified[0].update(utc=self.start+30, age=830, elapsed_ms=30000)
        self.reject()

    def test_wall_interval_between_consecutive_batches(self):
        self.verified[0].update(utc=self.start+2, age=802, elapsed_ms=2300)
        for row in self.stages[16:19]:
            row["utc"] = self.start+2
        self.stages[17]["elapsed_ms"] = 1200
        self.reject()
        self.stages[16]["utc"] = self.start+1
        self.assertEqual(audit(*pair(self.rows, self.stages))["outcome"], "COMPLETED")


if __name__ == "__main__":
    unittest.main()
