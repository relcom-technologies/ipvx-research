"""Regression checks for the 20 December read-only measurement.

Recompute both journal digests and the pinned transfer manifest. A hash
does not authenticate a VM. These tests never make a live request.
"""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import unittest

from audit_diagnostic import report
from cadence import unique
from preflight import launch


FOLDER = Path(__file__).resolve().parent / "preflight"
TRACE = FOLDER / "windows-20261220.jsonl"
STAGES = FOLDER / "stages-20261220.jsonl"


class RecordedDiagnostic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((FOLDER / "diagnostic-20261220.json").read_bytes(),
                                object_pairs_hook=unique)
        cls.derived = report(TRACE.read_bytes(), STAGES.read_bytes())

    def test_exact_record_and_conclusions(self):
        result = self.derived
        self.assertEqual(result["trace_sha256"],
                         "acde749ea46aa8b4364beea99f29da1bd9fbd383e2233a1442176393a79d686b")
        self.assertEqual(result["stages_sha256"],
                         "daf55064ce0150bd6cbc62e8abde6a5af17f919ba60aa353ee8b798f637780c1")
        self.assertEqual(json.dumps(result, sort_keys=True),
                         json.dumps(self.record["derived"], sort_keys=True))
        self.assertEqual(result["outcome"], "COMPLETED")
        self.assertEqual(result["closed_windows"], 4)
        self.assertEqual(result["verified_windows"], 4)
        self.assertEqual(result["cadence"]["probes"], 244)
        self.assertEqual([o["probe_to_verified_ms"] for o in result["openings"]],
                         [541, 169, 407, 245])
        self.assertEqual([w["age_s"] for w in result["cadence"]["windows"]],
                         [809, 800, 813, 812])
        self.assertEqual([g["between_ready_ms"] for g in result["sampled_gaps"]],
                         [360011, 360010, 370015])
        self.assertEqual(result["bootstrap"]["operations"], 2)
        for opening in result["openings"][:result["verified_windows"]]:
            read = opening["read"]
            self.assertEqual(read["validation"], "accepted")
            self.assertEqual((read["operations"], read["batches"]), (12, 8))
            self.assertEqual((read["last_operation"], read["last_outcome"]), ("eth_call", "reply"))

    def test_bound_release_manifest_and_scope(self):
        record = self.record
        self.assertEqual(record["observer_revision"], "f90e9e13f722353a199e3905725fca26c8fb6a91")
        plan, reg = launch.references()
        binary = reg["helios_binary_sha256"]
        self.assertEqual(self.derived["binary_sha256"], binary)
        self.assertEqual(record["release_tarball_sha256"], plan["helios"]["release_tarball_sha256"])
        self.assertEqual(record["helios_version"], plan["helios"]["version"])
        pins = record["source_sha256"]
        self.assertEqual(len(pins), 28)
        self.assertEqual(pins["experiments/bcp02-net-001-l/preflight/two-source-bundle.json"],
                         self.derived["contract_sha256"])
        # These are files at observer_revision, independent of subsequent edits.
        manifest = "".join(f"{h}  {p}\n" for p, h in sorted({**pins, "helios": binary}.items()))
        self.assertEqual(sha256(manifest.encode()).hexdigest(), record["manifest_sha256"])
        self.assertEqual(record["manifest_sha256"],
                         "169736486c2fc0c0ec566684c68538c3357408744de23b1e8b2121738f8509e9")
        self.assertEqual(record["chain_id"], 11155111)
        self.assertEqual(record["selection"], dict(nodes=0, edges=0, connections=0))
        self.assertEqual(record["net_001_l"], "NOT_RUN")
        self.assertEqual(record["state_refresh_rule"], "open")
        for key in ("wallets_used", "network_rules_changed", "delivery_tested"):
            self.assertIs(record[key], False)
        self.assertEqual(record["sepolia_transactions"], 0)
        self.assertEqual(record["automatic_retries"], 0)

    def test_service_bounds_and_cleanup_record(self):
        service = self.record["service"]
        ok = self.derived["outcome"] == "COMPLETED"
        self.assertEqual(service["exit_code"], 0 if ok else 2)
        self.assertEqual(service["result"], "success" if ok else "exit-code")
        self.assertEqual((service["restart"], service["restarts"]), ("no", 0))
        self.assertEqual(service["cpu_quota_percent"], 50)
        self.assertEqual(service["memory_max_bytes"], 512 * 1024**2)
        self.assertTrue(0 < service["memory_peak_bytes"] <= service["memory_max_bytes"])
        self.assertEqual(service["swap_peak_bytes"], 0)
        self.assertTrue(0 < service["runtime_us"] < service["runtime_limit_seconds"]*1_000_000)
        cleanup = self.record["cleanup"]
        for flag in ("unit_inactive", "runtime_removed", "temporary_source_removed",
                     "helios_process_absent", "port_free"):
            self.assertIs(cleanup[flag], True)
        end = datetime.fromisoformat(cleanup["verified_utc"]).timestamp()
        times = [json.loads(row)["utc"] for row in STAGES.read_bytes().splitlines()]
        self.assertTrue(times[0] <= times[-1] <= end <= times[0]+3600)
