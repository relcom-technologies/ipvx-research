"""Cross-check the public R20–R22 arithmetic and localized navigation only."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
RESULTS = json.loads((ROOT / "data/linux-relay.json").read_text())
REPORTS = [(ROOT / "docs" / name).read_text()
           for name in ("linux-relay.md", "linux-relay-ru.md")]


class LinuxRelay(unittest.TestCase):
    def test_field_trial(self):
        scope, run = RESULTS["scope"], RESULTS["R20"]
        self.assertEqual((scope["operators"], scope["external_partners"]), (1, 0))
        self.assertFalse(scope["net_003_complete"] or scope["public_blockchain"])
        self.assertEqual((run["runs"], run["computers"], run["physical_links"]), (1, 2, 1))
        self.assertFalse(run["raw_captures_paired"])
        self.assertTrue(run["verified_before_hello_on_R_B"])
        self.assertEqual(run["proof_bytes"], 1783)
        count = 2 * run["data_packets_per_direction"]
        self.assertEqual(count, run["verified_receipts"])
        self.assertEqual(count * run["payload_bytes_per_data"], run["total_payload_bytes"])
        self.assertEqual(run["total_payload_bytes"], 2272)
        cable = run["mac_1_cable_capture_after_diagnostics"]
        self.assertEqual([cable[k] for k in ("ipv4", "ipv6", "arp")], [0, 0, 0])
        self.assertEqual(cable["total"], 40)
        self.assertEqual(sum(v for k, v in cable.items() if k != "total"), cable["total"])

    def test_lab_runs(self):
        r21, r22, lab = (RESULTS[k] for k in ("R21", "R22", "R21_and_R22"))
        self.assertEqual(lab["H3_withdrawals_in_mode_W"], ["A to B", "B to A"])
        self.assertFalse(lab["revocation_propagation_time_measured"])
        keys = ("blocks", "deliveries", "verified_receipts", "requests_stopped",
                "replies_stopped_after_H3", "matched_link_transmissions")
        outcomes = {"L": (2, 4, 4, 0, 0, 48), "D": (2, 0, 0, 2, 0, 32),
                    "W": (3, 2, 2, 0, 2, 51)}
        self.assertEqual(lab["per_run"].keys(), outcomes.keys())
        for mode, expected in outcomes.items():
            row = lab["per_run"][mode]
            self.assertEqual(tuple(row[k] for k in keys), expected)
            self.assertEqual(row["bcp"] + row["registry"] + row["coordination"], expected[-1])
            for report in REPORTS:
                self.assertIn(f"| {mode} | " + " | ".join(map(str, expected)) + " |", report)
        builds = r22["builds"]
        self.assertEqual(set(builds), {"arm64", "amd64"})
        self.assertEqual(r22["linux_kernel_arch"], "arm64")
        self.assertEqual(builds["amd64"]["execution"], "compatibility on ARM64")
        self.assertEqual((r22["linux_kernels"], r22["network_namespaces"], r22["veth_pairs"]), (1, 3, 2))
        self.assertEqual((r21["physical_links"], r22["physical_links"]), (0, 0))
        self.assertEqual(r22["capture_points_per_run"], 4)
        self.assertEqual((r22["ip_frames_on_test_links"], r22["capture_drops"], r22["port_errors"]), (0, 0, 0))
        self.assertEqual(len(r22["excluded_preliminary_attempts"]), 2)
        self.assertEqual(r22["accepted_runs"], sum(b["runs"] for b in builds.values()))
        for group in (r21, *builds.values()):
            self.assertEqual(group["first_hello_per_mode"], ["A", "B"])
            self.assertEqual(group["runs"], 2 * len(outcomes))
        for key in ("deliveries", "verified_receipts", "matched_link_transmissions"):
            per_group = 2 * sum(row[key] for row in lab["per_run"].values())
            for group in (r21, *builds.values()):
                self.assertEqual(group[key], per_group)
            self.assertEqual(r22[key], sum(b[key] for b in builds.values()))

    def test_links_and_reports(self):
        for report in REPORTS:
            self.assertIn("../data/linux-relay.json", report)
            for record in ("HX-0794", "HX-0795", "HX-0796", "HX-0797", "NET-003"):
                self.assertIn(record, report)
            self.assertIn("A → B", report)
            self.assertIn("B → A", report)
        for suffix in ("", ".en", ".de", ".es"):
            def page(name):
                return (ROOT / f"{name}{suffix}.html").read_text()

            for name in ("index", "architecture", "developers", "history", "rfcs", "reproduce"):
                self.assertIn(f'href="experiments{suffix}.html#linux-relay"', page(name))
            trial = page("experiments")
            self.assertEqual(trial.count('id="linux-relay"'), 1)
            section = trial.split('id="linux-relay"', 1)[1].split("</section>", 1)[0]
            for stage in ("relay-r20", "relay-r21", "relay-r22"):
                self.assertEqual(section.count(f'id="{stage}"'), 1)
            for number in range(794, 798):
                self.assertIn(f'href="history{suffix}.html#series-{number}"', section)
                self.assertEqual(page("history").count(f'id="series-{number}"'), 1)
            self.assertIn('href="data/linux-relay.json"', section)
            self.assertIn(f'href="reproduce{suffix}.html#linux-relay-method"', section)
            for marker in ("NET-003", "524", "amd64", "ARM64", "40", "568"):
                self.assertIn(marker, section)
            if suffix:
                self.assertNotRegex(section, "[А-Яа-яЁё]")
