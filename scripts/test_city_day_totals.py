"""Arithmetic checks for the public CITY summary. No experiment files required."""
import json
from pathlib import Path
import unittest


DATA = Path(__file__).resolve().parents[1] / "data" / "city-005-011.json"


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate public field")
    return result


class CityTotals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = DATA.read_text(encoding="utf-8")
        cls.report = json.loads(cls.raw, object_pairs_hook=unique)
        cls.city = cls.report["experiments"]

    def test_public_scope(self):
        self.assertEqual(self.report["date"], "2027-01-02")
        self.assertEqual(set(self.city), {f"CITY-{i:03d}" for i in range(5, 12)})
        self.assertNotRegex(self.raw, r"(?i)@|://|/users/|/private/|[0-9a-f]{24,}|[a-z0-9-]+\.ix\b")
        for entry in self.city.values():
            for field in ("title", "kind", "conditions", "limits"):
                self.assertTrue(entry[field].strip())

    def test_route_comparison(self):
        trial = self.city["CITY-005"]
        series = trial["per_series"]
        self.assertEqual(series["visits"], sum(series[k] for k in ("pages", "absent", "stale_rejections")))
        self.assertEqual(trial["visits"], series["visits"] * trial["series"])
        self.assertEqual(trial["vm_boots"], 48 * trial["series"])
        self.assertEqual(trial["series"], sum(x["series"] for x in trial["modes"].values()))
        self.assertEqual(trial["previous_owner_requests"], 0)
        for key, discoveries in (("full", 7), ("selective", 2)):
            mode = trial["modes"][key]
            values = mode["per_series"]
            # Each of 22 endpoints advertises to two routers. Each router
            # carries 21 other destinations back to each endpoint.
            self.assertEqual(values["route_frames"], discoveries * 22 * 2 * 22)
            handshakes = discoveries * (22 + 44 + 44)
            self.assertEqual(values["ingress_frames"], values["route_frames"] + handshakes + 19 + 4*756)
            interval = mode["change_to_first_page_ms"]
            self.assertEqual(interval["samples"], 5 * mode["series"])
            self.assertLessEqual(interval["min"], interval["median"])
            self.assertLessEqual(interval["median"], interval["max"])
        full, selective = (trial["modes"][m]["per_series"] for m in ("full", "selective"))
        self.assertEqual(full["route_bytes"] * 2, selective["route_bytes"] * 7)
        self.assertEqual(full["ingress_bytes"] - selective["ingress_bytes"], 2799500)
        retry = trial["in_memory"]["lost_receipts"]
        self.assertEqual(retry["cases"], retry["issued_prices"])
        self.assertEqual(retry["issued_prices"], retry["prices_received_once"])

    def test_retry_accounting(self):
        for key, per_run in (("CITY-006", 1), ("CITY-008", 4)):
            with self.subTest(key=key):
                trial = self.city[key]
                totals = trial["totals"]
                self.assertEqual(trial["vm_boots"], trial["runs"] * 12)
                self.assertEqual(totals["requests"], trial["runs"] * per_run)
                self.assertEqual(totals["requests"], totals["signed_prices"])
                for field in ("requests", "acknowledged", "duplicate_deliveries"):
                    self.assertEqual(totals[field], sum(row[field] for row in trial["cases"].values()))
                self.assertEqual(totals["lost_receipts"], totals["retries_sent"] + totals["sender_stops"])
                self.assertEqual(totals["retries_sent"], totals["relay_revocations"]
                                 + totals["missing_history"] + totals["duplicate_deliveries"])
                self.assertEqual(totals["acknowledged"], totals["requests"]
                                 - totals["lost_receipts"] + totals["duplicate_deliveries"])
        trial = self.city["CITY-008"]
        capture, totals = trial["capture"], trial["totals"]
        self.assertEqual(capture["packets"], 2*totals["requests"] + totals["retries_sent"]
                         + totals["duplicate_deliveries"])
        self.assertEqual(capture["packets"] + capture["forwarded"], capture["data_and_receipt_hops"])
        self.assertEqual(capture["signed_logs"], trial["vm_boots"])

    def test_reanalyses(self):
        for number, origin, roles, first in ((7, 6, 4, "first_confirmed"), (11, 8, 6, "first_receipt")):
            run = self.city[f"CITY-{number:03d}"]
            self.assertEqual(run["source"], f"CITY-{origin:03d}")
            self.assertEqual(run["new_network_runs"], 0)
            source = self.city[run["source"]]
            self.assertEqual(run["runs_reviewed"], source["runs"])
            self.assertEqual(run["files" if number == 7 else "signed_logs"], roles * source["runs"])
            outcomes = run["outcomes"]
            self.assertEqual(sum(outcomes.values()), source["totals"]["requests"])
            self.assertEqual(outcomes[first] + outcomes["duplicate_confirmed"], source["totals"]["acknowledged"])
        logs = self.city["CITY-007"]
        for field, attr in (("events", "signed_events"), ("bytes", "archive_bytes")):
            self.assertEqual(sum(x[field] for x in logs["by_role"].values()), logs[attr])
        capture = self.city["CITY-006"]["capture_including_controls"]
        self.assertEqual(logs["main_hops"] + 2*logs["unattributed_other_forwards"],
                         capture["data_hops"] + capture["receipt_hops"])
        replay = self.city["CITY-011"]
        totals = replay["totals"]
        for field in ("requests", "acknowledged", "signed_prices", "lost_receipts"):
            self.assertEqual(totals[field], self.city["CITY-008"]["totals"][field])
        self.assertEqual(totals["data_and_receipt_hops"], self.city["CITY-008"]["capture"]["data_and_receipt_hops"])
        self.assertEqual(totals["requests"], totals["acknowledged"] + totals["unacknowledged"])
        self.assertEqual(sum(replay["first_choices"]), totals["requests"])
        self.assertEqual(sum(replay["switches_by_direction"]), self.city["CITY-008"]["totals"]["retries_sent"])

    def test_light_client(self):
        trial = self.city["CITY-009"]
        stages, totals = trial["per_series"].values(), trial["totals"]
        copies = trial["series"]
        for field in ("pages", "absent", "stale_rejections", "pending_stops", "frames", "data", "receipts"):
            self.assertEqual(totals[field], copies * sum(s[field] for s in stages))
        sizes = [size for s in stages for size in s["update_frame_bytes"]]
        self.assertEqual(totals["update_frame_bytes"], copies * sum(sizes))
        self.assertEqual(totals["update_frames"], copies * len(sizes))
        self.assertEqual(totals["pending_stops"], totals["update_frames"] * 14)
        baseline = self.city["CITY-005"]["modes"]["selective"]["per_series"]
        for suffix, extra in (("frames", "update_frames"), ("bytes", "update_frame_bytes")):
            self.assertEqual(totals["frames" if suffix == "frames" else "ingress_bytes"],
                             copies * baseline["ingress_"+suffix] + totals[extra])
        storage = trial["storage_bytes"]
        self.assertEqual(storage["state_payload"], storage["checkpoint"] + storage["name_root"])
        self.assertEqual(storage["state_payload"], 112)

    def test_browser(self):
        trial = self.city["CITY-010"]
        widths = trial["by_width_px"]
        self.assertEqual(set(widths), {"1280", "390"})
        for entry in widths.values():
            self.assertEqual(entry["visits"], entry["cleared"])
            self.assertEqual(entry["visits"], sum(entry[k] for k in
                             ("pages", "absent", "stale_rejections", "pending_stops")))
            self.assertEqual(entry["data"], entry["receipts"])
            self.assertEqual(entry["receipts"], 4*entry["pages"] + 2*(entry["absent"] + entry["stale_rejections"]))
            for field in ("ip_or_arp_frames", "target_dns_events", "target_url_events", "target_socket_events"):
                self.assertEqual(entry[field], 0)
        for field, total in trial["totals"].items():
            self.assertEqual(total, sum(entry[field] for entry in widths.values()))
        self.assertEqual(trial["totals"]["visits"], 560)
        self.assertEqual(trial["previous_owner_requests"], 0)


if __name__ == "__main__":
    unittest.main()
