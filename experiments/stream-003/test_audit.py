"""Audit mixed transfers without sockets, including dishonest recomputed metadata."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from audit import verify, name, SHORT, LARGE
from drive import worker
from endpoint import Lane
from portable import encode

ROOT = Path(__file__).resolve().parent/"evidence"


class Recovery(unittest.TestCase):
    def test_worker_grant_boundaries(self):
        grants = extensions = 0
        for args in SHORT+LARGE:
            log = json.loads((ROOT/name(*args)/"control.json").read_bytes())
            prev = [0, 0]
            for entry in log["renewals"]:
                i = entry["index"]
                before, after = prev[i], entry["start_us"]+4_500_000
                lane = Lane.__new__(Lane)
                lane.until = before
                lane.grant(after, entry["end_us"])
                self.assertEqual(lane.until, after)
                if before:
                    extensions += 1
                    lane.until = before
                    lane.grant(after, before-1)
                    for arrival in (before, before+1):
                        lane.until = before
                        with self.assertRaises(ValueError):
                            lane.grant(after, arrival)
                        self.assertEqual(lane.until, before)
                grants += 1
                prev[i] = after
        self.assertEqual((grants, extensions), (107, 83))

    def test_matrix(self):
        counts = [294, 301, 306, 310, 318, 319, 326, 325, 277, 276, 262, 227]
        with patch("socket.socket", side_effect=AssertionError):
            for args, count in zip(SHORT+LARGE, counts, strict=True):
                with self.subTest(case=name(*args)):
                    report = verify(ROOT/name(*args), *args)
                    self.assertEqual(report["samples"], count)
                    self.assertEqual(report["direct_bytes"], 40961 if args in SHORT else 33280)
                    if args in SHORT:
                        self.assertEqual(report["bulk_frames"], count)
                    else:
                        self.assertEqual(report["bulk_frames"], 6152401 if args[0] == 1 else 6152366)
                    if args[2] == "final":
                        self.assertEqual(report["frontier"], args[1])
                        self.assertGreaterEqual(report["wait_us"], 5_000_000)

    def test_kit_inputs(self):
        self.assertEqual(encode(), (ROOT/"inputs.json").read_bytes())

    def test_injection_is_private_to_relay(self):
        for mode in ("prefix1", "prefix4", "prefix7", "ack", "final"):
            for n in (1, 2, 4, 7, 42):
                config = {}
                cmd = worker(n, config, mode)
                self.assertEqual(config, {1: {"Profile": "STREAM-003"}, 7: {"Fault": mode}}.get(n, {}))
                self.assertEqual(cmd[-1].endswith("endpoint.py"), n == 2)
                self.assertNotIn(mode, cmd)
                legacy = {}
                self.assertEqual(worker(n, legacy, ""), ["/opt/stream/worker"])
                self.assertEqual(legacy, {})

    @contextmanager
    def edited(self, args, change):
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
            yield case

    def reject(self, mode, change, reason):
        args = 1, 40961, mode
        with self.edited(args, change) as case, self.assertRaisesRegex(ValueError, reason):
            verify(case, *args)

    def test_recovery_ack_deadlines(self):
        # The large traces leave room to delay ACK processing without moving
        # any later retained batch. The final ACK also gates worker shutdown.
        for args in LARGE:
            source, _, mode = args
            limit = 7_000_000 if mode == "final" else 2_000_000
            for elapsed in (limit-1, limit):
                def delayed(d):
                    sender = d[f"node-{source}"]
                    event = sender["events"]
                    event["recovered"] = event["attempt"] + elapsed
                    if mode == "final":
                        sender["end_us"] = event["recovered"] + 1
                        d["run"]["done_us"] = sender["end_us"] + 1

                with self.subTest(mode=mode, elapsed=elapsed), self.edited(args, delayed) as case:
                    if elapsed == limit:
                        with self.assertRaisesRegex(ValueError, "recovery deadline"):
                            verify(case, *args)
                    else:
                        self.assertEqual(verify(case, *args)["receipt_us"], elapsed)

    def test_false_prefix(self):
        self.reject("prefix7", lambda d: d["node-2"]["events"].update(frontier=20480), "inconsistent prefix")

    def test_silent_double_write(self):
        self.reject("ack", lambda d: d["node-2"].update(duplicates=0), "worker result")

    def test_final_ack_has_its_own_timer(self):
        def early(d):
            e = d["node-1"]["events"]
            e["retry"] = e["attempt"]+4_999_999
        self.reject("final", early, "recovery deadline")

    def test_incomplete_prefix_trace(self):
        self.reject("prefix4", lambda d: d["node-2"]["samples"].pop(16), "header")

    def test_false_role(self):
        self.reject("ack", lambda d: d["run"].update(python=1), "completion")

    def test_false_hold_after_shutdown(self):
        def late(d):
            d["node-7"]["events"]["held"] = d["run"]["killed_us"]+1
        self.reject("prefix1", late, "event order")

    def test_missing_last_ack_from_relay(self):
        self.reject("final", lambda d: d["node-7"]["samples"].pop(), "missing ingress")

    def test_conflicting_link_digest(self):
        self.reject("ack", lambda d: d["node-1"]["ports"][0].update(tx_sha256="ab"*32),
                    "directed link mismatch")


if __name__ == "__main__":
    unittest.main()
