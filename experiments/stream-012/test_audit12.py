"""Verify the coupled clocks and reject changes to the saved observations."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import audit12


EVIDENCE = Path(__file__).resolve().parent/"evidence"
PLANNED = {
    ("python", "prefix7"): (319, 398813), ("python", "final"): (276, 325142),
    ("python", "delayed"): (276, 325142), ("go", "prefix7"): (318, 397395),
    ("go", "final"): (277, 325312), ("go", "delayed"): (277, 325312),
}


class CoupledClocks(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError))

    def test_recorded_matrix(self):
        labels = set()
        counts = []
        for (sender, case), expected in PLANNED.items():
            with self.subTest(sender=sender, case=case):
                row = audit12.read(EVIDENCE, sender, case)
                record = json.loads((EVIDENCE/f"{sender}-{case}.json").read_bytes())
                labels.add(record["label"])
                self.assertEqual((row["sender"], row["case"]), (sender, case))
                counts.append((row["edges"], row["octets"]))
                self.assertEqual(counts[-1], expected)
                prefix = case == "prefix7"
                self.assertEqual(row["compared_bytes"], 8960 if prefix else 1)
                start, end = (1_000_000, 2_000_000) if prefix else (5_000_000, 7_000_000)
                self.assertTrue(start <= row["wait_us"] <= row["recovery_us"] < end)
                if prefix:
                    self.assertIsNone(row["retained_us"])
                elif case == "delayed":
                    self.assertTrue(6_000_000 < row["retained_us"] < 6_700_000)
                else:
                    self.assertTrue(0 < row["retained_us"] < 6_000_000)
        self.assertEqual(len(labels), 6)
        self.assertEqual(tuple(map(sum, zip(*counts))), (1_743, 2_097_116))

    def reject(self, case, mutate):
        row = json.loads((EVIDENCE/f"go-{case}.json").read_bytes())
        raw = (EVIDENCE/f"go-{case}.pcap").read_bytes()
        mutate(row)
        with self.assertRaises(ValueError):
            audit12.audit(row, raw)

    def test_profiles_and_integer_types(self):
        self.reject("final", lambda r: r.update(case="delayed"))
        self.reject("delayed", lambda r: r.update(case="final"))
        self.reject("prefix7", lambda r: r.update(fault="final"))
        self.reject("final", lambda r: r.update(compared_bytes=True))
        self.reject("final", lambda r: r["trace"].update(acks=6.0))
        self.reject("final", lambda r: r["outage"].update(side=True))
        self.reject("prefix7", lambda r: r["receiver"][0][2].update(lane=False))
        self.reject("prefix7", lambda r: r["receiver"][-1][2].update(done=1))
        self.reject("final", lambda r: r["receiver"][-2][2].update(partial=0))
        self.reject("final", lambda r: r["receiver"][-3][2].update(extra=0))

    def test_receiver_ack_and_prefix(self):
        def wrong_ack(row):
            acks = [p for _, _, p in row["receiver"] if p.get("ack")]
            acks[-1]["ack"] = acks[-2]["ack"]

        def first_repeat(row):
            return next(p for _, _, p in row["receiver"] if p.get("matches"))

        self.reject("final", wrong_ack)
        self.reject("prefix7", lambda r: first_repeat(r).update(f=21760))
        self.reject("prefix7", lambda r: first_repeat(r).update(p=29440))
        self.reject("prefix7", lambda r: first_repeat(r).update(matches=0))
        self.reject("prefix7", lambda r: r["receiver"].pop(22))
        self.reject("delayed", lambda r: r["receiver"][-3][2].update(ack=""))
        self.reject("delayed", lambda r: r["receiver"].append([None, r["exit_us"], {"done": True}]))

    def test_observer_order(self):
        def early_handoff(row):
            sealed = next(t for _, t, p in row["receiver"] if p.get("op") == "sealed")
            row["receiver"][-3][0] = sealed+6_200_000-1

        def grant_shift(row):
            grant = next(e for e in row["receiver"] if e[2].get("op") == "granted")
            grant[0] += 1

        def early_input(row):
            row["receiver"][0][0] = 0

        def late_exit(row):
            raw = (EVIDENCE/"go-final.pcap").read_bytes()
            _, _, following, _ = list(audit12.deliveries(raw))[-1]
            row["exit_us"] = following+1

        self.reject("delayed", early_handoff)
        self.reject("final", late_exit)
        self.reject("final", grant_shift)
        self.reject("prefix7", early_input)
        self.reject("prefix7", lambda r: r.update(exit_us=r["receiver"][-1][1]-1))

    def test_clock_and_grant(self):
        def change(row, op, **mutation):
            next(p for _, _, p in row["receiver"] if p.get("op") == op).update(mutation)

        self.reject("final", lambda r: change(r, "granted", until=6_700_001))
        self.reject("delayed", lambda r: change(r, "sealed", limit=7_500_000))
        self.reject("prefix7", lambda r: r["receiver"][0][2].update(at=r["receiver"][0][1]+1))
        self.reject("prefix7", lambda r: change(r, "closed", at=4_000_000))
        self.reject("final", lambda r: r["timing"]["events"][-1].update(at=6_700_000))

    def test_rehashed_changed_capture(self):
        raw = bytearray((EVIDENCE/"python-delayed.pcap").read_bytes())
        raw[-1] ^= 1
        row = json.loads((EVIDENCE/"python-delayed.json").read_bytes())
        row["trace"]["pcap_sha256"] = sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            audit12.audit(row, bytes(raw))

    def test_file_bounds_and_duplicate_keys(self):
        with TemporaryDirectory() as work:
            folder = Path(work)
            path = folder/"go-final.json"
            capture = folder/"go-final.pcap"
            capture.write_bytes(b"")
            path.write_bytes(b'{"sender":"go","case":"final","timing":{"at":0,"at":1}}')
            with self.assertRaisesRegex(ValueError, "duplicate key"):
                audit12.read(folder, "go", "final")
            path.write_bytes(b" "*131073)
            with self.assertRaisesRegex(ValueError, "oversized"):
                audit12.read(folder, "go", "final")
            path.write_bytes(b'{"sender":"go","case":"final"}')
            capture.write_bytes(bytes(500000))
            with self.assertRaisesRegex(ValueError, "oversized"):
                audit12.read(folder, "go", "final")
