"""Recheck both loss positions and reject edited captures and event histories."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from verify_silent import HERE, inputs, trials, verify


class SilentReplay(unittest.TestCase):
    def test_published_trials(self):
        rows = [(337, 248108, 1006286, 1018231, 1032158),
                (338, 249622, 1003962, 1015785, 1032428),
                (345, 259940, 1006257, 1017144, 1031385),
                (344, 258496, 1003606, 1015825, 1029127)]
        for (case, source, mode), want in zip(trials(), rows, strict=True):
            with self.subTest(case=case.name), patch("socket.socket", side_effect=AssertionError):
                r = verify(case, source, mode)
                self.assertEqual(tuple(r[k] for k in ("frames", "octets", "wait_us", "retry_us",
                                                       "confirmed_us")), want)
                self.assertEqual((r["deliveries"], r["receipts"], r["duplicates"]),
                                 (3, 3, int(mode == "receipt")))

    def test_portable_inputs(self):
        raw = (HERE/"evidence/inputs.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "82a808f2a7e89ad088ffc7285d4c3992f79ac9aa0f3be885e5e9fe182df61a46")
        self.assertEqual(raw, (json.dumps(inputs(), indent=2, sort_keys=True)+"\n").encode())
        for trial in json.loads(raw)["trials"]:
            self.assertNotIn("disposition", trial)
            self.assertEqual(len(trial["receiver"]), len(trial["observed_us"]))

    def rejected(self, mode, mutation):
        folder = HERE/"evidence"/("a-"+mode)
        d = json.loads((folder/"decisions.json").read_bytes())
        raw = bytearray((folder/"transfer.pcap").read_bytes())
        report = json.loads((folder/"report.json").read_bytes())
        mutation(d, raw, report)
        # Recompute file checksums so only structural or semantic checks
        # can detect these changes.
        encoded = json.dumps(d).encode()
        report.update(sha256=sha256(raw).hexdigest(), decisions_sha256=sha256(encoded).hexdigest())
        with tempfile.TemporaryDirectory() as work:
            target = Path(work)
            (target/"transfer.pcap").write_bytes(raw)
            (target/"decisions.json").write_bytes(encoded)
            (target/"report.json").write_text(json.dumps(report))
            with self.assertRaises(ValueError):
                verify(target, 1, mode)

    def test_premature_or_late_recovery(self):
        for mutate in (lambda d, p, r: d.update(timeout_us=d["sent_us"]+999_999),
                       lambda d, p, r: d.update(retry_us=d["timeout_us"]-1),
                       lambda d, p, r: d["packets"][-3].update(end_us=d["sent_us"]+2_000_001),
                       lambda d, p, r: d.update(kill_confirmed_us=d["sent_us"])):
            self.rejected("receipt", mutate)

    def test_false_progress(self):
        for mode, index, wrong in (("data", 2, "NEW"), ("data", 3, "DUPLICATE"),
                                   ("receipt", 3, "RECEIPT"), ("receipt", 4, "NEW")):
            self.rejected(mode, lambda d, p, r: d["packets"][index].update(disposition=wrong))
        self.rejected("data", lambda d, p, r: d.update(ordinary=d["packets"][-4]["path"]))

    def test_fault_location_and_carrier(self):
        self.rejected("data", lambda d, p, r: d.update(killed=13))
        self.rejected("data", lambda d, p, r: r.update(cut=["r7p13"]))
        self.rejected("receipt", lambda d, p, r: r["link_deltas"]["r7p13"].__setitem__(4, 1))

    def test_corrupted_last_hop_before_loss(self):
        def damage(d, raw, report):
            # The last observed hop of the lost A to B DATA is 4 -> 7.
            end = 24+sum(16+size for _, _, size in d["frames"][:309])
            raw[end-1] ^= 1
        self.rejected("data", damage)

    def test_truncated_or_appended_capture(self):
        self.rejected("receipt", lambda d, p, r: p.pop())
        self.rejected("data", lambda d, p, r: p.append(0))


if __name__ == "__main__":
    unittest.main()
