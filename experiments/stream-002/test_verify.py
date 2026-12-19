"""Audit recorded bulk trials offline and reject edits even after rehashing."""
from base64 import b64decode, b64encode
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from verify import verify

EVIDENCE = Path(__file__).resolve().parent / "evidence"


class StreamReplay(unittest.TestCase):
    def test_complete_pilots(self):
        for source, name, frames, octets, duration, recovery in (
            (1, "a-40961", 290, 357691, 1006321, 1003271),
            (2, "b-40961", 298, 369035, 1008670, 1006063),
        ):
            with self.subTest(case=name), patch("socket.socket", side_effect=AssertionError):
                r = verify(EVIDENCE/name, source, 40961)
                self.assertEqual((r["control_frames"], r["bulk_frames"], r["samples"]),
                                 (348, frames, frames))
                self.assertEqual((r["bulk_octets"], r["transfer_us"], r["receipt_us"]),
                                 (octets, duration, recovery))

    def test_gigabyte_boundary_samples(self):
        # Eight extra DATA frames traverse three or four hops before the hold.
        for source, name, frames, octets, samples in (
            (1, "a-1000000000", 6152373, 7849058418, 234),
            (2, "b-1000000000", 6152381, 7849069762, 242),
        ):
            with self.subTest(case=name), patch("socket.socket", side_effect=AssertionError):
                r = verify(EVIDENCE/name, source, 1_000_000_000)
                self.assertEqual((r["bulk_frames"], r["bulk_octets"], r["samples"]),
                                 (frames, octets, samples))
                self.assertGreater(r["control_frames"], 348)
                self.assertTrue(1_000_000 <= r["receipt_us"] < 2_000_000)

    @contextmanager
    def edited(self, edit, total=40961):
        folder = EVIDENCE/f"a-{total}"
        files = {f.stem: json.loads(f.read_bytes()) for f in folder.glob("*.json")}
        files["pcap"] = bytearray((folder/"control.pcap").read_bytes())
        edit(files)
        report = files.pop("report")
        with tempfile.TemporaryDirectory() as work:
            target = Path(work)
            (target/"control.pcap").write_bytes(files.pop("pcap"))
            for key, value in files.items():
                (target/(key+".json")).write_bytes(json.dumps(value).encode())
            # Recompute outer checksums so replay evaluates the edited observations.
            report["files"] = {p.name: sha256(p.read_bytes()).hexdigest() for p in target.iterdir()}
            (target/"report.json").write_bytes(json.dumps(report).encode())
            yield target

    def rejected(self, edit):
        with self.edited(edit) as target, self.assertRaises(ValueError):
            verify(target, 1, 40961)

    def test_recovery_ack_deadline(self):
        # In the large trace the next retained batch is well after recovery.
        total = 1_000_000_000
        for elapsed in (1_999_999, 2_000_000):
            def delayed(d):
                event = d["node-1"]["events"]
                event["recovered"] = event["attempt"] + elapsed

            with self.subTest(elapsed=elapsed), self.edited(delayed, total) as target:
                if elapsed == 2_000_000:
                    with self.assertRaisesRegex(ValueError, "fault timing"):
                        verify(target, 1, total)
                else:
                    self.assertEqual(verify(target, 1, total)["receipt_us"], elapsed)

    def test_changed_signed_renewal(self):
        def flip(d):
            d["pcap"][-1] ^= 1
        self.rejected(flip)

    def test_overlapping_refresh_exchanges(self):
        def overlap(d):
            first, second = d["control"]["renewals"]
            first["end_us"] = second["start_us"] + 1
        self.rejected(overlap)

    def test_grant_expired_at_finish(self):
        def late(d):
            limit = d["control"]["renewals"][-1]["start_us"] + 4_500_000
            d["node-1"]["end_us"] = limit
            d["run"]["done_us"] = limit + 1
            d["report"]["elapsed_us"] = limit + 2
        self.rejected(late)

    def test_retry_just_before_timeout(self):
        def premature(d):
            e = d["node-1"]["events"]
            e["retry"] = e["attempt"] + 999_999
        self.rejected(premature)

    def test_fault_before_ingress_completed(self):
        self.rejected(lambda d: d["run"].update(killed_us=d["node-7"]["events"]["hold"]))

    def test_missing_held_chunk(self):
        self.rejected(lambda d: d["node-7"]["samples"].pop())

    def test_damaged_final_acknowledgement(self):
        def flip(d):
            sample = d["node-1"]["samples"][-1]
            raw = bytearray(b64decode(sample["raw"]))
            raw[-1] ^= 1
            sample["raw"] = b64encode(raw).decode("ascii")
        self.rejected(flip)

    def test_matching_but_incorrect_link_digests(self):
        def replace(d):
            for a, b, field in ((1, 3, "tx_sha256"), (3, 1, "rx_sha256")):
                port = next(p for p in d[f"node-{a}"]["ports"] if p["peer"] == b)
                port[field] = sha256(b"wrong frames").hexdigest()
        self.rejected(replace)

    def test_kernel_octets_and_drops(self):
        def extra(d):
            # Preserve pair agreement while diverging from the wire lengths.
            d["report"]["links"]["r1p3"][1] += 1
            d["report"]["links"]["r3p1"][3] += 1
        self.rejected(extra)
        self.rejected(lambda d: d["report"]["links"]["r1p3"].__setitem__(4, 1))

    def test_receiver_and_second_read(self):
        self.rejected(lambda d: d["node-2"].update(duplicates=1))
        self.rejected(lambda d: d["run"].update(reopened=sha256(b"wrong file").hexdigest()))


if __name__ == "__main__":
    unittest.main()
