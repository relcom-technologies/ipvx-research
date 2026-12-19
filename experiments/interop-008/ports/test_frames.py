"""Observe every edge, including the last edge of each dropped record."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from check_frames import audit, check
from exercise import exchange, run, trial
from fixture import CASES, FILES, GRANT, PCAP
from support import PortTest


EVIDENCE = Path(__file__).resolve().parent/"evidence"


class Captures(unittest.TestCase):
    def test_strict_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = shutil.copytree(EVIDENCE, Path(tmp)/"copy")
            original = (dest/"results.json").read_text()
            for value in ("true", "1.0", '9, "compared_bytes": 1', '1, "extra": 7'):
                modified = original.replace('"compared_bytes": 1,', f'"compared_bytes": {value},', 1)
                self.assertNotEqual(original, modified)
                (dest/"results.json").write_text(modified)
                with self.assertRaises(ValueError):
                    check(dest)

    def test_published_traces(self):
        self.assertEqual(check(EVIDENCE), 1204)
        rows = json.loads((EVIDENCE/"results.json").read_bytes())
        self.assertEqual(sum(r["trace"]["octets"] for r in rows), 1_457_778)
        self.assertEqual({r["file_sha256"] for r in rows}, {x[1] for x in FILES.values()})

    def test_truncation_order_link_and_schedule(self):
        row = json.loads((EVIDENCE/"results.json").read_bytes())[0]
        label = bytes.fromhex(row["label"])
        raw = (EVIDENCE/"python-prefix7.pcap").read_bytes()
        first = len(PCAP)
        second = first+16+1418
        third = second+16+1418
        for offset in (0, first+4, first+8, first+16+19, second+16+70, third-1, len(raw)-1):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                changed = bytearray(raw)
                changed[offset] ^= 1
                audit(bytes(changed), "python", "prefix7", label)
        for bad in [raw[:-1], raw+b"x", raw[:second]+raw[first:second]+raw[third:],
                    raw[:first]+raw[second:third]+raw[first:second]+raw[third:]]:
            with self.assertRaises(ValueError):
                audit(bad, "python", "prefix7", label)
        for sender, fault, ident in [("go", "prefix7", label), ("python", "final", label),
                                     ("python", "prefix7", bytes(16))]:
            with self.assertRaises(ValueError):
                audit(raw, sender, fault, ident)


class Replay(PortTest):
    def test_fresh_mixed_exchange(self):
        saved = json.loads((EVIDENCE/"results.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            for (sender, fault), old in zip(CASES, saved, strict=True):
                with self.subTest(sender=sender, fault=fault):
                    new = trial(self.tools, sender, fault, Path(tmp))
                    self.assertNotEqual(new.pop("label"), old.pop("label"))
                    self.assertNotEqual(new["trace"].pop("pcap_sha256"),
                                        old["trace"].pop("pcap_sha256"))
                    self.assertEqual(new, old)

    def test_interruption_retains_first_capture_and_failed_prefix(self):
        def interrupt(pair, sender, fault):
            self.assertNotEqual(pair.tx_dir, pair.rx_dir)
            if fault == "prefix7":
                return exchange(pair, sender, fault)
            pair.send(0, 1000)
            raise RuntimeError("interrupted")

        with tempfile.TemporaryDirectory() as tmp, patch("exercise.build", return_value=self.tools), \
                patch("exercise.exchange", side_effect=interrupt):
            dest = Path(tmp)/"interrupted"
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                run(dest)
            log = [json.loads(row) for row in (dest/"attempts.jsonl").read_text().splitlines()]
            self.assertEqual([(r["sender"], r["fault"]) for r in log], CASES[:2])
            raw = (dest/"python-prefix7.pcap").read_bytes()
            self.assertEqual(audit(raw, "python", "prefix7", bytes.fromhex(log[0]["label"]))["edges"], 322)
            self.assertGreater((dest/"python-final.partial").stat().st_size, len(PCAP))
            self.assertFalse((dest/"results.json").exists())

    def test_relay_failure_stops_only_its_lane(self):
        for sender in FILES:
            with self.subTest(sender=sender), self.pair(sender) as pair:
                batch = pair.tx.request(op="send", now=1000)
                data = bytes.fromhex(batch["frames"][0])
                # Failed validation closes the lane even before the next valid input.
                bad = data[:-1] + bytes([data[-1] ^ 1])
                with self.assertRaisesRegex(ValueError, "transit stopped"):
                    pair.transit.route(0, 0, 1000, bad)
                with self.assertRaisesRegex(ValueError, "closed lane"):
                    pair.transit.route(0, 0, 1001, data)
                self.assertEqual(pair.tx.request(op="timeout", now=1_001_000), {"lane": 1})
                frames = pair.send(1, 1_001_000)
                answer = pair.deliver(1, 1_001_000, frames)
                ack = pair.route(1, 1, 1_001_001, answer["ack"])
                self.assertEqual(pair.tx.request(op="ack", now=1_001_001, lane=1, frame=ack),
                                 {"end": 10240, "digest": ""})

    def test_relay_does_not_restore_lapsed_permission(self):
        with self.pair("python") as pair:
            with self.assertRaisesRegex(ValueError, "transit stopped"):
                pair.transit.renew(1, GRANT, 6_000_000)
            with self.assertRaisesRegex(ValueError, "closed lane"):
                pair.transit.renew(1, GRANT+1, 6_000_001)
