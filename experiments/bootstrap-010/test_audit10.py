"""Adapt earlier signed public bytes to test the verifier, not the clock."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from audit10 import audit

OLD = Path(__file__).resolve().parent.parent/"bootstrap-009"/"evidence"


def fixture(source, relay):
    # The control times and repair events below are artificial. The public
    # packets, votes and policies are the unchanged BOOTSTRAP-009 records.
    row = json.loads((OLD/f"paths-{source}.json").read_bytes())["changes"][str(relay)]
    last = row.pop("update")
    row.pop("readdressed")
    row.update(release_ms=4499, after_ms=4750, updates=[
        dict(ms=4000, frame=last, outcome="INSTALLED"),
        dict(ms=4750, frame=last, outcome="INSTALLED"),
        dict(ms=4750, frame=row["initial_update"], outcome="rollback")])
    root = OLD/"registry"
    mask = 14 if source == 1 else 7
    path = root/f"{source}-{mask}"
    return ((path/"local.bin").read_bytes(), (path/"boot.pcap").read_bytes(),
            (root/f"{source}-first.bin").read_bytes()), row


def damage(encoded):
    raw = bytearray.fromhex(encoded)
    raw[-1] ^= 1
    return raw.hex()


class PublicPath(unittest.TestCase):
    def test_both_policies_and_relays(self):
        for direction in (1, 2):
            for relay in (3, 4):
                args, row = fixture(direction, relay)
                self.assertEqual(audit(*args, row)["sink_frames"], 1)
                row["updates"][0]["frame"] = row["updates"][0]["frame"][:-2]
                row["updates"][0]["outcome"] = "support length"
                row["release"] = "UNAVAILABLE"
                self.assertEqual(audit(*args, row)["sink_frames"], 1)
                row["updates"][0]["frame"] = row["updates"][0]["frame"][:-2]
                with self.assertRaises(ValueError):
                    audit(*args, row)

    def test_envelopes_and_repair_order(self):
        args, row = fixture(2, 4)
        for i in range(3):
            copy = deepcopy(row)
            copy["updates"][i]["frame"] = damage(copy["updates"][i]["frame"])
            with self.subTest(i=i), self.assertRaises(ValueError):
                audit(*args, copy)
        row["updates"].reverse()
        with self.assertRaises(ValueError):
            audit(*args, row)

    def test_reject_bad_bytes_and_claims(self):
        args, row = fixture(1, 3)
        for name in ("initial_update", "stream_id", "ingress", "queued", "fresh_ingress",
                     "fresh_id", "reverse_ingress", "reverse_id"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit(*args, dict(row, **{name: damage(row[name])}))
        for name, value in (("after_ms", 4750.0), ("release_ms", 4499.0), ("source", True),
                            ("outputs", [row["queued"]]), ("delivered_bytes", 8),
                            ("receipt", "RECEIPT"), ("fresh", "EXPIRED"), ("reverse", None)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                audit(*args, dict(row, **{name: value}))

    def test_receipt_then_foreign_session(self):
        args, row = fixture(1, 3)
        sent = json.loads((OLD/"paths-1.json").read_bytes())["controls"]["3"]
        # A valid receipt and valid later frames from the same network do
        # not constitute a single session. The later frame must be rechecked.
        row["updates"].pop(0)
        sent["outputs"].extend(row["outputs"])
        row.update(sent)
        with self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
            audit(*args, row)
