"""Exercise BOOTSTRAP-010 public records without a live trial or private keys."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from audit10 import audit
import verify10


HERE = Path(__file__).resolve().parent
ROOT = HERE/"evidence"


def deployment(source):
    registry = ROOT/"registry"
    folder = registry/("1-14" if source == 1 else "2-7")
    args = ((folder/"local.bin").read_bytes(), (folder/"boot.pcap").read_bytes(),
            (registry/f"{source}-first.bin").read_bytes())
    return args, json.loads((ROOT/f"paths-{source}.json").read_bytes())


def flip(encoded, offset=0):
    raw = bytearray.fromhex(encoded)
    raw[offset] ^= 1
    return raw.hex()


class RetainedTrials(unittest.TestCase):
    def test_both_signed_paths_and_receipts(self):
        expected = {"connected": (4499, 2, "STALE"), "unseen": (4499, 1, "SENT"),
                    "duplicate": (4499, 1, "SENT"), "boundary": (4500, 1, "EXPIRED"),
                    "late": (4501, 1, "EXPIRED"), "incomplete": (4499, 2, "UNAVAILABLE")}
        queued = set()
        for source in (1, 2):
            args, logs = deployment(source)
            for relay in (3, 4):
                cases = logs[str(relay)]
                self.assertEqual(cases.keys(), expected.keys())
                for case, (ms, height, code) in expected.items():
                    with self.subTest(source=source, relay=relay, case=case):
                        row = cases[case]
                        self.assertEqual((row["source"], row["relay"]), (source, relay))
                        frames = audit(*args, row)
                        queued.add(frames["queued_sha256"])
                        timing = verify10.check_time(case, args[0], row)
                        self.assertEqual(timing, dict(case=case, release_ms=ms,
                                                      height=height, release=code))
                        self.assertIs(frames["plaintext_verified"], False)
                        if code == "SENT":
                            self.assertEqual((row["delivered_bytes"], row["receipt"]), (8, "RECEIPT"))
                            self.assertEqual((frames["sink_frames"], frames["sink_octets"]), (3, 3159))
                        else:
                            self.assertEqual((row["delivered_bytes"], row["receipt"]), (0, None))
                            self.assertEqual((frames["sink_frames"], frames["sink_octets"]), (1, 1025))
        self.assertEqual(len(queued), 24)

    def test_receipt_must_belong_to_same_session(self):
        args, logs = deployment(1)
        row, other = (logs["3"][name] for name in ("unseen", "duplicate"))
        for key in ("setup", "receipt_ingress", "fresh_ingress", "reverse_ingress", "outputs"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit(*args, dict(row, **{key: other[key]}))
        for index in (1, 2):
            changed = deepcopy(row)
            changed["outputs"][index] = flip(changed["outputs"][index], -1)
            with self.subTest(output=index), self.assertRaises(ValueError):
                audit(*args, changed)
        for key, value in (("receipt_ingress", flip(row["receipt_ingress"], -1)),
                           ("receipt", None), ("fresh_id", row["stream_id"]),
                           ("reverse_id", row["fresh_id"]), ("delivered_bytes", 0)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit(*args, dict(row, **{key: value}))

    def test_changed_roles_and_first_update_byte(self):
        args, logs = deployment(2)
        row = logs["4"]["unseen"]
        # Role octets in HELLO, CHALLENGE and CONFIRM respectively.
        for index, offset in ((0, -66), (1, -108), (2, -107)):
            changed = deepcopy(row)
            changed["setup"][index] = flip(row["setup"][index], offset)
            with self.subTest(index=index), self.assertRaises(ValueError):
                audit(*args, changed)
        for case in ("connected", "incomplete", "duplicate"):
            row = logs["4"][case]
            with self.subTest(case=case, event="initial"), self.assertRaises(ValueError):
                audit(*args, dict(row, initial_update=flip(row["initial_update"])))
            for index, event in enumerate(row["updates"]):
                changed = deepcopy(row)
                changed["updates"][index]["frame"] = flip(event["frame"])
                with self.subTest(case=case, event=index), self.assertRaises(ValueError):
                    audit(*args, changed)

    def test_schedule_and_outcome_inconsistencies(self):
        args, logs = deployment(2)
        for case, row in logs["3"].items():
            for field, value in (("release_ms", row["release_ms"]+1),
                                 ("release", "STALE" if row["release"] == "SENT" else "SENT")):
                with self.subTest(case=case, field=field), self.assertRaises(ValueError):
                    verify10.check_time(case, args[0], dict(row, **{field: value}))
            if len(row["updates"]) > 2:
                changed = deepcopy(row)
                changed["updates"][0]["ms"] += 1
                with self.subTest(case=case), self.assertRaises(ValueError):
                    verify10.check_time(case, args[0], changed)
            for index in (-2, -1):
                changed = deepcopy(row)
                changed["updates"][index]["outcome"] = "unexpected"
                with self.subTest(case=case, event=index), self.assertRaises(ValueError):
                    verify10.check_time(case, args[0], changed)
        with self.assertRaises(ValueError):
            verify10.check_time("unseen", args[0], logs["3"]["duplicate"])

    def test_valid_individual_paths_cannot_be_counted_twice(self):
        args, logs = deployment(1)
        cases = logs["3"]
        # The duplicate H1 does not alter the signed state. A repeated
        # complete session therefore passes both individual checks.
        cases["duplicate"] = dict(cases["unseen"], updates=cases["duplicate"]["updates"])
        audit(*args, cases["duplicate"])
        verify10.check_time("duplicate", args[0], cases["duplicate"])
        # Only the previous Go/Python registry comparison is stubbed.
        # The untouched registry files still have to match its digests.
        registry = json.loads((HERE/"review.json").read_bytes())["registry"]
        with tempfile.TemporaryDirectory() as name, patch.object(
                verify10.verify8, "review", return_value=registry):
            root = Path(name)/"copy"
            shutil.copytree(ROOT, root, symlinks=True, ignore=shutil.ignore_patterns("paths-1.json"))
            (root/"paths-1.json").write_bytes(verify10.encode(logs))
            with self.assertRaisesRegex(ValueError, "path reuse"):
                verify10.review(None, None, root)
