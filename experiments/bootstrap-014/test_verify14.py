"""Replay retained public inputs. Change one recorded observation at a time."""
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from verify14 import chain, dispatch_order, verify_path

HERE = Path(__file__).resolve().parent


def load(name, compact=False):
    return json.loads((HERE/("compact" if compact else "evidence")/f"{name}.json").read_bytes())


@unittest.skipUnless(os.environ.get("NOTICE14"), "set NOTICE14 to the trusted local Go build")
class Transcript(unittest.TestCase):
    def replay(self, doc, mode="push", compact=False):
        history = load("chain-1", compact)
        heads, frames, _, _ = chain(history, 1, set())
        return verify_path(doc, 1, mode, bytes.fromhex(history["local"]),
                           heads, frames, Path(os.environ["NOTICE14"]))

    def test_control_replay(self):
        doc = load("1-push")
        self.assertEqual(self.replay(doc)["observations"], 76)
        doc["controls"][0]["reopened"] = 1
        with self.assertRaisesRegex(ValueError, "reader state"):
            self.replay(doc)

    def test_reject_altered_control_on_both_sides(self):
        doc = load("1-push")
        frame = bytearray.fromhex(doc["controls"][0]["frame"])
        frame[-1] ^= 1
        doc["dispatch"][0]["frame"] = doc["controls"][0]["frame"] = frame.hex()
        with self.assertRaisesRegex(ValueError, "control bytes"):
            self.replay(doc)

    def test_no_output_during_pause(self):
        doc = load("1-push")
        probes = doc["path"]["probes"]
        next(row for row in probes if row["outcome"] == "UNAVAILABLE")["output"] = probes[0]["output"]
        with self.assertRaisesRegex(ValueError, "output on refusal"):
            self.replay(doc)

    def test_alignment_of_concurrent_paths(self):
        paths = {m: load(f"1-{m}") for m in ("full", "wait", "push", "retry")}
        dispatch_order(paths, 1, False)
        with self.assertRaisesRegex(ValueError, "rotation"):
            dispatch_order(paths, 2, False)
        paths["retry"]["request_ns"] += 1
        with self.assertRaisesRegex(ValueError, "different issuances"):
            dispatch_order(paths, 1, False)

    def test_exact_restore_or_no_restore(self):
        for mode in ("cached", "empty"):
            doc = load("1-"+mode, True)
            self.replay(doc, mode, True)
            event = doc["controls"][0]
            event["restored"] = None if mode == "cached" else doc["controls"][1]["frame"]
            with self.assertRaisesRegex(ValueError, "restored IXU2|cache miss"):
                self.replay(doc, mode, True)

    def test_first_notice_matters_even_with_empty_cache(self):
        doc = load("1-empty", True)
        doc["controls"][0]["target"] = 2
        with self.assertRaisesRegex(ValueError, "reader state"):
            self.replay(doc, "empty", True)


class Retained(unittest.TestCase):
    def test_compact_receipt(self):
        raw = (HERE/"compact-review.json").read_bytes()
        receipt = json.loads((HERE/"compact-repeat.json").read_bytes())
        self.assertEqual(sha256(raw).hexdigest(), receipt["reference_sha256"])
        self.assertIs(receipt["repeated_invariants"], True)
        self.assertFalse(receipt["retained_repeat_frames"])
        self.assertEqual((receipt["distinct_keys"], receipt["distinct_sessions"],
                          receipt["distinct_payload_ids"]), (48, 32, 1232))
        for report in (json.loads(raw), receipt["repeat"]):
            self.assertEqual(report["data_probes"], 608)
            self.assertEqual(report["withdrawn_sends_after_verification"], 0)
            self.assertEqual(report["late_sends"], 0)
            self.assertEqual(report["reverse_blocked"], 28)
            for row in report["paths"]:
                sizes = {"full": 939, "cached": 412, "notice": 1318, "empty": 1351}
                self.assertEqual(row["control_octets"], sizes[row["mode"]])
                self.assertEqual(row["reverse_blocked"], 7 if row["mode"] in ("notice", "empty") else 0)

    def test_receipt(self):
        raw = (HERE/"review.json").read_bytes()
        doc = json.loads(raw)
        receipt = json.loads((HERE/"repeat.json").read_bytes())
        self.assertEqual(sha256(raw).hexdigest(), receipt["reference_sha256"])
        self.assertIs(receipt["repeated_invariants"], True)
        self.assertEqual((receipt["distinct_keys"], receipt["distinct_sessions"],
                          receipt["distinct_payload_ids"]), (48, 32, 1232))
        for report in (doc, receipt["repeat"]):
            self.assertEqual(report["data_probes"], 608)
            self.assertEqual(report["withdrawn_sends_after_verification"], 0)
            self.assertEqual(report["late_sends"], 18)
            self.assertEqual(report["reverse_blocked"], 24)
            for row in report["paths"]:
                expected = {"full": (0, 0), "wait": (7, 0), "push": (0, 7), "retry": (2, 5)}
                self.assertEqual((len(row["late_offsets_ns"]), row["reverse_blocked"]),
                                 expected[row["mode"]])
