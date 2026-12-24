"""Check the replay against altered in-memory copies of retained public data."""
import json
import os
from pathlib import Path
import unittest

from cases13 import cases
from verify13 import Replay, chain, verify_path

HERE = Path(__file__).resolve().parent
PUBLIC = HERE/"evidence"


def at(doc, ms):
    return next(e for e in doc["events"] if e["ms"] == ms)


class Corpus(unittest.TestCase):
    def test_control_coverage(self):
        rows = cases()
        self.assertEqual(len(set(raw for raw, _ in rows)), 160)
        self.assertEqual(sum(answer is None for _, answer in rows), 80)
        self.assertEqual({len(answer) for _, answer in rows if answer}, {37})


@unittest.skipUnless(os.environ.get("CLOCK13"), "set CLOCK13 to the trusted local Go build")
class PublicReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = json.loads((PUBLIC/"chain-1.json").read_bytes())
        cls.keys = bytes.fromhex(doc.pop("clock_keys"))
        cls.history = chain(doc, 1, set())

    def trace(self):
        return json.loads((PUBLIC/"1-4.json").read_bytes())

    def replay(self, doc):
        evaluator = Replay(Path(os.environ["CLOCK13"]), self.keys,
                           self.history[0][1].profile, 4, set())
        return verify_path(doc, 1, 4, *self.history, evaluator)

    def test_cold_state_and_gap(self):
        self.assertEqual(self.replay(self.trace())["restarts"], 3)
        for ms, field, value in ((3500, "floor", 0), (9001, "attested", 4),
                                 (13001, "target", 4), (13003, "installed", 6)):
            with self.subTest(ms=ms, field=field):
                doc = self.trace()
                at(doc, ms)["check"]["ledger"][field] = value
                with self.assertRaisesRegex(ValueError, "durable state"):
                    self.replay(doc)

    def test_closed_paths_still_require_the_recorded_inputs(self):
        for ms in (3501, 3502, 6500, 9002):
            with self.subTest(ms=ms):
                doc = self.trace()
                reply = at(doc, ms)["exchange"]["replies"]
                reply[0] = reply[0][:-2]+f"{int(reply[0][-2:], 16)^1:02x}"
                with self.assertRaisesRegex(ValueError, "old round changed|clock signature"):
                    self.replay(doc)

    def test_early_expiry_and_gate_calls(self):
        doc = self.trace()
        at(doc, 17490)["check"]["guard"] = "ACTIVE"
        with self.assertRaisesRegex(ValueError, "durable state"):
            self.replay(doc)
        doc = self.trace()
        at(doc, 3000)["checks"] -= 1
        with self.assertRaisesRegex(ValueError, "durable state"):
            self.replay(doc)

    def test_no_egress_during_cold_boot(self):
        doc = self.trace()
        probes = doc["path"]["probes"]
        next(row for row in probes if row["ms"] == 9001)["output"] = probes[0]["output"]
        with self.assertRaisesRegex(ValueError, "output on refusal"):
            self.replay(doc)
