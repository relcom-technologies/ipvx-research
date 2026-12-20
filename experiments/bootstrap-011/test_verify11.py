"""Mutate in-memory copies of the retained public evidence only."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from verify11 import BODY, chain, digest, path

PUBLIC = Path(__file__).resolve().parent/"evidence"


class VerifyPaths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chain_doc = json.loads((PUBLIC/"chain-1.json").read_bytes())
        cls.hidden = json.loads((PUBLIC/"1-3-hidden.json").read_bytes())
        cls.heads, cls.frames = chain(cls.chain_doc, 1, set())

    def check(self, doc, mode="hidden"):
        return path(doc, 1, 3, mode, self.heads, self.frames)

    def test_baselines(self):
        self.assertEqual(self.check(self.hidden)["unseen_withdrawal_ms"], [])
        missed = json.loads((PUBLIC/"1-3-two-gaps.json").read_bytes())
        self.assertEqual(self.check(missed, "two-gaps")["unseen_withdrawal_ms"], [15000, 16499])

    def test_signed_chain_and_support(self):
        for index, reason in ((22+BODY.size+1, "signature"), (-1, "addressed update")):
            doc = deepcopy(self.chain_doc)
            for relay in (0, 1):
                frame = bytearray.fromhex(doc["updates"][5][relay])
                frame[index] ^= 1
                doc["updates"][5][relay] = frame.hex()
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, reason):
                chain(doc, 1, set())
        with self.assertRaisesRegex(ValueError, "signed history"):
            chain(self.chain_doc, 2, set())

    def test_missing_announcement_reopen_and_rollback(self):
        # The H6 target persists across both restarts. At the second one
        # its signed head is contiguous, but H5 remains installed.
        for ms, field, value in ((15000, "frame_sha256", digest(self.frames[5, 3])),
                                 (15001, "target", 3), (15002, "via", "live"),
                                 (15005, "contiguous", 5), (15005, "installed", 6),
                                 (15006, "ms", 15005), (15007, "outcome", "INSTALLED")):
            doc = deepcopy(self.hidden)
            event = next(e for e in doc["events"] if e["ms"] == ms)
            self.assertNotEqual(event[field], value)
            event[field] = value
            with self.subTest(ms=ms, field=field), self.assertRaisesRegex(ValueError, "update sequence"):
                self.check(doc)
        doc = deepcopy(self.hidden)
        doc["events"] = [e for e in doc["events"] if e["ms"] != 15000]
        with self.assertRaisesRegex(ValueError, "update sequence"):
            self.check(doc)

    def test_historical_grant_and_release(self):
        # H5 is young enough at 15003, but the newer target is already known.
        for ms, src, outcome in ((15003, 1, "SENT"), (15003, 2, "SENT"),
                                 (15005, 2, "SENT"), (15006, 1, "UNAVAILABLE"),
                                 (15007, 1, "SENT"), (25500, 2, "SENT")):
            doc = deepcopy(self.hidden)
            probe = next(p for p in doc["path"]["probes"] if (p["ms"], p["src"]) == (ms, src))
            self.assertNotEqual(probe["outcome"], outcome)
            probe["outcome"] = outcome
            with self.subTest(ms=ms, src=src), self.assertRaisesRegex(ValueError, "probe timing"):
                self.check(doc)

    def test_wrong_path_or_renewal(self):
        doc = deepcopy(self.hidden)
        doc["path"]["source"] = 2
        with self.assertRaisesRegex(ValueError, "initial registration"):
            self.check(doc)
        for key in ("before", "src", "ms"):
            doc = deepcopy(self.hidden)
            doc["path"]["renewals"][0][key] += 1
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "route refresh"):
                self.check(doc)
