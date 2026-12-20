from dataclasses import replace
import json
from pathlib import Path
import unittest

from names import Anchor, verify
from model import Heads, Zone
from vectors import BUYER, NAME, NEXT, OWNER, PROFILE, REGISTRY, TOKEN, prove, render


class Transitions(unittest.TestCase):
    def setUp(self):
        self.zone = Zone()
        self.nodes = {TOKEN: (OWNER, 1, True), NEXT: (BUYER, 3, True)}
        self.zone.change(NAME, expected=0, now=100, expires=300, approved={OWNER},
                         target=TOKEN, nodes=self.nodes)

    def move(self, approved, now=200, expected=1):
        self.zone.change(NAME, expected=expected, now=now, expires=500,
                         approved=approved, target=NEXT, nodes=self.nodes)

    def test_move_needs_both_consents_and_invalidates_old_answer(self):
        before, proof = prove(self.zone.leaves, NAME)
        for approved in ({BUYER}, {OWNER}, set()):
            with self.assertRaises(ValueError):
                self.move(approved)
            self.assertEqual(prove(self.zone.leaves, NAME)[0], before)
        self.move({OWNER, BUYER})
        after, updated = prove(self.zone.leaves, NAME)
        anchor = Anchor(PROFILE, REGISTRY, after, 200)
        for p, code in ((proof, "ROOT_MISMATCH"), (updated, "FOUND")):
            self.assertEqual(verify(anchor, NAME, p, self.nodes, now=200, trusted=True)[0], code)
        with self.assertRaisesRegex(ValueError, "serial"):
            self.move({OWNER, BUYER})

    def test_expiry_and_deletion_keep_serial(self):
        self.move({BUYER}, now=300)
        with self.assertRaises(ValueError):
            self.zone.change(NAME, expected=2, now=305, approved={OWNER})
        self.zone.change(NAME, expected=2, now=305, approved={BUYER})
        self.assertNotIn(NAME, self.zone.leaves)
        with self.assertRaisesRegex(ValueError, "serial"):
            self.move({BUYER}, now=306, expected=0)
        self.move({BUYER}, now=306, expected=3)
        self.assertEqual(self.zone.serials[NAME], 4)

    def test_checkpoint_conflict_survives_later_answer(self):
        guard = Heads(PROFILE, REGISTRY)
        anchor = Anchor(PROFILE, REGISTRY, prove(self.zone.leaves, NAME)[0], 200)
        guard.accept(2, TOKEN, anchor, extends_previous=None)
        with self.assertRaisesRegex(ValueError, "rollback"):
            guard.accept(1, NEXT, anchor, extends_previous=True)
        with self.assertRaisesRegex(ValueError, "ancestry"):
            guard.accept(3, NEXT, anchor, extends_previous=None)
        with self.assertRaisesRegex(ValueError, "conflict"):
            guard.accept(2, TOKEN, replace(anchor, root=NEXT), extends_previous=None)
        with self.assertRaisesRegex(ValueError, "conflict"):
            guard.accept(3, NEXT, anchor, extends_previous=True)


class TestVectors(unittest.TestCase):
    def test_frozen_answers(self):
        raw = Path(__file__).with_name("vectors.json").read_text()
        self.assertEqual(raw, render())
        cases = json.loads(raw)
        self.assertGreaterEqual(len(cases), 40)
        self.assertEqual(len(set(c["label"] for c in cases)), len(cases))
        decode = bytes.fromhex
        for c in cases:
            with self.subTest(case=c["label"]):
                anchor = Anchor(decode(c["profile"]), decode(c["registry"]), decode(c["root"]), c["header"])
                n = c["node"]
                nodes = {} if n is None else {decode(n["nft"]): (decode(n["owner"]), n["epoch"], n["active"])}
                code, record = verify(anchor, decode(c["name"]), decode(c["proof"]), nodes,
                                      now=c["now"], trusted=c["trusted"])
                self.assertEqual((code, record), (c["code"], decode(c["record"]) or None))
