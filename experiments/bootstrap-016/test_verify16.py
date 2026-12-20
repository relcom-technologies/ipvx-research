"""Replay must reject changed claims even when signed messages remain intact."""
import json
from pathlib import Path
import unittest

from cryptography.exceptions import InvalidSignature

from verify16 import identities, replay, TRIALS
from chain14 import chain
from rotation16 import verify_fourth

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/"evidence"/(name+".json")).read_bytes())


class Retained(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        doc = read("chain-1")
        cls.clocks = bytes.fromhex(doc["clocks"])
        keys = {k: doc[k] for k in ("local", "enrollment", "updates")}
        cls.heads, cls.frames, *_ = chain(keys, 1, set())
        cls.frames[4, 3] = bytes.fromhex(doc["fourth"])
        cls.heads[4] = verify_fourth(bytes.fromhex(doc["local"]), 3, bytes.fromhex(doc["pin"]),
                                     cls.frames[3, 3], cls.frames[4, 3])

    def run_events(self, mode, events, seen=None):
        return replay(events, 1, mode, self.heads, self.frames, self.clocks, seen or identities())

    def test_schedule(self):
        for mode, expected in zip(TRIALS, [(1, 1, 2), (2, 1, 1), (2, 3, 0), (3, 2, 2), (1, 3, 1)],
                                  strict=True):
            with self.subTest(mode=mode):
                rows = read("1-"+mode)
                record = self.run_events(mode, rows)
                self.assertEqual(expected, tuple(record["totals"].get(k, 0)
                                                 for k in ("restarts", "queries", "paths")))
                self.assertEqual(record["final_guard"] == "ACTIVE", mode != "spent")
                for changed in (rows[:-1], rows+[rows[-1]], rows[1:]+rows[:1]):
                    with self.assertRaises((ValueError, KeyError)):
                        self.run_events(mode, changed)

    def test_public_inputs_and_claims(self):
        for mode, index, field, value in (
                ("reserved", 3, ("check", "ledger", "budgets", 0, 1), 0),
                ("reserved", 3, ("check", "interval"), [4020, 4030]),
                ("reserved", 4, ("result",), "HELD"),
                ("reserved", 8, ("result",), "RESERVED"),
                ("reserved", 10, ("request",), read("1-control")[3]["request"]),
                ("spent", -2, ("result",), "RESERVED"),
                ("spent", -1, ("check", "guard"), "ACTIVE"),
                ("late", 6, ("frame",), read("1-late")[0]["frame"]),
                ("late", 7, ("request",), read("1-late")[12]["request"]),
                ("late", 9, ("result",), "INSTALLED"),
                ("late", 10, ("check", "guard"), "ACTIVE"),
                ("refetch", 10, ("request",), read("1-reserved")[10]["request"]),
                ("refetch", -2, ("frame",), read("1-refetch")[11]["frame"]),
                ("refetch", -1, ("result",), read("1-control")[-1]["result"]),
                ("control", 0, ("check", "ledger", "selector"), False),
                ("control", 1, ("replies", 1), read("1-late")[1]["replies"][1])):
            with self.subTest(mode=mode, index=index, field=field):
                events = read("1-"+mode)
                obj = events[index]
                for part in field[:-1]:
                    obj = obj[part]
                obj[field[-1]] = value
                with self.assertRaises((ValueError, InvalidSignature)):
                    self.run_events(mode, events)

    def test_freshness_across_alternatives(self):
        for name in ("sessions", "packets", "streams", "nonces"):
            with self.subTest(name=name):
                rows = read("1-control")
                previous = identities()
                self.run_events("control", rows, previous)
                seen = identities()
                seen[name].update(previous[name])
                with self.assertRaises(ValueError):
                    self.run_events("control", rows, seen)
