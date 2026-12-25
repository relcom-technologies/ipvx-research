"""Fresh disposable processes, of which one or three readers use Go."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import pipe_compare as trial


class PipeComparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (trial.HERE/"pipe-first.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != "5b7412b1b416b7b7d5029ecaaf7a4111aac16cb0f6e5f2543d1bf3b3624f1e96":
            raise ValueError("unexpected interprocess record")
        cls.first = json.loads(raw)

    def test_placements_and_states(self):
        r = self.first
        self.assertEqual((r["fifo_prefix"], r["skipped_for_capacity"]), (9, []))
        self.assertEqual((r["cases_per_order"], r["publishers"], r["replies"]), (13, 52, 696))
        self.assertEqual(set(r["events"]), set(trial.CASES))
        self.assertEqual(set(r["public_keys"]), set(trial.ORDERS))
        for keys in r["public_keys"].values():
            self.assertEqual(set(keys), set(r["events"]))
        data = json.dumps(r["events"], sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(data).hexdigest(), r["steps_sha256"])
        decisions = [v[1].split()[0] for steps in r["events"].values() for v in steps if v[0] == "reply"]
        self.assertEqual(Counter(decisions), r["decisions_per_reader_per_order"])
        self.assertEqual(len(decisions)*3*len(trial.ORDERS), r["replies"])

    def test_interleaving_and_time(self):
        def answers(name):
            return [item[1] for item in self.first["events"][name] if item[0] == "reply"]
        self.assertEqual(answers("interleave"), [
            "STATE_UNAVAILABLE 1 132 - -", "ACCEPT 2 164 OK/2 POLICY_DENIED"])
        self.assertEqual(answers("expiry"), ["ACCEPT 1 132 OK/2 OK/2", "STATE_STALE 1 132 - -"])
        self.assertEqual(answers("lease"), [
            "ACCEPT 1 132 OK/2 OK/2", "STATE_UNAVAILABLE 1 132 - -", "ACCEPT 2 132 OK/2 OK/2"])
        self.assertEqual(answers("cycle")[-3:], [
            "STATE_UNAVAILABLE 4 228 - -", "STATE_UNAVAILABLE 4 228 - -", "STATE_STALE 4 228 - -"])
        for n in range(1, 4):
            self.assertEqual(answers(f"stop{n}")[1:], ["STATE_UNAVAILABLE 1 132 - -"]*(n+2))

    def test_local_repeat(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td)/"receiver"
            trial.build(exe)
            latest = trial.run(exe)
        allowed = {f"burst{n}" for n in (8, 9) if n > latest["fifo_prefix"]}
        self.assertEqual(set(latest["skipped_for_capacity"]), allowed)
        if allowed:
            print("Local FIFO too small for", sorted(allowed), flush=True)
        reference = {k: v for k, v in self.first["events"].items() if k not in allowed}
        self.assertEqual(latest["events"], reference)
        self.assertEqual(latest["fixture_sha256"], self.first["fixture_sha256"])
        self.assertEqual(latest["publishers"], 4*len(reference))
        keys = [bytes.fromhex(k) for run in (self.first, latest)
                for case in run["public_keys"].values() for k in case.values()]
        self.assertTrue(all(len(k) == 32 for k in keys))
        self.assertEqual(len(set(keys)), 52+4*len(reference))
