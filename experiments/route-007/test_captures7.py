"""Replay the five retained trials and challenge both evidence and replay decisions."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

from profile7 import (FAIL, HALT, HERE7, LINKS, MODES, PEERS, REOPEN, REPORT_DOMAIN,
                      affected, best, canonical)
from audit6 import capture, identity
from audit7 import audit, schedule
from seven_protocol import verify


EVIDENCE = HERE7/"evidence"
SCOPE = dict(schema="ROUTE-007", failures=FAIL)


def joined(mode):
    """Check all signatures and captured bytes first, then test replay in isolation."""
    directory, hashes = EVIDENCE/mode, {}
    state, rows = identity(directory, mode, hashes, set(), domain=REPORT_DOMAIN, **SCOPE)
    boots, wires, traffic, *_ = capture(directory, hashes, rows, mode, state, select=best, **SCOPE)
    return state, rows, boots, wires, traffic


class Captures(unittest.TestCase):
    def test_public_replay(self):
        used = set()
        for mode in MODES:
            with self.subTest(mode=mode):
                result = audit(EVIDENCE/mode, mode, used)
                changed = affected(mode)
                failed = set(FAIL[mode])
                reversals = {"single": 1, "passive": 2, "cross": 2, "shared": 2, "branch": 0}
                self.assertEqual(result["stale_probes"], 2*len(changed))
                self.assertEqual(result["sessions"], len(LINKS)+len(changed))
                self.assertEqual(result["reversals"], reversals[mode])
                self.assertEqual(result["crossings"], int(mode in ("cross", "branch")))
                self.assertEqual(result["stale_rejections"], int(mode == "shared"))
                self.assertEqual(result["held"] > 0, mode == "shared")
                self.assertEqual(result["exchanges"], 6)
                self.assertEqual(result["refusals"], 2)
                self.assertEqual(result["retries"],
                                 result["preboot_drops"]+result["rate_rejections"])
                self.assertEqual(len(result["reconnect_us"]), len(failed))
                self.assertTrue(all(t >= REOPEN for t in result["reconnect_us"]))
        self.assertEqual(len(used), 2*len(MODES)*len(PEERS))
        with self.assertRaisesRegex(ValueError, "reused key"):
            identity(EVIDENCE/"single", "single", {}, used, domain=REPORT_DOMAIN, **SCOPE)

    def inconsistent(self, name, mutate, reason):
        with TemporaryDirectory() as d:
            folder = copytree(EVIDENCE/"cross", Path(d)/"trial")
            target = folder/name
            raw = target.read_bytes()
            if name.endswith(".json"):
                obj = json.loads(raw)
                mutate(obj)
                raw = canonical(obj)+b"\n"
            else:
                raw = mutate(raw)
            target.write_bytes(raw)
            # Update the outer digest too. The verifier must independently
            # bind the captured frame and the local decision to signed data.
            if name != "report.json":
                report = folder/"report.json"
                obj = json.loads(report.read_bytes())
                obj["files"][name] = sha256(raw).hexdigest()
                report.write_bytes(canonical(obj)+b"\n")
            with self.assertRaisesRegex(ValueError, reason):
                audit(folder, "cross")

    def test_restart_and_preference_are_signed(self):
        def alter(row):
            next(e for e in row["events"] if e[1] == "prefer")[1] = "drop"
        self.inconsistent("node-7.json", alter, "invalid log signature")
        self.inconsistent("node-13.json", lambda o: o.update(restart=False), "worker scope")

    def test_scope_and_domain_separation(self):
        with self.assertRaisesRegex(ValueError, "wrong setup"):
            audit(EVIDENCE/"cross", "branch")
        with self.assertRaisesRegex(ValueError, "invalid log signature"):
            identity(EVIDENCE/"cross", "cross", {}, set(), domain=b"IPvX/ROUTE-006/report\0",
                     **SCOPE)
        self.inconsistent("report.json", lambda o: o.update(schema="ROUTE-006/supervisor/1"),
                          "supervisor mismatch")

    def test_capture_changes(self):
        self.inconsistent("frames.pcap", lambda b: b[:-1]+bytes([b[-1] ^ 1]), "capture digest")
        self.inconsistent("frames.pcap", lambda b: b[:28]+bytes([b[28] ^ 1])+b[29:], "PCAP record")
        self.inconsistent("frames.pcap", lambda b: b+b"x", "extra captured bytes")

    def test_replacement_timer_and_crossing(self):
        _, _, boots, _, traffic = joined("cross")
        pos = next(i for i, t in enumerate(traffic) if t[4] == "prefer")
        a, b, tx, rx, action, frame = traffic[pos]
        for name, when, decision in (("too early", boots[a, 1]+REOPEN-1, action),
                                     ("two challenges", tx, None)):
            with self.subTest(change=name):
                changed = traffic.copy()
                changed[pos] = a, b, when, rx, decision, frame
                with self.assertRaises(ValueError):
                    schedule("cross", changed, boots)

    def test_shared_retry_deadline_and_partial_sessions(self):
        _, _, boots, _, traffic = joined("shared")
        for label, kind, disposition in (("late confirm", 3, None), ("missing hold", 4, "hold"),
                                         ("missing rejection", 4, "reject")):
            with self.subTest(change=label):
                changed = traffic.copy()
                pos = next(i for i, (_, b, tx, _, action, frame) in enumerate(traffic)
                           if tx >= HALT and frame.kind == kind and action == disposition
                           and (kind == 4 or (b == 3 and tx >= 23_000_000)))
                a, b, tx, rx, _, frame = traffic[pos]
                changed[pos] = a, b, tx, 23_950_001 if kind == 3 else rx, None, frame
                with self.assertRaises(ValueError):
                    schedule("shared", changed, boots)

    def test_replay_binds_local_decisions_to_the_received_frame(self):
        for mode, decisions in (("cross", ("prefer",)), ("shared", ("hold", "reject"))):
            state, original, _, wires, _ = joined(mode)
            for op in decisions:
                with self.subTest(decision=op):
                    rows = deepcopy(original)
                    event = next(e for n in FAIL[mode] for e in rows[n]["events"]
                                 if e[0] >= HALT and e[1] == op)
                    event[3] = next(h for h in wires if h != event[3])
                    with self.assertRaisesRegex(ValueError, "decision binding|rejection binding"):
                        verify(state, rows, wires)
