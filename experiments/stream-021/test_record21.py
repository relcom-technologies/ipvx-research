"""Regression checks on the short signed capture, independent of the live fixture."""
from contextlib import ExitStack
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import verify21 as v
from profile5 import canonical
from topology import sign
from logs21 import DOMAIN


class Expiry(unittest.TestCase):
    def test_tail_after_the_latest_primary_deadline(self):
        # Cross-check the group count by inspecting original signed-log
        # fields, sender group ranges and the separately sampled last ACK.
        from base64 import b64decode
        import json
        root = v.HERE/"evidence"
        records = json.loads((root/"observed.json").read_bytes())["trials"]
        large = [r for r in records if r["total"] == v.LARGE and r["mode"] != "control"]
        self.assertEqual(len(large), 4)
        for r in large:
            src = r["source"]
            archive = root/f"{src}-{v.LARGE}-{r['mode']}.tar.xz"
            with self.subTest(case=archive.name), TemporaryDirectory() as work:
                case = Path(work)
                v.unpack(archive, case, limits=v.FILES)
                end = max(e[4] for log in case.glob("bcp-*.json")
                          for e in v.document(log.read_bytes())["events"]
                          if e[1] == "grant" and e[3] == 0)
                sender = v.document((case/f"node-{src}.json").read_bytes())
                groups = [g for g in sender["groups"] if g[3] >= end]
                self.assertEqual(len(groups), r["groups_after_primary_expiry"])
                self.assertTrue(groups and all(g[0] == 1 and g[6] >= g[3] for g in groups))
                self.assertGreater(groups[0][1], v.LARGE//2)
                self.assertEqual(sum(g[2]-g[1] for g in groups), v.LARGE-(3052-len(groups))*327680)
                last = sender["samples"][-1]
                self.assertGreaterEqual(last["us"], end)
                raw = b64decode(last["raw"], validate=True)
                self.assertEqual(raw[18], 2)
                self.assertEqual(int.from_bytes(raw[62:70], "big"), v.LARGE)


class Published(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        cls.case = Path(stack.enter_context(TemporaryDirectory()))
        v.unpack(v.HERE/"evidence/1-706561-ackgroup.tar.xz", cls.case, limits=v.FILES)
        _, cls.trial, cls.rows = v.records(cls.case, 1, v.SHORT, "ackgroup",
                                        limits=v.FILES, experiment="STREAM-021")
        cls.stop, cls.count = v.start(cls.case)
        cls.events, cls.raw, _ = v.logs(cls.case, 1, v.SHORT, cls.rows, cls.trial, cls.stop)
        initial = {n: [e for e in log if e[0] < v.FIRST and e[1] in ("tx", "rx", "choose")]
                   for n, log in cls.events.items()}
        cores, cls.lanes, seq = v.replay(initial, cls.raw, 1, v.SHORT, v.DIGEST[v.SHORT], stack)
        cls.grants = v.waves(cls.events, cls.raw, cores, cls.lanes, seq, 1, cls.rows, cls.trial)

    def test_primary_loses_only_its_last_grants(self):
        counts, late = v.coverage(1, v.SHORT, "ackgroup", self.lanes, self.grants, self.rows)
        self.assertEqual((self.count, counts, late), (453, [29, 35], 0))
        self.assertLess(self.trial["killed_us"], v.FIRST+4*v.STEP)
        for n in self.lanes[0]["nodes"]:
            self.assertLess(self.grants[n, 0][-1][0], v.FIRST+4*v.STEP)
        for n in self.lanes[1]["nodes"][1:-1]:
            self.assertGreaterEqual(self.grants[n, 1][-1][0], v.FIRST+4*v.STEP)

    def test_reject_gap_before_backup(self):
        grants = deepcopy(self.grants)
        until = grants[27, 1][0][1]
        grants[27, 1][1] = (until, grants[27, 1][1][1])
        with self.assertRaisesRegex(ValueError, "grant gap"):
            v.coverage(1, v.SHORT, "ackgroup", self.lanes, grants, self.rows)

    def test_not_enough_to_have_last_grant_for_first_sample(self):
        grants = deepcopy(self.grants)
        grants[27, 1] = grants[27, 1][-1:]
        with self.assertRaisesRegex(ValueError, "grant gap"):
            v.coverage(1, v.SHORT, "ackgroup", self.lanes, grants, self.rows)

    def test_fresh_signature_without_receiving_the_round(self):
        # The publicly reproducible fixture signature alone cannot justify
        # a grant. Recheck the ordered inputs at the affected participant.
        events = deepcopy(self.events)
        grant = next(e for e in events[27] if e[1:4] == ["grant", 4, 1])
        events[27].remove(grant)
        at = next(i for i, e in enumerate(events[27]) if e[0] >= v.FIRST+4*v.STEP)
        grant[0] = v.FIRST+4*v.STEP
        events[27].insert(at, grant)
        signed = v.document((self.case/"bcp-27.json").read_bytes())
        signed.pop("signature")
        signed["events"] = events[27]
        signature = sign(27).sign(DOMAIN+canonical(signed))
        sign(27).public_key().verify(signature, DOMAIN+canonical(signed))
        initial = {n: [e for e in log if e[0] < v.FIRST and e[1] in ("tx", "rx", "choose")]
                   for n, log in events.items()}
        with ExitStack() as stack:
            cores, lanes, seq = v.replay(initial, self.raw, 1, v.SHORT, v.DIGEST[v.SHORT], stack)
            with self.assertRaisesRegex(ValueError, "unsolicited grant"):
                v.waves(events, self.raw, cores, lanes, seq, 1, self.rows, self.trial)
