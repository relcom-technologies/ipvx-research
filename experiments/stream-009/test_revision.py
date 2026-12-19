"""Replay IXR4 changes against real IXO3 contexts using only in-memory links."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from revision import RevisionControl, checksum_for, policy
from topology import PEERS, state


TOTAL = 40_961
LEASE = 4_500_000


class RevisionTests(unittest.TestCase):
    @contextmanager
    def prepared(self, source):
        with patch("socket.socket", side_effect=AssertionError), ExitStack() as stack:
            lab = RevisionControl(source, stack)
            lanes, total, digest = lab.prepare(TOTAL, checksum_for(TOTAL))
            self.assertEqual((total, digest), (TOTAL, checksum_for(TOTAL)))
            self.assertEqual(lab.contexts, tuple(lane["context"] for lane in lanes))
            self.assertEqual(lab.initial, policy.issue(source, lab.contexts, "base"))
            self.assertEqual(len(lab.frames), 320)
            self.assert_views(lab, "base")
            yield lab

    def assert_views(self, lab, mode):
        expected = policy.synthetic(lab.source, mode)
        self.assertEqual(lab.view, expected)
        self.assertEqual(lab.view.packet, state().packet)
        self.assertEqual((lab.gate.revision, lab.gate.allowed),
                         (expected.latest.checkpoint.number, mode in ("base", "keep")))
        self.assertEqual(set(lab.cores), set(PEERS))
        for core in lab.cores.values():
            self.assertEqual(core.state, expected)

    def rejected(self, lab, operation, *args):
        # A failed transition must leave even the last peer and live gate intact.
        gate, view = lab.gate, lab.view
        before = gate.revision, gate.allowed
        installed = {n: core.state for n, core in lab.cores.items()}
        report = deepcopy(lab.report)
        with patch.object(lab, "_announce", side_effect=AssertionError), self.assertRaises(ValueError):
            operation(*args)
        self.assertIs(lab.gate, gate)
        self.assertEqual((gate.revision, gate.allowed), before)
        self.assertIs(lab.view, view)
        self.assertEqual({n: core.state for n, core in lab.cores.items()}, installed)
        self.assertEqual(lab.report, report)

    def renew(self, lab, lane):
        count, frames = len(lab.report["renewals"]), len(lab.frames)
        start = lab.renew(lane)
        self.assertIs(type(start), int)
        self.assertEqual(len(lab.frames), frames+14)
        self.assertEqual(len(lab.report["renewals"]), count+1)
        entry = lab.report["renewals"][-1]
        self.assertEqual((entry["index"], entry["start_us"]), (lane, start))
        self.assertTrue(start < entry["end_us"] < start+LEASE)
        self.assertTrue(lab.permitted(lane, lab.gate.revision, start+LEASE))
        return start+LEASE

    def test_signature_scope_order_and_stale_revisions(self):
        for source in (1, 2):
            with self.subTest(source=source), self.prepared(source) as lab:
                pair = lab.contexts
                keep = policy.issue(source, pair, "keep")
                foreign = (pair[0], sha256(b"unrelated opening").digest())
                until = self.renew(lab, 0)
                for raw in (lab.initial, keep[:-1], keep[:-1]+bytes([keep[-1] ^ 1]),
                            policy.issue(3-source, pair, "keep"), policy.issue(source, foreign, "keep"),
                            policy.issue(source, pair[::-1], "keep")):
                    self.rejected(lab, lab.install, raw)
                    self.assertTrue(lab.permitted(0, 1, until))
                self.assertEqual(lab.install(keep), "keep")
                self.assert_views(lab, "keep")
                for old in (lab.initial, keep, policy.issue(source, pair, "data")):
                    self.rejected(lab, lab.install, old)

    def test_signed_root_for_other_withdrawal_is_not_a_valid_view(self):
        # The projection-only gate can verify a signature and checkpoint chain
        # without knowing which full connection table produced the state root.
        issuer = Ed25519PrivateKey.from_private_bytes(sha256(b"IPvX/STREAM-004/issuer").digest())
        self.assertEqual(issuer.public_key().public_bytes_raw(), policy.PUBLIC)
        for source in (1, 2):
            with self.subTest(source=source), self.prepared(source) as lab:
                data = policy.issue(source, lab.contexts, "data")
                point = policy.synthetic(source, "ack").latest.checkpoint.encode()
                body = data[:189] + point + data[269:351]
                mismatch = body + issuer.sign(policy.DOMAIN+body)
                gate = policy.Gate(source, lab.contexts, state().packet.checkpoint.encode(), policy.PUBLIC)
                self.assertEqual(gate.install(lab.initial), "base")
                self.assertEqual(gate.install(mismatch), "data")
                self.rejected(lab, lab.install, mismatch)
                self.assertEqual(lab.install(data), "data")
                self.assert_views(lab, "data")

    def test_no_partial_advance_or_renewal_from_inconsistent_cores(self):
        with self.prepared(1) as lab:
            keep = policy.issue(1, lab.contexts, "keep")
            # A discrepancy on the last core must not advance any earlier one.
            with patch.object(lab.cores[42], "state", policy.synthetic(1, "keep")):
                self.rejected(lab, lab.install, keep)
            with patch.dict(lab.cores):
                del lab.cores[41]
                self.rejected(lab, lab.install, keep)
            self.assert_views(lab, "base")
            self.assertEqual(lab.install(keep), "keep")
            self.assert_views(lab, "keep")
            until = self.renew(lab, 0)
            # Same checkpoint as the accepted view, but a different rule table.
            latest = replace(lab.view.latest, connections=policy.synthetic(1, "ack").latest.connections)
            for skew in (None, state(), policy.synthetic(1, "data"), replace(lab.view, latest=latest)):
                with patch.object(lab.cores[41], "state", skew):
                    self.assertFalse(lab.permitted(0, 2, until))
                    for lane in (0, 1):
                        self.rejected(lab, lab.renew, lane)
            with patch.dict(lab.cores):
                del lab.cores[41]
                self.assertFalse(lab.permitted(0, 2, until))
                self.rejected(lab, lab.renew, 0)
            self.renew(lab, 0)

    def test_successor_invalidates_live_grants_on_both_lanes(self):
        for source in (1, 2):
            for mode in ("keep", "data", "ack"):
                with self.subTest(source=source, mode=mode), self.prepared(source) as lab:
                    old = [self.renew(lab, lane) for lane in (0, 1)]
                    self.assertEqual(lab.install(policy.issue(source, lab.contexts, mode)), mode)
                    self.assert_views(lab, mode)
                    fresh = []
                    for lane, until in enumerate(old):
                        self.assertLess(lab.us(), until)
                        self.assertFalse(lab.permitted(lane, 1, until))
                        self.assertFalse(lab.permitted(lane, 2, until))
                        if mode == "keep":
                            fresh.append(self.renew(lab, lane))
                            self.assertFalse(lab.permitted(lane, 1, until))
                        else:
                            self.rejected(lab, lab.renew, lane)
                            self.rejected(lab, lab.install, policy.issue(source, lab.contexts, "keep"))
                    self.assertEqual(len(lab.frames), 376 if mode == "keep" else 348)
                    if mode == "keep":
                        lab.circuit.now = max(old)
                        for lane, until in enumerate(fresh):
                            self.assertTrue(lab.permitted(lane, 2, until))
                        for lane, until in enumerate(fresh):
                            lab.circuit.now = until
                            self.assertFalse(lab.permitted(lane, 2, until))

    def test_exact_grant_and_exclusive_expiry(self):
        with self.prepared(2) as lab:
            first = self.renew(lab, 0)
            self.assertFalse(lab.permitted(1, 1, first))
            second = self.renew(lab, 1)
            self.assertLess(first, second)
            self.assertFalse(lab.permitted(0, 1, second))
            self.assertFalse(lab.permitted(1, 1, first))
            self.assertFalse(lab.permitted(1, 2, second))
            for args in ((True, 1, second), (1, True, second), (1, 1, float(second)), (2, 1, first)):
                self.assertFalse(lab.permitted(*args))
            lab.circuit.now = first-1
            self.assertTrue(lab.permitted(0, 1, first))
            lab.circuit.now = first
            self.assertFalse(lab.permitted(0, 1, first))
            self.assertTrue(lab.permitted(1, 1, second))
            lab.circuit.now = second
            self.assertFalse(lab.permitted(1, 1, second))

    def test_clock_regression_cannot_revive_expired_grant(self):
        with self.prepared(1) as lab:
            until = self.renew(lab, 1)
            lab.circuit.now = until
            self.assertFalse(lab.permitted(1, 1, until))
            lab.circuit.now -= 1
            self.assertFalse(lab.permitted(1, 1, until))
            self.rejected(lab, lab.renew, 1)

    def test_renewal_must_finish_before_previous_grant_expires(self):
        # MemoryCircuit advances by exactly one microsecond per frame.
        for remaining in (15, 14, 0):
            with self.subTest(remaining=remaining), self.prepared(1) as lab:
                old = self.renew(lab, 0)
                self.assertEqual(lab.install(policy.issue(1, lab.contexts, "keep")), "keep")
                lab.circuit.now = old-remaining
                if remaining > 14:
                    self.renew(lab, 0)
                    self.assertEqual(lab.us(), old-1)
                elif remaining == 0:
                    self.rejected(lab, lab.renew, 0)
                else:
                    with self.assertRaises(ValueError):
                        lab.renew(0)
                    self.assertEqual(lab.us(), old)
                    self.assertEqual(len(lab.report["renewals"]), 1)
                    self.assertFalse(lab.permitted(0, 2, old-remaining+LEASE))

    def test_interrupted_renewal_does_not_commit_a_grant(self):
        for fault in ("no advertisements", "no reverse route", "changed view"):
            with self.subTest(fault=fault), self.prepared(1) as lab:
                start = lab.us()
                choose = lab._choose

                def select(node, now, traffic, size, **kwargs):
                    route = choose(node, now, traffic, size, **kwargs)
                    if traffic == 1 and fault == "no reverse route":
                        return None
                    if traffic == 1 and fault == "changed view":
                        lab.cores[41].state = policy.synthetic(1, "data")
                    return route

                with ExitStack() as stack:
                    if fault == "no advertisements":
                        # The opening left usable cached routes in both directions.
                        stack.enter_context(patch.object(lab, "_announce", return_value=None))
                    stack.enter_context(patch.object(lab, "_choose", side_effect=select))
                    with self.assertRaises(ValueError):
                        lab.renew(0)
                self.assertEqual(lab.report["renewals"], [])
                self.assertEqual(len(lab.frames), 320 if fault == "no advertisements" else 334)
                self.assertFalse(lab.permitted(0, 1, start+LEASE))
