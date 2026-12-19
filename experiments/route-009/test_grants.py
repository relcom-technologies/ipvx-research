"""Functional checks for a queued block across observed registry updates."""
from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"route-003")]
from gap import Outbox, Flow, Reject
from grants import PairedOutbox, RECEIPT_SIZE
from grant_updates import CASES, change
from topology import NOW, PROFILE, connection, edge, mac, path, payload, state, state_root, tag
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import digest

AT, POLL, READY = 6_500_001, 6_625_000, 6_750_000
CLOCK = dict(up={}, now=NOW+6, clock_trusted=True)
MSG, BODY = tag("grants", 1), payload(1, 11)
FORWARD, REVERSE = connection(1, 2), connection(2, 1)
NODES = path(3, 1)
ROUTE = SimpleNamespace(nodes=NODES, edges=tuple((edge(a, b), 1) for a, b in zip(NODES, NODES[1:])))
BACK = edge(NODES[4], NODES[3])


def advance(view, *, blocks=1, **changes):
    latest = replace(view.latest, **changes)
    old = latest.checkpoint
    root = state_root(latest.nodes, latest.edges, latest.connections)
    point = replace(old, number=old.number+blocks, block_hash=digest(old.block_hash+root),
                    state_root=root, timestamp=NOW+6)
    return replace(view, latest=replace(latest, checkpoint=point))


class GrantTests(unittest.TestCase):
    def wait(self, view, *, baseline=False, deadline=READY+1):
        journal = Journal()
        self.addCleanup(journal.close)
        self.core = Core(PROFILE, 1, mac(1), view, journal)
        self.flow = Flow(self.core, 2, (FORWARD, 1))
        self.box = Outbox(self.flow) if baseline else PairedOutbox(self.flow, (REVERSE, 1))

        self.assertIsNone(self.box.offer(AT, deadline, MSG, BODY, **CLOCK))
        self.assertIsNotNone(self.box.waiting)
        self.assertIsNone(self.flow.pending)

    def discarded(self, at=READY):
        self.assertIsNone(self.box.waiting)
        with patch.object(self.flow, "initial", return_value=ROUTE):
            self.assertIsNone(self.box.wake(at, **CLOCK))
        self.assertIsNone(self.flow.pending)
        self.assertIsNone(self.core.journal.db.execute("SELECT 1 FROM requests").fetchone())

    def dispatch(self):
        with patch.object(self.flow, "initial", return_value=ROUTE):
            start = self.box.wake(READY, **CLOCK)
            self.assertEqual((start.message, start.body, start.route), (MSG, BODY, ROUTE))
            self.assertIsNone(self.box.wake(READY, **CLOCK))
        self.assertIsNone(self.box.waiting)
        self.assertEqual(self.flow.pending.sent, READY)
        rows = self.core.journal.db.execute("SELECT message,plaintext FROM requests").fetchall()
        self.assertEqual(rows, [(MSG, BODY)])

    def test_confirmed_advance_preserves_exclusive_deadline(self):
        for deadline in (READY, READY+1):
            with self.subTest(deadline=deadline):
                self.wait(state(), deadline=deadline)
                self.core.state = advance(state(), blocks=32)
                self.assertIsNone(self.box.wake(POLL, **CLOCK))
                if deadline > READY:
                    self.dispatch()
                    continue
                with patch.object(self.flow, "initial", return_value=ROUTE):
                    with self.assertRaisesRegex(Reject, "EXPIRED"):
                        self.box.wake(READY, **CLOCK)
                self.discarded()

    def test_original_policy_still_discards_on_advance(self):
        self.wait(state(), baseline=True)
        self.core.state = advance(state())
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.box.wake(POLL, **CLOCK)
        self.discarded()

    def test_empty_cache_still_checks_both_ancestry_claims(self):
        for field, value, code in (("latest_extends_saved", None, "STATE_UNAVAILABLE"),
                                   ("latest_extends_saved", False, "STATE_CONFLICT"),
                                   ("latest_extends_packet", False, "STATE_CONFLICT")):
            with self.subTest(field=field, value=value):
                self.wait(state())
                proof = replace(state().attestation, **{field: value})
                self.core.state = replace(advance(state()), attestation=proof)
                with self.assertRaisesRegex(Reject, code):
                    self.box.wake(POLL, **CLOCK)
                self.discarded()

    def test_observed_latest_cannot_roll_back_during_wait(self):
        self.wait(state())
        self.core.state = advance(state())
        self.assertIsNone(self.box.wake(POLL, **CLOCK))
        self.core.state = state()
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.box.wake(READY, **CLOCK)
        self.discarded()

    def test_request_cannot_move_to_new_packet_or_changed_grant(self):
        updated = advance(state())
        views = {"packet": replace(updated, packet=updated.latest)}
        allowed = state().packet.connections[REVERSE].allowed_edges - {edge(27, 33)}
        for label, rule, terms in (("forward", FORWARD, dict(version=2)),
                                   ("reverse", REVERSE, dict(version=2)),
                                   ("allowed", REVERSE, dict(allowed_edges=allowed))):
            grants = dict(state().packet.connections)
            grants[rule] = replace(grants[rule], **terms)
            views[label] = advance(state(), connections=grants)
        for label, view in views.items():
            with self.subTest(change=label):
                self.wait(state())
                self.core.state = view
                with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
                    self.box.wake(POLL, **CLOCK)
                self.discarded()

    def test_sender_updates_preserve_the_packet_snapshot(self):
        for origin in (1, 2):
            for case in CASES:
                with self.subTest(origin=origin, case=case):
                    before = state()
                    first = change(before, origin, case, POLL)
                    second = change(first, origin, case, READY)
                    end = second.latest
                    self.assertIs(before.packet, second.packet)
                    second.check(PROFILE, before.packet.checkpoint, NOW+6)
                    self.assertEqual(end.checkpoint.state_root, state_root(end.nodes, end.edges, end.connections))
                    self.assertEqual(end.checkpoint.number, {"same": 1, "advance": 33, "enroll": 3}.get(case, 2))
                    self.assertEqual(len(end.nodes), 44 if case == "enroll" else 42)
                    changed = {rule for rule, g in end.connections.items() if g != before.packet.connections[rule]}
                    direct, back = (FORWARD, REVERSE) if origin == 1 else (REVERSE, FORWARD)
                    self.assertEqual(changed, {"forward": {direct}, "reverse": {back},
                                               "owner": {direct, back}, "edge": {direct, back},
                                               "unused": {direct, back}}.get(case, set()))
                    if case in ("edge", "unused"):
                        removed = edge(*path(3, 1 if case == "edge" else 5, 3-origin)[3:5])
                        for g in end.connections.values():
                            self.assertEqual((g.status, g.version), (1, 1))
                            self.assertEqual(set(before.packet.edges)-g.allowed_edges, {removed})
                    if case == "owner":
                        self.assertEqual((end.nodes[3-origin].epoch, end.nodes[3-origin].status), (2, 2))

    def test_receipt_must_fit_the_exact_reverse_path(self):
        self.assertEqual(RECEIPT_SIZE, 186)
        # Isolate a reverse edge while keeping both connection records fixed.
        for terms in (dict(max_ciphertext=186), dict(max_ciphertext=185),
                      dict(status=2), dict(traffic_mask=1), dict(version=2)):
            with self.subTest(terms=terms):
                edges = dict(state().packet.edges)
                edges[BACK] = replace(edges[BACK], **terms)
                view = advance(state(), edges=edges)
                if "max_ciphertext" in terms or "traffic_mask" in terms:
                    view = replace(view, packet=view.latest)
                self.wait(view)
                if terms.get("max_ciphertext") == 186:
                    self.dispatch()
                    continue
                with patch.object(self.flow, "initial", return_value=ROUTE):
                    self.assertIsNone(self.box.wake(READY, **CLOCK))
                    self.assertIsNotNone(self.box.waiting)
                    with self.assertRaisesRegex(Reject, "EXPIRED"):
                        self.box.wake(READY+1, **CLOCK)
                self.discarded(READY+1)


if __name__ == "__main__":
    unittest.main()
