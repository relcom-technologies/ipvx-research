"""Local admission and cancellation checks using a real flow with no routes."""
from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"route-003")]
from gap import Flow, Outbox, Reject
from topology import NOW, PROFILE, connection, mac, path, payload, state, state_root, tag
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import digest


AT, END = 100_000, 350_000
MESSAGE, BODY = tag("gap", 1), payload(1, 11)
ROUTE = SimpleNamespace(nodes=path(3, 1))


class GapTests(unittest.TestCase):
    def setUp(self):
        self.journal = Journal()
        self.addCleanup(self.journal.close)
        self.core = Core(PROFILE, 1, mac(1), state(), self.journal)
        self.flow = Flow(self.core, 2, (connection(1, 2), 1))
        self.box = Outbox(self.flow)
        self.current = dict(up={}, now=NOW, clock_trusted=True)

    def offer(self, deadline=END, message=MESSAGE, body=BODY):
        return self.box.offer(AT, deadline, message, body, **self.current)

    def unsent(self):
        self.assertIsNone(self.flow.pending)
        for table in ("requests", "deliveries", "receipts"):
            self.assertIsNone(self.journal.db.execute(f"SELECT 1 FROM {table}").fetchone())

    def wait_for_route(self):
        self.assertIsNone(self.offer())
        self.assertIsNotNone(self.box.waiting)
        self.unsent()

    def discarded(self):
        self.assertIsNone(self.box.waiting)
        self.assertFalse(self.box.cancel())
        with patch.object(self.flow, "initial", return_value=ROUTE):
            self.assertIsNone(self.box.wake(END, **self.current))
        self.unsent()

    def started(self, result, at):
        self.assertEqual((result.message, result.body, result.route), (MESSAGE, BODY, ROUTE))
        self.assertIsNone(self.box.waiting)
        self.assertFalse(self.box.cancel())
        self.assertIsNone(self.box.wake(at, **self.current))
        pending = self.flow.pending
        self.assertEqual((pending.message, pending.digest, pending.sent), (MESSAGE, digest(BODY), at))
        rows = self.journal.db.execute("SELECT message,request,plaintext FROM requests").fetchall()
        self.assertEqual(rows, [(MESSAGE, digest(BODY), BODY)])

    def test_immediate_start_and_busy_flow(self):
        with patch.object(self.flow, "initial", return_value=ROUTE):
            first = self.offer(deadline=AT+1)
            with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
                self.offer(message=tag("gap", 2))
        self.started(first, AT)

    def test_second_offer_preserves_first_and_timer_starts_on_dispatch(self):
        self.wait_for_route()
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.offer(deadline=AT+1, message=tag("gap", 2), body=payload(1, 12))
        self.assertIsNone(self.box.wake(AT+1, **self.current))
        self.unsent()
        with patch.object(self.flow, "initial", return_value=ROUTE):
            self.started(self.box.wake(END-1, **self.current), END-1)

    def test_offer_bounds(self):
        for deadline in (AT-1, AT, END+1):
            with self.subTest(deadline=deadline), self.assertRaises(Reject):
                self.offer(deadline)
        for original, field in ((MESSAGE, "message"), (BODY, "body")):
            for value in (original[:-1], original+b"x", bytearray(original)):
                with self.subTest(field=field, size=len(value)), self.assertRaises(Reject):
                    self.offer(**{field: value})
        self.discarded()

    def test_cancel_before_dispatch(self):
        self.wait_for_route()
        self.assertTrue(self.box.cancel())
        with patch.object(self.flow, "initial", return_value=ROUTE):
            self.assertIsNone(self.box.wake(AT+1, **self.current))
        self.discarded()

    def test_deadline_is_exclusive_even_with_a_route(self):
        self.wait_for_route()
        with patch.object(self.flow, "initial", return_value=ROUTE):
            with self.assertRaisesRegex(Reject, "EXPIRED"):
                self.box.wake(END, **self.current)
        self.discarded()

    def test_time_cannot_go_back_after_an_unsuccessful_poll(self):
        self.wait_for_route()
        self.assertIsNone(self.box.wake(AT+2, **self.current))
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.box.wake(AT+1, **self.current)
        self.discarded()

    def test_untrusted_clock_discards(self):
        self.wait_for_route()
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.box.wake(AT+1, up={}, now=NOW, clock_trusted=False)
        self.discarded()

    def test_state_unavailable_discards(self):
        self.wait_for_route()
        self.core.state = None
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.box.wake(AT+1, **self.current)
        self.core.state = state()
        self.discarded()

    def test_checkpoint_advance_even_with_unchanged_rules(self):
        self.wait_for_route()
        old = state().latest
        point = replace(old.checkpoint, number=2,
                        block_hash=digest(old.checkpoint.block_hash + old.checkpoint.state_root))
        self.core.state = replace(state(), latest=replace(old, checkpoint=point))
        with self.assertRaises(Reject):
            self.box.wake(AT+1, **self.current)
        self.discarded()

    def test_saved_checkpoint_ahead_without_any_routes(self):
        self.journal.checkpoint(state(1).latest.checkpoint)
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.offer()
        self.discarded()

    def test_preexisting_withdrawal_denies_a_new_offer_in_an_empty_cache(self):
        # The context does not change between offer and decision.
        old = state().latest
        grants = dict(old.connections)
        rule = connection(1, 2)
        grants[rule] = replace(grants[rule], status=2, version=2)
        root = state_root(old.nodes, old.edges, grants)
        point = replace(old.checkpoint, number=2, state_root=root,
                        block_hash=digest(old.checkpoint.block_hash + root))
        self.core.state = replace(state(), latest=replace(old, connections=grants, checkpoint=point))
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.offer()
        self.discarded()

    def test_missing_connection_is_not_a_route_gap(self):
        self.flow.connection = (connection(1, 2), 2)
        with self.assertRaises(Reject):
            self.offer()
        self.discarded()

    def test_reject_reuse_of_an_existing_request_without_receipt(self):
        self.journal.remember_request(1, 2, MESSAGE, digest(BODY), BODY)
        with self.assertRaisesRegex(Reject, "MESSAGE_CONFLICT"):
            self.offer()
        self.assertIsNone(self.box.waiting)
        self.assertIsNone(self.flow.pending)

    def test_local_destination_change_discards(self):
        self.wait_for_route()
        self.flow.destination = 1
        with self.assertRaises(Reject):
            self.box.wake(AT+1, **self.current)
        self.discarded()

    def test_start_rejection_cannot_requeue(self):
        self.wait_for_route()
        with patch.object(self.flow, "initial", return_value=ROUTE), \
                patch.object(self.flow, "start", side_effect=Reject("NO_AUTHORIZED_ROUTE")):
            with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
                self.box.wake(AT+1, **self.current)
        self.discarded()


if __name__ == "__main__":
    unittest.main()
