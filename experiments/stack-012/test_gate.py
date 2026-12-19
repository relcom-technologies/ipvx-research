"""Exercise the relay gate with a local source, packet queue and sink."""
from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gate import Gate


class RelayGate(unittest.TestCase):
    def setUp(self):
        self.code, self.seq, self.locked = "ACTIVE", 2, False
        self.head = bytes(range(32))
        self.current = SimpleNamespace(identity=self.head)
        self.writes = []
        self.source = SimpleNamespace(observation=self.observe)
        self.relay = SimpleNamespace(queue={}, current=lambda: self.current,
                                     clock=lambda: dict(now=100, monotonic=1, clock_trusted=True), send=self.write)
        self.gate = Gate(self.source, self.relay, Mock(side_effect=self.admit))
        # Real DATA frames and sessions are exercised in test_pending.py.
        self.gate._pending = Mock(return_value=None)

    @contextmanager
    def observe(self, send, now, *, trusted):
        self.assertEqual((now, trusted), (100, True))
        self.assertFalse(self.locked)
        self.locked = True
        try:
            head = self.head.hex() if self.code == "ACTIVE" else ""
            binding = ("seed", self.seq, "tail", head) if head else None
            yield dict(code=self.code, head=head), binding
        finally:
            self.locked = False

    def admit(self, raw):
        self.assertTrue(self.locked)
        self.relay.queue[1] = (1, raw)
        return {"ticket": 1}

    def write(self, ticket):
        self.assertTrue(self.locked)
        self.writes.append(self.relay.queue.pop(ticket["ticket"]))

    def queue(self):
        self.assertEqual(self.gate.receive(None, b"frame"), ("QUEUED", 1))

    def assert_drained(self):
        self.assertFalse(self.locked)
        self.assertEqual(self.relay.queue, {})
        self.assertEqual(self.gate.tickets, {})

    def test_single_use(self):
        self.queue()
        self.assertEqual(self.gate.transmit(None, 1), "SENT")
        self.assertEqual(self.gate.transmit(None, 1), "NO_TICKET")
        self.assertEqual(self.writes, [(1, b"frame")])
        self.assert_drained()

    def test_bad_monotonic_time(self):
        for invalid in (0, False, float("nan"), float("inf")):
            self.queue()
            with patch.object(self.relay, "clock", return_value=dict(now=100, monotonic=invalid,
                                                                    clock_trusted=True)):
                self.assertEqual(self.gate.transmit(None, 1), "REJECT")
            self.assert_drained()
        self.assertEqual(self.writes, [])

    def test_boolean_cannot_stand_for_ticket_one(self):
        self.queue()
        self.assertEqual(self.gate.transmit(None, True), "NO_TICKET")
        self.assertEqual(self.writes, [])
        self.assertEqual(self.gate.transmit(None, 1), "SENT")
        self.assertEqual(self.writes, [(1, b"frame")])
        with patch.object(self.gate, "admit", return_value={"ticket": True}):
            self.relay.queue[1] = (1, b"frame")
            with self.assertRaisesRegex(ValueError, "unexpected ticket"):
                self.gate.receive(None, b"frame")
        self.assert_drained()

    def test_replaced_frame_or_peer(self):
        for changed in ((1, b"other"), (2, b"frame"), (True, b"frame"), (1, bytearray(b"frame"))):
            with self.subTest(changed=changed):
                self.queue()
                self.relay.queue[1] = changed
                self.assertEqual(self.gate.transmit(None, 1), "STALE")
                self.assert_drained()
        self.assertEqual(self.writes, [])

    def test_new_sequence_with_same_head(self):
        self.queue()
        self.seq += 1
        self.assertEqual(self.gate.transmit(None, 1), "STALE")
        self.assert_drained()
        self.assertEqual(self.writes, [])

    def test_refusal_blocks_both_paths(self):
        for reason in ("MISMATCH", "STORAGE", "WAIT_SYNC", "REJECT"):
            with self.subTest(reason=reason):
                self.code = "ACTIVE"
                self.current.identity = self.head
                self.queue()
                self.gate.admit.reset_mock()
                if reason == "MISMATCH":
                    self.current.identity = bytes(32)
                else:
                    self.code = reason
                self.assertEqual(self.gate.transmit(None, 1), reason)
                self.assertEqual(self.gate.receive(None, b"fresh"), (reason, None))
                self.gate.admit.assert_not_called()
                self.assert_drained()
        self.assertEqual(self.writes, [])

    def test_failure_drops_the_old_binding_and_propagates(self):
        for owner, name in ((self.relay, "clock"), (self.source, "observation"),
                            (self.relay, "current"), (self.gate, "admit"), (self.relay, "send")):
            with self.subTest(name=name):
                self.gate.discard()
                self.queue()
                failure = OSError(name)
                with patch.object(owner, name, side_effect=failure), self.assertRaises(OSError) as exc:
                    if name == "admit":
                        self.gate.receive(None, b"fresh")
                    else:
                        self.gate.transmit(None, 1)
                self.assertIs(exc.exception, failure)
                self.assert_drained()
                self.assertEqual(self.gate.transmit(None, 1), "NO_TICKET")
        self.assertEqual(self.writes, [])
