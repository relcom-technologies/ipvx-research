"""Use the STREAM-015 in-memory file and pipe, with no wall-clock waits."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stream-015"))
import test_renew_python as prior
from test_renew_python import BODY, DIGEST, FIRST, Pipe, peer, wire


END = 6_700_000


def retry():
    pipe = Pipe()
    pipe.grant(2_600_000)
    return pipe


class FinalRetry(unittest.TestCase):
    exercise = prior.RenewSender.exercise

    def outcome(self, pipe, at):
        events = self.exercise(pipe)
        self.assertEqual([e["op"] for e in events], ["renew", "granted", "batch", "unconfirmed"])
        self.assertEqual(events[0], prior.RENEW)
        self.assertEqual(events[1], dict(prior.GRANT, op="granted", at=2_600_000))
        batch = events[2]
        self.assertEqual((batch["lane"], batch["first"], len(batch["frames"]),
                          batch["at"], batch["deadline"]), (1, FIRST, 2, 5_000_400, 7_000_400))
        self.assertEqual(events[-1], dict(op="unconfirmed", lane=1, first=FIRST, at=at))
        self.assertEqual(pipe.now, at)

    def test_silence_stalled_line_and_queued_boundary_input(self):
        for extra in ([], [(END-3, b'{"op":"ack"')], [(END, b"bad\n")],
                      [(END-5, b'{"op":'), (END, b"bad}\n")]):
            with self.subTest(extra=extra):
                pipe = retry()
                pipe.lines.extend(extra)
                self.outcome(pipe, END)

    def test_ack_exclusive_boundary(self):
        for at in (END-1, END, END+1):
            with self.subTest(at=at):
                pipe = retry()
                pipe.ack(at, 1)
                if at < END:
                    events = self.exercise(pipe)
                    self.assertEqual(events[3:], [
                        dict(op="accepted", at=at, end=len(BODY), digest=DIGEST.hex()),
                        dict(done=True)])
                else:
                    self.outcome(pipe, END)

    def test_time_spent_verifying_counts_before_sequence_commit(self):
        for decision in (END-1, END, END+100):
            with self.subTest(decision=decision):
                pipe = retry()
                pipe.ack(END-2, 1)
                checked = []
                original = peer.Direction.unseal

                def verify(direction, total, raw):
                    result = original(direction, total, raw)
                    if pipe.now == END-2:
                        checked.append(direction)
                        pipe.now = decision
                    return result

                with patch.object(peer.Direction, "unseal", verify):
                    if decision < END:
                        events = self.exercise(pipe)
                        self.assertEqual(events[-2]["at"], decision)
                        self.assertEqual(events[-1], dict(done=True))
                    else:
                        self.outcome(pipe, decision)
                self.assertEqual([rx.frames for rx in checked], [int(decision < END)])

    def test_invalid_input_and_eof_before_expiry_are_errors(self):
        pipe = retry()
        rx = pipe.ports[1].rx
        ack = dict(op="ack", lane=1, frame=rx.seal(len(BODY), FIRST, len(BODY), DIGEST).hex())
        wrong_digest = rx.seal(len(BODY), FIRST, len(BODY), bytes(32))
        for raw in (b"", b"bad\n", wire(dict(ack, frame=wrong_digest.hex())), wire(dict(ack, frame="00")),
                    wire(dict(ack, lane=True)), wire(dict(ack, lane=0)),
                    wire(dict(ack, now=0)), wire(prior.GRANT)):
            with self.subTest(input=raw[:32]):
                pipe = retry()
                pipe.lines.append((END-1, raw))
                events = self.exercise(pipe, fails=True)
                self.assertEqual([e["op"] for e in events], ["renew", "granted", "batch"])
                self.assertEqual(pipe.now, END-1)

    def test_earlier_ack_deadline_and_actual_batch_offset(self):
        control = Mock()
        control.line.return_value = None
        control.now.return_value = 6_000_019
        sender = SimpleNamespace(first=peer.BATCH, deadline=6_000_000)
        events = []
        with patch.object(peer, "reply", events.append):
            result = peer.final_retry_ack(sender, [None, SimpleNamespace(until=END)], control)
        control.line.assert_called_once_with(sender.deadline)
        self.assertIsNone(result)
        self.assertEqual(events, [dict(op="unconfirmed", lane=1, at=6_000_019, first=peer.BATCH)])

    def test_other_modes_and_first_attempt_on_alternate_keep_old_error(self):
        pipe = retry()
        events = self.exercise(pipe, mode="file-send", fails=True)
        self.assertEqual([e["op"] for e in events], ["granted", "batch"])

        # A timeout on the first batch switches all subsequent sends to
        # lane 1. Its final batch is a first attempt, not a final retry.
        pipe = Pipe()
        pipe.lines.clear()
        for first in range(0, FIRST, peer.BATCH):
            pipe.ack(1_000_100, 1, first)
        self.exercise(pipe, fails=True)
        last = pipe.events[-1]
        self.assertEqual((last["op"], last["lane"], last["first"]), ("batch", 1, FIRST))
