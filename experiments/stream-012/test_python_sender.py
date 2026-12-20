"""Exercise the sender acceptance instant with a fake clock and real ACK frames."""
from contextlib import nullcontext
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"interop-008"/"ports"))
import peer
from fixture import BATCH, GRANT, TOTAL, config, fixtures


def setup():
    init = config("python", True, *fixtures("python", bytes(range(16))))
    sender = peer.Sender(bytes.fromhex(init["seed"]), bytes.fromhex(init["sha256"]))
    ports = [peer.Port(row, node, True, TOTAL)
             for row, node in zip(init["lanes"], peer.NEIGHBOURS, strict=True)]
    return sender, ports


def ack(port, lane, first, body=b""):
    # Simulate the last return hop at the sequence expected by this sender.
    raw = port.rx.seal(TOTAL, first, min(first+BATCH, TOTAL), body)
    return dict(op="ack", lane=lane, frame=raw.hex())


class Clock:
    def __init__(self, commands):
        self.commands = iter(commands)

    def start(self):
        self.at = 0

    def now(self):
        return self.at

    def read(self, deadline):
        self.at, message = next(self.commands)
        return message


class PythonSender(unittest.TestCase):
    def test_final_ack_decision_after_digest(self):
        for lane, until in ((0, GRANT), (0, 6_000_000), (1, 6_700_000), (1, 7_500_000)):
            for delta in (-1, 0, 1):
                with self.subTest(lane=lane, until=until, delta=delta):
                    self.final(lane, until, delta)

    def final(self, lane, until, delta):
        sender, ports = setup()
        first = TOTAL-1
        for offset in range(0, first, BATCH):
            sender.process("send", 0, ports, {})
            sender.process("ack", 0, ports, ack(ports[0], 0, offset))
        self.assertEqual(sender.first, first)
        deadline = 7_000_000 if lane else 5_000_000
        cutoff = min(until, deadline)
        events = []
        if until != GRANT:
            events.append((3_200_000, dict(op="grant", lane=lane, until=until)))
        if lane:
            events.append((5_000_000, None))
        events.append((cutoff-2, ack(ports[lane], lane, first, sender.digest)))
        clock = Clock(events)
        rx = ports[lane].rx
        count = rx.frames

        class TimedDigest(bytes):
            def __eq__(self, other):
                matches = super().__eq__(other)
                clock.at = cutoff+delta
                return matches

        sender.digest = TimedDigest(sender.digest)
        output = []
        with patch.object(peer, "reply", output.append), \
                (self.assertRaises(ValueError) if delta >= 0 else nullcontext()):
            peer.auto_send(sender, ports, clock)
        self.assertEqual(clock.at, cutoff+delta)
        self.assertEqual(sender.lane, lane)
        accepted = [item for item in output if item.get("op") == "accepted"]
        if delta < 0:
            self.assertEqual(accepted, [dict(op="accepted", at=cutoff-1, end=TOTAL,
                                             digest=sender.digest.hex())])
            self.assertEqual(output[-1], {"done": True})
            self.assertEqual((sender.first, sender.waiting, sender.deadline, rx.frames),
                             (TOTAL, False, None, count+1))
        else:
            self.assertEqual(accepted, [])
            self.assertNotIn({"done": True}, output)
            self.assertEqual((sender.first, sender.waiting, sender.deadline, rx.frames),
                             (first, True, deadline, count))

    def test_intermediate_ack_exclusive_bound(self):
        for lane in (0, 1):
            for delta in (-1, 0, 1):
                with self.subTest(lane=lane, delta=delta):
                    sender, ports = setup()
                    sender.process("send", 100, ports, {})
                    if lane:
                        sender.process("timeout", 1_000_100, ports, {})
                        sender.process("send", 1_100_100, ports, {})
                    deadline = 100+(lane+1)*1_000_000
                    self.assertEqual(sender.deadline, deadline)
                    message = ack(ports[lane], lane, 0)
                    clock = Mock(return_value=deadline+delta)
                    with self.assertRaises(ValueError) if delta >= 0 else nullcontext():
                        result = sender.process("ack", deadline-2, ports, message, clock=clock)
                    clock.assert_called_once_with()
                    if delta < 0:
                        self.assertEqual(result, dict(at=deadline-1, end=BATCH, digest=""))
                    else:
                        self.assertEqual((sender.first, sender.waiting, sender.deadline),
                                         (0, True, deadline))

    def test_reject_expired_before_authentication(self):
        for expiry in (500_000, GRANT):
            sender, ports = setup()
            ports[0].until = expiry
            sender.process("send", 0, ports, {})
            message = ack(ports[0], 0, 0)
            with patch.object(ports[0].rx, "unseal", side_effect=AssertionError), \
                    self.assertRaises(ValueError):
                sender.process("ack", min(expiry, sender.deadline), ports, message,
                               clock=Mock(side_effect=AssertionError))

    def test_authenticated_wrong_digest_cannot_reach_commit(self):
        sender, ports = setup()
        sender.first = TOTAL-1
        sender.process("send", 0, ports, {})
        message = ack(ports[0], 0, sender.first, bytes(32))
        with self.assertRaises(ValueError):
            sender.process("ack", 1, ports, message, clock=Mock(side_effect=AssertionError))
        self.assertEqual((sender.first, sender.waiting, sender.deadline, ports[0].rx.frames),
                         (TOTAL-1, True, 5_000_000, 0))
