"""Exercise renew-send with an in-memory file, simulated pipe and local clock."""
from contextlib import nullcontext
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop-008" / "ports"))
import peer
from fixture import BATCH, CHUNK, config, fixtures


BODY = bytes(range(256)) * 170
DIGEST = sha256(BODY).digest()
FIRST = len(BODY) - 2*CHUNK
RENEW = dict(op="renew", lane=1, at=2_500_000, until=6_700_000)
GRANT = dict(op="grant", lane=1, until=6_700_000)
EXPIRED = dict(op="expired", lane=1, at=4_000_000)


def wire(value):
    return json.dumps(value).encode()+b"\n"


class Pipe:
    def __init__(self, *, gap=100):
        self.init = config("python", True, *fixtures("python", bytes(range(16))))
        del self.init["seed"]
        self.init.update(total=len(BODY), sha256=DIGEST.hex())
        self.init["lanes"].reverse()
        self.ports = [peer.Port(row, row["peer"], True, len(BODY)) for row in self.init["lanes"]]
        self.now = 0
        self.lines = []
        self.events = []
        for i, first in enumerate(range(0, FIRST, BATCH), 1):
            self.ack(i * gap, 0, first)

    def ack(self, at, lane, first=FIRST):
        rx = self.ports[lane].rx
        end = min(first+BATCH, len(BODY))
        raw = rx.seal(len(BODY), first, end, DIGEST if end == len(BODY) else b"")
        rx.record(raw)
        self.lines.append((at, wire(dict(op="ack", lane=lane, frame=raw.hex()))))

    def grant(self, at, **changes):
        self.lines.append((at, wire(dict(GRANT, **changes))))

    def select(self, read, write, error, timeout):
        until = self.now + round(timeout*1_000_000)
        if self.lines and self.lines[0][0] <= until:
            return read, [], []
        self.now = until
        return [], [], []

    def read(self, fd, size):
        at, line = self.lines.pop(0)
        self.now = max(at, self.now)
        return line[:size]

    def write(self, text, *, flush):
        self.events.append(json.loads(text))


class RenewSender(unittest.TestCase):
    def exercise(self, pipe, *, fails=False, mode="renew-send"):
        pipe.lines[:0] = [(0, wire(pipe.init)), (0, wire(dict(op="start")))]
        info = os.stat_result((0o100600, 1, 2, 1, 0, 0, len(BODY), 0, 0, 0))
        files = SimpleNamespace(
            read=pipe.read, path=os.path, stat=lambda path: SimpleNamespace(st_mode=0o40700),
            O_RDONLY=os.O_RDONLY, O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK,
            open=lambda path, flags: 3, close=lambda fd: None,
            fstat=lambda fd: info, lstat=lambda path: info,
            pread=lambda fd, size, pos: BODY[pos:pos+size])
        with patch.object(peer.sys, "argv", ["peer.py", mode]), \
                patch.object(peer, "os", files), \
                patch.object(peer, "print", pipe.write, create=True), \
                patch.object(peer.select, "select", pipe.select), \
                patch.object(peer.time, "monotonic_ns", lambda: pipe.now*1000), \
                (self.assertRaises(ValueError) if fails else nullcontext()):
            peer.run()
        if fails:
            self.assertNotIn(dict(done=True), pipe.events)
        # Skip ready, four primary batches and their ACKs, and the final batch.
        return pipe.events[10:]

    def test_one_request_and_two_chunk_retry(self):
        pipe = Pipe()
        pipe.grant(3_999_999)
        pipe.ack(6_699_999, 1)
        request, granted, retry, accepted, done = self.exercise(pipe)
        self.assertEqual(request, RENEW)
        self.assertEqual(granted, dict(GRANT, op="granted", at=3_999_999))
        self.assertEqual((retry["op"], retry["lane"], retry["at"], retry["deadline"],
                          retry["first"]), ("batch", 1, 5_000_400, 7_000_400, FIRST))
        tx = pipe.ports[1].tx
        for pos, frame in zip(range(FIRST, len(BODY), CHUNK), retry["frames"], strict=True):
            raw = bytes.fromhex(frame)
            self.assertEqual(tx.unseal(len(BODY), raw), (FIRST, pos, BODY[pos:pos+CHUNK]))
            tx.record(raw)
        self.assertEqual(accepted, dict(op="accepted", at=6_699_999, end=len(BODY),
                                        digest=DIGEST.hex()))
        self.assertEqual(done, dict(done=True))

    def test_expiry_beats_silence_partial_line_or_late_command(self):
        for extra in ([], [(1_000_000, b'{"op":')], [(4_000_000, wire(GRANT))],
                      [(4_000_001, wire(GRANT))], [(4_000_000, b"bad\n")]):
            with self.subTest(extra=extra):
                pipe = Pipe()
                pipe.lines.extend(extra)
                self.assertEqual(self.exercise(pipe), [RENEW, EXPIRED])
                self.assertEqual(pipe.now, 4_000_000)

    def test_primary_ack_before_and_after_request(self):
        for at in (2_499_999, 2_500_000, 2_500_001, 3_999_999, 4_000_000):
            with self.subTest(at=at):
                pipe = Pipe()
                pipe.ack(at, 0)
                expected = [RENEW] if at > RENEW["at"] else []
                if at < 4_000_000:
                    expected += [dict(op="accepted", at=at, end=len(BODY), digest=DIGEST.hex()),
                                 dict(done=True)]
                else:
                    expected += [EXPIRED]
                self.assertEqual(self.exercise(pipe), expected)

    def test_expiry_during_request_or_grant_processing(self):
        pipe = Pipe()
        dumps = json.dumps

        def delayed_request(value, **kwargs):
            output = dumps(value, **kwargs)
            if value == RENEW:
                pipe.now = 4_000_000
            return output

        with patch.object(peer.json, "dumps", delayed_request):
            self.assertEqual(self.exercise(pipe), [EXPIRED])

        pipe = Pipe()
        pipe.grant(3_999_999)
        command = peer.command

        def delayed_grant(line):
            result = command(line)
            if result == GRANT:
                pipe.now = 4_000_000
            return result

        with patch.object(peer, "command", delayed_grant):
            self.assertEqual(self.exercise(pipe), [RENEW, EXPIRED])

    def test_request_only_on_final_primary_batch(self):
        pipe = Pipe(gap=700_000)
        self.assertEqual(self.exercise(pipe), [dict(RENEW, at=2_800_000), EXPIRED])
        pipe = Pipe()
        pipe.lines.clear()
        pipe.grant(100)
        self.exercise(pipe, fails=True)
        self.assertEqual(len(pipe.events), 2)

    def test_grant_must_match_one_pending_request(self):
        for changes in (dict(lane=0), dict(lane=True), dict(until=6_700_000.0),
                        dict(until=6_700_001), dict(now=1), dict(op="timeout")):
            with self.subTest(changes=changes):
                pipe = Pipe()
                pipe.grant(2_600_000, **changes)
                self.assertEqual(self.exercise(pipe, fails=True), [RENEW])
        for at in (2_499_999, 2_500_000):
            pipe = Pipe()
            pipe.grant(at)
            self.assertEqual(self.exercise(pipe, fails=True), [])
        pipe = Pipe()
        pipe.grant(2_600_000)
        pipe.grant(2_700_000)
        self.assertEqual(self.exercise(pipe, fails=True),
                         [RENEW, dict(GRANT, op="granted", at=2_600_000)])

    def test_only_alternate_expiry_changes(self):
        for lane, at in ((0, 4_000_000), (1, 6_700_000)):
            with self.subTest(lane=lane):
                pipe = Pipe()
                pipe.grant(2_600_000)
                pipe.ack(at, lane)
                tail = self.exercise(pipe, fails=lane == 0)
                self.assertEqual([event["op"] for event in tail],
                                 ["renew", "granted"] + ["batch", "unconfirmed"]*lane)
                if lane == 1:
                    self.assertEqual(tail[-1], dict(op="unconfirmed", lane=1, at=at, first=FIRST))

    def test_initial_grants_and_legacy_separation(self):
        for lane in (0, 1):
            pipe = Pipe()
            pipe.init["lanes"][lane]["until"] -= 1
            self.exercise(pipe, fails=True)
            self.assertEqual(pipe.events, [])
        pipe = Pipe()
        pipe.grant(2_400_000)
        pipe.ack(5_100_000, 1)
        tail = self.exercise(pipe, mode="file-send")
        self.assertEqual([event.get("op") for event in tail], ["granted", "batch", "accepted", None])
        self.assertEqual(tail[-1], dict(done=True))
