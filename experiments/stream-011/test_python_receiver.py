"""Drive auto7 with a simulated pipe and clock, including timer/line ties."""
from contextlib import nullcontext
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

PORTS = Path(__file__).resolve().parents[1]/"interop-008"/"ports"
sys.path.insert(0, str(PORTS))
import peer
from fixture import CHUNK, GRANT, config, fixtures
from test_tail import BODY, DIGEST, FIRST, LastHop, SIZE

# Let serialization and flushing take some time on the last primary frame.
PRIMARY = 100
SUBMITTED = PRIMARY + 7
LIMIT = SUBMITTED + 7_000_000


def wire(value):
    return json.dumps(value).encode()+b"\n"


class Pipe:
    def __init__(self):
        paths, keys = fixtures("go", bytes(range(16)))
        init = config("go", False, paths, keys)
        init.update(total=SIZE, sha256=DIGEST.hex())
        self.hops = [LastHop(p, k) for p, k in zip(paths, keys, strict=True)]
        self.lines = [(0, wire(init)), (0, wire(dict(op="start")))]
        self.now = 0
        self.events = []

    def data(self, at, lane, offset):
        self.lines.append((at, wire(dict(op="data", lane=lane,
                                         frames=[self.hops[lane].seal(offset)]))))

    def primary(self):
        for offset in range(0, SIZE, CHUNK):
            self.data(PRIMARY, 0, offset)

    def renew(self, until):
        self.lines.append((3_200_000, wire(dict(op="grant", lane=1, until=until))))

    def select(self, read, write, error, timeout):
        until = self.now + round(timeout*1_000_000)
        if self.lines and self.lines[0][0] <= until:
            return read, [], []
        self.now = until
        return [], [], []

    def read(self, fd, size):
        at, line = self.lines.pop(0)
        self.now = max(at, self.now)
        if len(line) > size:
            self.lines.insert(0, (at, line[size:]))
        return line[:size]

    def write(self, text, *, flush):
        event = json.loads(text)
        if event.get("lane") == 0 and event.get("p") == SIZE:
            self.now = SUBMITTED
        self.events.append(event)


class PythonReceiver(unittest.TestCase):
    def exercise(self, pipe, *, fails=False):
        with TemporaryDirectory() as work:
            target = Path(work)/"received"
            with patch.object(peer.sys, "argv", ["peer.py", "auto7"]), \
                    patch.object(peer, "open", lambda name, *a, **k: open(Path(work)/name, *a, **k),
                                 create=True), \
                    patch.object(peer, "print", pipe.write, create=True), \
                    patch.object(peer.os, "read", pipe.read), \
                    patch.object(peer.select, "select", pipe.select), \
                    patch.object(peer.time, "monotonic_ns", lambda: pipe.now*1000), \
                    (self.assertRaises(ValueError) if fails else nullcontext()):
                peer.run()
            self.assertEqual(pipe.events[0], {"ready": True})
            if len(pipe.events) > 1:
                self.assertEqual(target.read_bytes(), BODY)
                self.assertEqual(pipe.events[34]["at"], PRIMARY)
                self.assertEqual(pipe.events[35], dict(op="sealed", at=SUBMITTED, limit=LIMIT))
                self.assertEqual(pipe.events[-1] == {"done": True}, not fails)

    def test_exclusive_bound_and_ties(self):
        for grant in (6_700_000, LIMIT, 7_500_000):
            cutoff = min(grant, LIMIT)
            for delta in (-1, 0, 1):
                with self.subTest(grant=grant, delta=delta):
                    pipe = Pipe()
                    pipe.primary()
                    pipe.renew(grant)
                    pipe.data(cutoff-2, 1, FIRST)
                    pipe.data(cutoff+delta, 1, FIRST+CHUNK)
                    self.exercise(pipe, fails=delta >= 0)
                    self.assertEqual(pipe.events[37], dict(op="data", lane=1, at=cutoff-2,
                                                           p=FIRST+CHUNK, f=SIZE, matches=1, ack=""))
                    if delta < 0:
                        self.assertEqual(pipe.hops[1].read(pipe.events[38]), (FIRST, SIZE, DIGEST))
                        self.assertEqual(pipe.events[39], dict(op="closed", reason="retry",
                                                               at=cutoff-1, partial=False))
                    else:
                        reason = "limit" if cutoff == LIMIT else "grant"
                        self.assertEqual(pipe.events[38:], [
                            dict(op="closed", reason=reason, at=cutoff, partial=True)])

    def test_quiet_or_stalled_line(self):
        for until in (GRANT, 7_500_000):
            for partial in (False, True):
                with self.subTest(until=until, partial=partial):
                    pipe = Pipe()
                    pipe.primary()
                    if until > GRANT:
                        pipe.renew(until)
                    if partial:
                        pipe.data(3_500_000, 1, FIRST)
                        pipe.lines.append((3_500_001, b'{"op":"data"'))
                    self.exercise(pipe, fails=partial)
                    self.assertEqual(pipe.events[-1 if partial else -2],
                                     dict(op="closed", reason="grant" if until < LIMIT else "limit",
                                          at=min(until, LIMIT), partial=partial))

    def test_time_spent_authenticating_or_preparing_ack(self):
        for step in ("unseal", "seal", "serialize"):
            for grant in (6_700_000, 7_500_000):
                with self.subTest(step=step, grant=grant):
                    pipe = Pipe()
                    pipe.primary()
                    pipe.renew(grant)
                    cutoff = min(grant, LIMIT)
                    pipe.data(cutoff-2, 1, FIRST)
                    pipe.data(cutoff-1, 1, FIRST+CHUNK)
                    target, attr = (peer.json, "dumps") if step == "serialize" else (peer.Port, step)
                    original = getattr(target, attr)

                    def slow(*args, **kwargs):
                        result = original(*args, **kwargs)
                        if pipe.now == cutoff-1:
                            pipe.now = cutoff
                        return result

                    with patch.object(target, attr, slow):
                        self.exercise(pipe, fails=True)
                    self.assertEqual(pipe.events[37:], [dict(op="data", lane=1, at=cutoff-2,
                                                             p=FIRST+CHUNK, f=SIZE, matches=1, ack="")])

    def test_no_external_clock_or_extra_controls(self):
        grant = dict(op="grant", lane=1, until=4_200_000)
        for msg in (dict(op="finish"), dict(op="timeout"), dict(grant, lane=True),
                    dict(grant, lane=0), dict(grant, now=0), dict(grant, until=None),
                    dict(grant, until=GRANT), dict(grant, until=4_500_001),
                    dict(grant, until=4_200_000.0)):
            with self.subTest(message=msg):
                pipe = Pipe()
                pipe.lines.append((0, wire(msg)))
                self.exercise(pipe, fails=True)
                self.assertEqual(pipe.events, [{"ready": True}])

    def test_deadline_before_completion_or_renewal(self):
        pipe = Pipe()
        self.exercise(pipe, fails=True)
        self.assertEqual(pipe.now, GRANT)
        pipe = Pipe()
        pipe.primary()
        pipe.lines.append((GRANT, wire(dict(op="grant", lane=1, until=7_000_000))))
        self.exercise(pipe)
        self.assertEqual(pipe.events[36:], [
            dict(op="closed", at=GRANT, reason="grant", partial=False), dict(done=True)])
