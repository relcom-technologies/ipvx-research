"""Local boundary tests for the standalone C gate."""

import select
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path


CFLAGS = ["-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", "-pedantic"]
OPEN, EXTEND, HOLD, RELEASE, OBSERVE = range(1, 6)
FORMAT, BINDING, TIME, UNAVAILABLE, REVOKED, EXPIRED, GRANT, CLOSED, QUEUE = range(1, 10)
NS = 1_000_000_000
M, W = 10 * NS, 2_000 * NS
MAX_NS = 4_000_000_000 * NS
CAP, LIMIT = 190_000_000, 4_500_000
ZERO = bytes(32)
SCOPE = bytes(31) + b"\x01"
TOKEN = bytes(range(32))


def request(op, *, m=M, w=W, c=1000, l=1005, u=None, scope=SCOPE, token=None,
            status=0, magic=b"IXG1", reserved=0):
    if u is None:
        u = LIMIT if op == OPEN else 0
    if token is None:
        token = TOKEN if op in (HOLD, RELEASE) else ZERO
    return struct.pack(">4sBBH5Q32s32s", magic, op, status, reserved, m, w,
                       c, l, u, scope, token)


def reply(op, code=0, *, h=0, e=0, token=ZERO):
    return struct.pack(">4sBB2xQQ32s", b"IXA1", op, code, h, e, token)


OPENED = (request(OPEN), reply(OPEN, h=CAP, e=LIMIT))
HELD = (request(HOLD), reply(HOLD, h=CAP, e=LIMIT))
RELEASED = (request(RELEASE), reply(RELEASE, h=CAP, e=LIMIT, token=TOKEN))


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.binary = Path(directory.name) / "gate18"
        source = Path(__file__).with_name("gate18.c")
        subprocess.run(["cc", *CFLAGS, source, "-o", cls.binary], check=True)

    def check(self, *pairs, fragment=b""):
        result = subprocess.run(
            [self.binary], input=b"".join(p[0] for p in pairs) + fragment,
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.returncode, int(bool(fragment)))
        self.assertEqual(result.stdout, b"".join(p[1] for p in pairs))

    def reject(self, bad, code, *prefix):
        self.check(*prefix, (bad, reply(bad[4], code)),
                   (request(255), reply(255, CLOSED)),
                   (request(RELEASE), reply(RELEASE, CLOSED)))

    def test_record_boundaries(self):
        self.check()
        self.check(fragment=b"I")
        self.check(OPENED, HELD, fragment=request(RELEASE)[:-1])
        self.check(OPENED, HELD, RELEASED, HELD, RELEASED)

    def test_replies_flush_before_eof(self):
        with subprocess.Popen([self.binary], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as gate:
            try:
                for wire, expected in (OPENED, (request(OPEN), reply(OPEN, BINDING)),
                                       (request(0), reply(0, CLOSED))):
                    gate.stdin.write(wire)
                    gate.stdin.flush()
                    self.assertTrue(select.select([gate.stdout], [], [], 5)[0])
                    self.assertEqual(gate.stdout.read1(56), expected)
                gate.stdin.close()
                self.assertEqual(gate.wait(timeout=5), 0)
                self.assertEqual(gate.stdout.read(), b"")
            finally:
                if gate.poll() is None:
                    gate.kill()

    def test_format_before_binding_or_time(self):
        for field in (dict(magic=b"IXG2"), dict(reserved=1), dict(reserved=256),
                      dict(status=4), dict(scope=ZERO), dict(token=TOKEN),
                      dict(m=MAX_NS + 1), dict(w=MAX_NS + 1), dict(c=1006),
                      dict(l=4_000_000_001), dict(c=2**64 - 1, l=2**64 - 1)):
            with self.subTest(field=field):
                self.reject(request(OPEN, **field), FORMAT, OPENED)
        for op in (0, 6, 255):
            self.reject(request(op), FORMAT)
        for op in (HOLD, RELEASE):
            self.reject(request(op, token=ZERO), FORMAT)
        for op in (EXTEND, OBSERVE):
            self.reject(request(op, token=TOKEN), FORMAT)
        for op in (HOLD, RELEASE, OBSERVE):
            self.reject(request(op, u=2**64 - 1), FORMAT)

    def test_scope_and_header_binding(self):
        self.reject(request(OBSERVE, status=3), BINDING)
        self.reject(request(OPEN, status=1), BINDING, OPENED)
        for change in (dict(c=999), dict(l=1006), dict(scope=bytes(31) + b"\x02")):
            self.reject(request(RELEASE, status=3, **change), BINDING, OPENED, HELD)

    def test_clock_status_and_future_header(self):
        self.check((request(OPEN, l=2005), reply(OPEN, h=CAP, e=LIMIT)))
        self.reject(request(OPEN, l=2006, w=W + NS - 1, status=1), TIME)
        self.reject(request(OPEN, status=3), TIME)
        self.reject(request(OBSERVE, m=M - 1, status=2), TIME, OPENED)
        self.reject(request(OBSERVE), TIME, OPENED,
                    (request(OBSERVE, m=M + 1), reply(OBSERVE, h=CAP, e=LIMIT)))
        for status, code in ((1, UNAVAILABLE), (2, REVOKED)):
            self.reject(request(OPEN, status=status, c=0, u=0), code)
            self.reject(request(RELEASE, status=status), code, OPENED, HELD)

    def test_offset_checked_against_both_samples(self):
        ok = reply(OBSERVE, h=CAP, e=LIMIT)
        for sign in (-1, 1):
            limit = W + sign * 5 * NS
            edge = (request(OBSERVE, w=limit), ok)
            self.reject(request(OBSERVE, w=limit + sign), TIME, OPENED, edge)
            self.reject(request(OBSERVE, w=W - sign), TIME, OPENED, edge)
            self.check(OPENED, edge, (request(OBSERVE), ok))

    def test_full_width_inputs(self):
        top = 4_000_000_000
        self.check((request(OPEN, m=MAX_NS, w=MAX_NS, c=top, l=top),
                    reply(OPEN, h=CAP, e=LIMIT)))
        negative = (request(OPEN, m=MAX_NS, w=0, c=0, l=0),
                    reply(OPEN, h=CAP, e=LIMIT))
        self.check(negative)
        positive = (request(OPEN, m=0, w=MAX_NS, c=top, l=top),
                    reply(OPEN, h=CAP, e=LIMIT))
        self.reject(request(OBSERVE, m=MAX_NS, w=0, c=top, l=top), TIME, positive)
        self.reject(request(OPEN, u=2**64 - 1), GRANT)
        self.reject(request(EXTEND, u=2**64 - 1), GRANT, OPENED)

    def test_budget_floor_and_rollback(self):
        # C=203 places the cutoff exactly four seconds after the initial W.
        self.reject(request(OPEN, c=199), EXPIRED)
        self.reject(request(OPEN, c=199, w=W + 1), EXPIRED)
        self.reject(request(OPEN, c=199, w=W - 999, u=1), EXPIRED)
        self.check((request(OPEN, c=199, w=W - 1000, u=1), reply(OPEN, h=1, e=1)))
        self.reject(request(OPEN, c=203, u=4_000_001), GRANT)
        self.reject(request(OBSERVE, c=203, m=M + 3 * NS, w=W + 4 * NS), EXPIRED,
                    (request(OPEN, c=203, u=4_000_000),
                     reply(OPEN, h=4_000_000, e=4_000_000)))
        self.check((request(OPEN, c=203, u=4_000_000),
                    reply(OPEN, h=4_000_000, e=4_000_000)),
                   (request(HOLD, c=203, w=W + 1),
                    reply(HOLD, h=3_999_999, e=3_999_999)),
                   (request(RELEASE, c=203),
                    reply(RELEASE, h=3_999_999, e=3_999_999, token=TOKEN)))

    def test_elapsed_expiry_and_grant_boundaries(self):
        for u in (0, LIMIT + 1):
            self.reject(request(OPEN, u=u), GRANT)
        for u in (LIMIT - 1, LIMIT):
            self.reject(request(EXTEND, m=M + NS, u=u), GRANT, OPENED)
        self.reject(request(EXTEND, m=M + 999, u=LIMIT + 1), GRANT, OPENED)
        self.check(OPENED, HELD, (request(OBSERVE), reply(OBSERVE, h=CAP, e=LIMIT)),
                   (request(EXTEND, m=M + 1000, u=LIMIT + 1),
                    reply(EXTEND, h=CAP, e=LIMIT + 1)),
                   (request(RELEASE, m=M + LIMIT * 1000 + 999),
                    reply(RELEASE, h=CAP, e=LIMIT + 1, token=TOKEN)))
        edge = M + LIMIT * 1000
        self.reject(request(EXTEND, m=edge, u=LIMIT + 1), EXPIRED, OPENED)
        self.reject(request(RELEASE, m=edge), EXPIRED, OPENED, HELD)
        self.reject(request(HOLD, m=edge), EXPIRED, OPENED, HELD)

    def test_age_cap_after_many_extensions(self):
        prefix = [OPENED]
        for sec in range(4, 188, 4):
            expiry = sec * 1_000_000 + LIMIT
            prefix.append((request(EXTEND, m=M + sec * NS, w=W + sec * NS, u=expiry),
                           reply(EXTEND, h=CAP, e=expiry)))
        clocks = dict(m=M + 188 * NS, w=W + 188 * NS)
        self.reject(request(EXTEND, u=CAP + 1, **clocks), GRANT, *prefix)
        prefix.append((request(EXTEND, u=CAP, **clocks), reply(EXTEND, h=CAP, e=CAP)))
        prefix.append((request(HOLD, **clocks), reply(HOLD, h=CAP, e=CAP)))
        m, w = M + 190 * NS, W + 190 * NS
        self.check(*prefix, (request(RELEASE, m=m - 1, w=w - 1),
                             reply(RELEASE, h=CAP, e=CAP, token=TOKEN)))
        self.reject(request(RELEASE, m=m, w=w), EXPIRED, *prefix)

    def test_queue_requires_exact_unconsumed_token(self):
        self.reject(request(RELEASE), QUEUE, OPENED)
        self.reject(request(HOLD), QUEUE, OPENED, HELD)
        self.reject(request(RELEASE, token=TOKEN[:-1] + b"\xff"), QUEUE, OPENED, HELD)
        self.reject(request(RELEASE), QUEUE, OPENED, HELD, RELEASED)


if __name__ == "__main__":
    unittest.main()
