"""Executable oracle for the local record contract. Python standard library only."""
from dataclasses import dataclass
from struct import Struct


REQUEST = Struct(">4sBBHQQQQQ32s32s")
ANSWER = Struct(">4sBBHQQ32s")
ZERO = bytes(32)
SECOND = 10**9
MAX = 4_000_000_000
OPEN, EXTEND, HOLD, RELEASE, OBSERVE = range(1, 6)
OK, FORMAT, BINDING, TIME, UNAVAILABLE, REVOKED, EXPIRED, GRANT, CLOSED, QUEUE = range(10)


@dataclass(frozen=True)
class Sample:
    tick: int
    utc: int
    packet: int
    latest: int
    scope: bytes

    def request(self, op, status=0, until=0, token=ZERO):
        if type(self.scope) is not bytes or type(token) is not bytes or len(self.scope) != 32 or len(token) != 32:
            raise ValueError("fixed width")
        return REQUEST.pack(b"IXG1", op, status, 0, self.tick, self.utc,
                            self.packet, self.latest, until, self.scope, token)


class Model:
    def __init__(self):
        self.opening = None
        self.held = ZERO
        self.expires = 0
        self.closed = False

    def step(self, raw):
        magic, op, status, reserved, m, w, c, l, u, scope, token = REQUEST.unpack(raw)

        def stop(reason):
            self.closed = True
            self.held = ZERO
            return ANSWER.pack(b"IXA1", op, reason, 0, 0, 0, ZERO)

        if self.closed:
            return stop(CLOSED)
        if (magic != b"IXG1" or op not in range(1, 6) or status > 3 or reserved
                or max(m, w) > MAX*SECOND or not c <= l <= MAX or scope == ZERO
                or (u and op not in (OPEN, EXTEND))
                or (token != ZERO) != (op in (HOLD, RELEASE))):
            return stop(FORMAT)
        if self.opening is None:
            if op != OPEN:
                return stop(BINDING)
            self.opening = (scope, c, l)
            self.origin = self.tick = m
            self.first = self.peak = self.offset = w-m
        elif op == OPEN or self.opening != (scope, c, l):
            return stop(BINDING)
        delta = w-m
        if (status == 3 or m < self.tick or l > w//SECOND+5
                or max(abs(delta-self.first), abs(delta-self.offset)) > 5*SECOND):
            return stop(TIME)
        if status:
            return stop(UNAVAILABLE if status == 1 else REVOKED)
        self.tick, self.offset = m, delta
        self.peak = max(self.peak, delta)
        elapsed = (m-self.origin)//1000
        hard = min(190_000_000, ((c+1801)*SECOND-self.peak-self.origin)//1000)
        if elapsed >= hard or (op != OPEN and elapsed >= self.expires):
            return stop(EXPIRED)
        if op in (OPEN, EXTEND):
            if not self.expires < u <= min(hard, elapsed+4_500_000):
                return stop(GRANT)
            self.expires = u
        self.expires = min(self.expires, hard)
        if op == HOLD:
            if self.held != ZERO:
                return stop(QUEUE)
            self.held = token
        if op == RELEASE:
            if token != self.held:
                return stop(QUEUE)
            self.held = ZERO
        return ANSWER.pack(b"IXA1", op, OK, 0, hard, self.expires, token if op == RELEASE else ZERO)


def transcript(raw):
    model = Model()
    n, tail = divmod(len(raw), REQUEST.size)
    replies = [model.step(raw[i*REQUEST.size:(i+1)*REQUEST.size]) for i in range(n)]
    return int(bool(tail)), b"".join(replies)
