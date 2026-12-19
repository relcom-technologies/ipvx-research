"""Participant-local, authenticated synthetic reader and a one-frame output queue."""
from hashlib import sha256
from pathlib import Path
import sys
from types import SimpleNamespace


HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-017")]
import model18 as contract
import registry17 as fixture
from bcp.wire import Reject
from reader import WindowReader
from renewal import rules, policy
from topology import check, NOW, PROFILE

MODES = ("steady", "last", "fraction", "stale", "drift", "read-data",
         "read-ack", "read-rx", "read-tx", "notice-data", "notice-ack")
CASES = tuple((source, mode) for source in (2, 1) for mode in MODES)
TARGETS = {"read-ack": 3, "notice-ack": 3, "read-rx": 7, "read-tx": 0}
RETRY = 8_600_000


def authorize(view, path):
    for side, nodes in enumerate((path, path[::-1])):
        for size in ((144, 1308), (186, 60))[side]:
            view.authorize_path(nodes, rules(nodes), epochs=(1,)*8, connection=policy(nodes),
                                traffic=side, size=size, max_hops=7)


class Source:
    """One view constructed from fixed lab data, with no external transport."""
    def __init__(self, source, contexts, signed):
        self.source, self.contexts = source, contexts
        self.el = self
        self.binding = SimpleNamespace(profile=PROFILE)
        self.base = fixture.state(source, "before")
        self.base_signature = signed
        self.notice = None
        self.unavailable = False

    def batch(self, entries, timeout):
        check(entries == [("eth_syncing", [])] and timeout == 3.0, "unexpected probe")
        return [False]

    def read(self, selection, *, now, clock_trusted, packet_checkpoint, confirmed_core_checkpoint):
        check(selection == self.contexts and clock_trusted is True and confirmed_core_checkpoint is None
              and packet_checkpoint == self.base.packet.checkpoint, "different local selection")
        if self.unavailable:
            raise OSError("fixture read unavailable")
        view, raw = self.base, self.base_signature
        if self.notice is not None:
            view, raw = fixture.withdrawal(view, self.source), self.notice
        fixture.authenticate(raw, view, self.source, self.contexts)
        view.check(PROFILE, packet_checkpoint, now)
        return SimpleNamespace(view=view)


class Reader(WindowReader):
    # The lab provides exact nanoseconds. Retain the NET-001-L read and failure paths.
    def _time(self, clock_trusted):
        return self._fence.sample_ns(self.tick, self.utc, clock_trusted=clock_trusted)


class Local:
    def __init__(self, index, contexts, nodes, row, process):
        self.index, self.row = index, row
        self.language, self.child = process
        self.path = tuple(nodes)
        self.source = Source(row["source"], contexts, row["base"])
        self.reader = Reader(self.source, contexts)
        self.scope = contexts[1]
        self.stamp = self.source.base.packet.checkpoint.timestamp
        self.origin = 3*10**18-index*3*10**17+index*97
        self.delta = 0
        self.expiry = 0
        self.closed = False
        self.pending = None

    def change(self, mode):
        self.source.unavailable = mode.startswith("read-")
        if mode.startswith("notice-"):
            self.source.notice = self.row["withheld"]
            check(self.source.notice is not None, "missing notice")
        adjust = self.index*100
        self.delta = {"last": 359_679_000+adjust, "fraction": 359_679_001+adjust,
                      "stale": 359_680_000+adjust, "drift": 5_000_000_001}.get(mode, 0)

    def consult(self, force):
        reader = self.reader
        try:
            if force:
                reader.poll(clock_trusted=True, packet_checkpoint=self.source.base.packet.checkpoint)
            view = reader.current(clock_trusted=True)
            authorize(view, self.path)
            check(view.latest.checkpoint == self.source.base.packet.checkpoint, "unexpected revision")
            ceiling = reader._fence.worker_limit_us(view, self.origin)
            return "OK", ceiling
        except Reject as err:
            return err.code, 0

    def submit(self, op, now, *, until=0, token=contract.ZERO, refresh=False):
        tick = self.origin+now*1000
        wall = NOW*10**9+(fixture.BASE+now)*1000-self.index*100+self.delta
        self.reader.tick, self.reader.utc = tick, wall
        if self.closed:
            check(op == contract.OBSERVE, "attempted reuse")
            result, limit = "CLOSED", 0
        else:
            result, limit = self.consult(refresh)
            if refresh:
                self.row["reads"].append([self.index, now, result])
        # Age and rounding are evaluated by the native clock itself.
        # An unauthenticated response or any other failed mandatory read
        # cannot establish a current view. Keep the precise local reason.
        status, code = {"CLOSED": (0, 8), "OK": (0, 0), "STATE_STALE": (0, 6),
                        "POLICY_DENIED": (2, 5), "TIME_UNTRUSTED": (3, 3)}.get(result, (1, 4))
        sample = contract.Sample(tick, wall, self.stamp, self.stamp, self.scope)
        command = sample.request(op, status=status, until=until, token=token)
        check(self.child.stdin.write(command) == len(command), "short queue command")
        self.child.stdin.flush()
        reply = self.child.stdout.read(contract.ANSWER.size)
        self.row["logs"].append([self.index, self.language, command.hex(), reply.hex()])
        check(len(reply) == contract.ANSWER.size, "missing decision")
        expiry = 0 if code else (until or min(self.expiry, limit))
        echo = token if not code and op == contract.RELEASE else contract.ZERO
        check(reply == contract.ANSWER.pack(b"IXA1", op, code, 0, limit, expiry, echo),
              "local and native decisions differ")
        self.closed, self.expiry = bool(code), expiry
        if code:
            self.pending = None
            return False
        check(now < expiry <= limit, "local lease is not current")
        return True

    def stage(self, raw):
        check(self.pending is None and type(raw) is bytes and 14 <= len(raw) <= 1514,
              "queue occupied or invalid frame")
        digest = sha256(raw).digest()
        check(self.submit(contract.HOLD, RETRY, token=digest), "unexpected hold refusal")
        self.pending = (raw, digest)

    def release(self, now, change=None):
        raw, token = self.pending
        if change is not None:
            self.change(change)
        check(token == sha256(raw).digest(), "queued bytes changed")
        accepted = self.submit(contract.RELEASE, now, token=token, refresh=change is not None)
        self.pending = None
        return raw if accepted else None

    def finish(self):
        check(self.pending is None, "queue not drained")
        self.child.stdin.close()
        check(self.child.wait(timeout=1) == 0 and not self.child.stdout.read(1), "native exit")
