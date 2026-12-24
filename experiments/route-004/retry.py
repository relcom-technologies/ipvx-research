"""A bounded local policy for one outstanding logical request per flow."""
from dataclasses import dataclass
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE.parent/"route-001")]
from bcp.wire import digest, require, uint
from select_path import choose

WAIT = 1_000_000
LIMIT = 2_000_000
HOLD = 2_000_000


@dataclass(frozen=True)
class Pending:
    message: bytes
    digest: bytes
    size: int
    original: tuple
    sent: int
    retry: tuple = ()


class Flow:
    """Use under the same lock as the local BCP core, journal and link view.

    Time is monotonic microseconds since the same origin as the sessions.
    Only a local signal from the authenticated BCP receive path can finish
    a message. The destination need not infer whether any relay failed.
    """

    def __init__(self, core, destination, connection):
        self.core = core
        self.destination = destination
        self.connection = connection
        self.last = 0
        self.pending = None
        self.avoid = None
        self.until = 0

    def _time(self, at):
        require(type(at) is int and self.last <= at, "TIME_UNTRUSTED")
        self.last = at

    def _pick(self, at, size, avoid, up, now, clock_trusted):
        return choose(self.core, destination=self.destination, connection=self.connection,
                      up=up, traffic=0, size=size, now=now, monotonic=at/1e6,
                      clock_trusted=clock_trusted, disjoint_from=avoid)

    def initial(self, at, size, **current):
        self._time(at)
        require(self.pending is None, "POLICY_DENIED")
        return self._pick(at, size, self.avoid if at < self.until else None, **current)

    def _recorded(self, message):
        key = uint(self.core.local_nft, 32), message
        row = self.core.journal.db.execute(
            "SELECT phase FROM receipts WHERE source=? AND message=?", key).fetchone()
        return row is not None and row[0] in (1, 2)

    def start(self, at, path, message, plaintext):
        self._time(at)
        require(self.pending is None and type(path) is tuple and len(path) >= 2 and
                path[0] == self.core.local_nft and
                path[-1] == self.destination and not self._recorded(message), "POLICY_DENIED")
        rh = digest(plaintext)
        self.core.journal.remember_request(path[0], path[-1], message, rh, plaintext)
        self.pending = Pending(message, rh, len(plaintext)+16, path, at)

    def retry(self, at, **current):
        self._time(at)
        p = self.pending
        require(p is not None and not p.retry, "POLICY_DENIED")
        require(at-p.sent >= WAIT, "POLICY_DENIED")
        # A retry decision is single use, including a rejected selection.
        self.pending = None
        require(at-p.sent < LIMIT, "EXPIRED")
        require(not self._recorded(p.message), "POLICY_DENIED")
        route = self._pick(at, p.size, p.original, **current)
        self.pending = Pending(p.message, p.digest, p.size, p.original, p.sent, route.nodes)
        return route

    def finish(self, at, received):
        self._time(at)
        p = self.pending
        require(p is not None and received.action == "DELIVER" and
                received.disposition == "RECEIPT" and received.frame.kind == 6, "INVALID_PAYLOAD")
        f = received.frame.fields
        require((f["source"], f["destination"], f["message"], f["request_hash"]) ==
                (self.destination, self.core.local_nft, p.message, p.digest) and
                self._recorded(p.message), "INVALID_PAYLOAD")
        self.pending = None
        # A late original reply can complete the request. It cannot prove
        # that the disjoint path worked or extend its hold period.
        if p.retry and f["path"] == p.retry[::-1] and at <= p.sent+LIMIT:
            self.avoid, self.until = p.original, at+HOLD
        return at <= p.sent+LIMIT


def response(core, connection, forward, size, **context):
    """The receiving endpoint independently authorizes the return route."""
    return choose(core, destination=forward[0], connection=connection, traffic=1,
                  size=size, via=forward[::-1], **context)
