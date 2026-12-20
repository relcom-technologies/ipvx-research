"""One unsent 208-byte ROUTE-009 application block per serialized flow."""
from dataclasses import dataclass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"route-004"))
from retry import Flow
from bcp.wire import Reject, require, uint
from select_path import Path as Route


@dataclass(frozen=True)
class _Offer:
    message: bytes
    body: bytes
    deadline: int
    context: tuple


@dataclass(frozen=True)
class Start:
    message: bytes
    body: bytes
    route: Route


class Outbox:
    """Hold the endpoint lock across offer/wake and the resulting send.

    Call wake on a route, state or trust change and on the absolute timer.
    Dispose of the box with the flow. Only a returned Start permits emission.
    Once started, receipt handling and retry belong to Flow.
    """

    def __init__(self, flow: Flow):
        self.flow = flow
        self.waiting = None

    def _context(self):
        flow = self.flow
        core = flow.core
        state = core.state
        require(state is not None, "STATE_UNAVAILABLE")
        return (core.profile, core.local_nft, flow.destination, flow.connection,
                state.packet, state.latest)

    @staticmethod
    def _grant(state, binding, a, b, traffic, size):
        rule, version = binding
        grant = state.packet.connections.get(rule)
        require(grant is not None and grant == state.latest.connections.get(rule)
                and grant.status == 1 and grant.traffic_mask & (1 << traffic) and size <= grant.max_ciphertext
                and (grant.rule, grant.version, grant.source, grant.destination,
                     grant.source_epoch, grant.destination_epoch) ==
                    (rule, version, a.nft, b.nft, a.epoch, b.epoch), "POLICY_DENIED")

    def _check_grants(self, state, a, b, size):
        self._grant(state, self.flow.connection, a, b, 0, size)

    def _can_start(self, route):
        return True

    def offer(self, at, deadline, message, body, *, up, now, clock_trusted):
        require(self.waiting is None and self.flow.pending is None, "POLICY_DENIED")
        require(type(at) is int and at >= self.flow.last, "TIME_UNTRUSTED")
        require(type(deadline) is int and 0 < deadline-at <= 250_000, "EXPIRED")
        require(type(message) is bytes and len(message) == 32 and
                type(body) is bytes and len(body) == 208, "INVALID_PAYLOAD")
        self.waiting = _Offer(message, body, deadline, self._context())
        return self.wake(at, up=up, now=now, clock_trusted=clock_trusted)

    def cancel(self):
        had_work = self.waiting is not None
        self.waiting = None
        return had_work

    def wake(self, at, *, up, now, clock_trusted):
        offer = self.waiting
        if offer is None:
            return None
        # Every exit consumes the slot except an explicitly permitted wait.
        self.waiting = None
        flow = self.flow
        require(type(at) is int and at >= flow.last and type(now) is int and now >= 0
                and clock_trusted is True, "TIME_UNTRUSTED")
        require(at < offer.deadline, "EXPIRED")
        require(flow.pending is None, "POLICY_DENIED")
        size = len(offer.body)+16
        try:
            route = flow.initial(at, size, up=up, now=now, clock_trusted=clock_trusted)
        except Reject as err:
            if err.code != "NO_AUTHORIZED_ROUTE":
                raise
            route = None

        # No eligible path can also mean no permission. Even an empty
        # route cache must observe the saved checkpoint and the grant.
        core = flow.core
        state = core.state
        require(state is not None, "STATE_UNAVAILABLE")
        state.check(core.profile, state.packet.checkpoint, now)
        core.journal.checkpoint(state.latest.checkpoint, state.attestation.latest_extends_saved)
        require(self._context() == offer.context, "POLICY_DENIED")
        a = state.node(core.local_nft, role=1)
        b = state.node(flow.destination, role=1)
        self._check_grants(state, a, b, size)
        require(core.journal.db.execute("SELECT 1 FROM requests WHERE source=? AND message=?",
                                       (uint(a.nft, 32), offer.message)).fetchone() is None,
                "MESSAGE_CONFLICT")
        if route is None or not self._can_start(route):
            self.waiting = offer
            return None
        flow.start(at, route.nodes, offer.message, offer.body)
        return Start(offer.message, offer.body, route)
