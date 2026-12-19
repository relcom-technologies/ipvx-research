"""Connect the local decision to the authenticated in-memory IXO3 fixture."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-006")]
from exchange import MemoryCircuit, OfflineControl
from mesh import elapsed
from topology import check, connection
from bcp.wire import require
from choice import choose_pair, offers
from select_path import admitted


class LocalOpening(OfflineControl):
    """Keep 42 fixture actors separate from the topology-independent selector."""

    def __init__(self, source, stack):
        super().__init__(source, MemoryCircuit(), stack)
        self.report["schema"] = "STREAM-013/control/1"
        self.selected = ()
        self._return = []
        self._last_read = 0

    def options(self, at):
        require(type(at) is int and at >= self._last_read, "TIME_UNTRUSTED")
        # A read that discovers no routes still advances the clock.
        self._last_read = at
        a, b = self.source, 3-self.source
        return offers(self.cores[a], destination=b, up=self.up(a),
                      forward=(connection(a, b), 1), reverse=(connection(b, a), 1),
                      **elapsed(at))

    def _confirm(self, at, lanes):
        current = {route: mask for mask, route in self.options(at)}
        for lane in lanes:
            require(current.get(self.selected[lane], 0) & (1 << lane), "NO_AUTHORIZED_ROUTE")

    def opening_route(self, lane, picked, size, paths):
        check(size == 144 and lane == len(paths), "opening request")
        if lane == 0:
            self.selected = choose_pair(self.options(picked))
        else:
            check(paths == [self.selected[0].nodes], "first path changed")
            self._confirm(picked, (0, 1))
        return self.selected[lane]

    def deliver(self, route, kind, message, request, plain):
        result = super().deliver(route, kind, message, request, plain)
        if kind == 6:
            self._return.append((route, result[2]))
            self._confirm(self.us(), (0, 1))
            for lane in range(len(self._return)):
                self._confirm_return(lane)
        return result

    def _confirm_return(self, lane):
        # Only the peer checks its actual return advertisement. Another
        # eligible edge with the same two nodes cannot replace a bound rule.
        route, sessions = self._return[lane]
        nodes = route.nodes
        a, b = nodes[0], nodes[-1]
        policy = (connection(a, b), 1)
        peer = self.cores[a]
        choices = admitted(peer, destination=b, connection=policy, up=self.up(a),
                           traffic=1, size=(154, 186)[lane], via=nodes, **elapsed(self.us()))
        require(route in choices, "NO_AUTHORIZED_ROUTE")
        peer.state.authorize_path(nodes, route.edges, connection=policy, traffic=1,
                                  size=60, max_hops=route.hops)
        for src, dst, session in zip(nodes[:-1], nodes[1:], sessions, strict=True):
            require(self.session.get((src, dst)) == session == self.session.get((dst, src)),
                    "NO_AUTHORIZED_ROUTE")

    def renew(self, index):
        """Refresh a bound route only. No stream grant is minted here."""
        check(type(index) is int and index in (0, 1) and len(self.paths) == 2, "path index")
        nodes = self.paths[index]
        check(nodes == self.selected[index].nodes, "changed route")
        start = self.us()
        self._confirm(start, (index,))
        self._confirm_return(index)
        self._announce(nodes[::-1])
        self._announce(nodes)
        self._confirm(self.us(), (index,))
        self._confirm_return(index)
        self.report["renewals"].append(dict(index=index, start_us=start, end_us=self.us()))
        return start
