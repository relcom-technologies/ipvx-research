"""Signed bidirectional route refresh for one STREAM-021 participant."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"route-005"))
from profile5 import PROFILE, check, connection, edge, elapsed
from topology import path
from bcp.wire import digest, uint
from runners.bcp02.routes import advertise
from select_path import choose


FIRST = 6_400_000
STEP = 1_500_000
TTL = 4_500_000


def nonce(context, k, lane, origin):
    """Bind the signed origin to its IXO3 immutable packet hash and round."""
    check(type(context) is bytes and len(context) == 32 and type(k) is int and k >= 0
          and lane in (0, 1) and origin in (1, 2), "refresh identity")
    return digest(b"IPvX/STREAM-021/refresh\0"+context+uint(k, 8)+bytes([lane, origin]))


def _edges(nodes):
    return tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))


def _window(k, at):
    start = FIRST+k*STEP
    check(type(k) is int and k >= 0 and start <= at < start+1_000_000, "refresh window")
    return elapsed(start)["now"]


class Refresh:
    """Only authenticated CACHE_ROUTE decisions enter refresh()."""

    def init_refresh(self):
        self._round21 = -1
        self._seen21 = {}

    def announce(self, k):
        check(self.n in (1, 2) and set(self.opened) == {0, 1}, "refresh before opening")
        for lane in (0, 1):
            self._wave21(k, lane, self.n, None, self.us())

    def refresh(self, frame, at):
        check(frame.kind == 4 and frame.profile == PROFILE, "refresh frame")
        suffix = frame.fields["path"]
        origin = suffix[-1]
        # Only the two opened paths are eligible, even if discovery learned more.
        lanes = [i for i, nodes in enumerate(self.paths) if self.n in nodes
                 and suffix[0] in nodes and origin in (1, 2) and self.n != origin]
        check(len(lanes) == 1, "unexpected refresh peer")
        self._wave21((at-FIRST)//STEP, lanes[0], origin, frame, at)

    def _wave21(self, k, lane, origin, frame, at):
        issued = _window(k, at)
        check(k >= self._round21 and self.source in (1, 2) and lane in self.opened
              and self.paths[lane] == path((3, 23)[lane], 0, self.source), "refresh path")
        if k != self._round21:
            self._round21, self._seen21 = k, {}
        check((lane, origin) not in self._seen21, "duplicate refresh")
        nodes = self.paths[lane]
        walk = nodes if origin == self.source else nodes[::-1]
        i = walk.index(self.n)
        token = nonce(self.opened[lane], k, lane, origin)
        if frame is not None:
            f = frame.fields
            suffix = walk[:i][::-1]
            check(i and f["path"] == suffix and f["edges"] == _edges(suffix)
                  and f["checkpoint"] == self.point and f["session"] == self.sessions.get(suffix[0])
                  and (f["nonce"], f["issued"], f["expires"]) == (token, issued, issued+30),
                  "refresh suffix binding")
        now = self.us()
        _window(k, now)
        check(now >= at, "refresh clock regression")
        state = self.core.state
        state.check(PROFILE, self.point, elapsed(now)["now"])
        check(state.latest.checkpoint == self.point, "changed refresh checkpoint")
        self._seen21[lane, origin] = frame
        if self.killed:
            return
        if i+1 < len(walk):
            peer = walk[i+1]
            outgoing = advertise(PROFILE, self.point, self.me, self.sign, self.sessions[peer],
                                 self.next_sequence(peer), token, issued, issued+30, suffix=frame,
                                 edge=(edge(self.n, walk[i-1]), 1) if i else None, view=state)
            _window(k, self.us())
            self.tx(peer, outgoing)
        if (lane, 3-origin) in self._seen21:
            self._authorize21(k, lane, nodes)

    def _authorize21(self, k, lane, nodes):
        at = self.us()
        _window(k, at)
        args = elapsed(at)
        state = self.core.state
        state.check(PROFILE, self.point, args["now"])
        # choose() may find an identical path left by an earlier round.
        # Independently require the exact current signed frames to be live.
        live = {f.encode() for f in self.core.routes(**args)}
        for traffic, route, control, bulk in ((0, nodes, 144, 1308),
                                               (1, nodes[::-1], (154, 186)[lane], 60)):
            a, b = route[0], route[-1]
            state.node(a, role=1)
            if b != self.n:
                proof = self._seen21[lane, b]
                peer = route[route.index(self.n)+1]
                check(proof.encode() in live and proof.fields["session"] == self.sessions.get(peer),
                      "refresh proof no longer live")
            policy = (connection(a, b), 1)
            rules = _edges(route)
            for size in (control, bulk):
                state.authorize_path(route, rules, connection=policy, traffic=traffic,
                                     size=size, max_hops=7)
            if self.n == a:
                up = {route[1]: {self.sessions[route[1]]}}
                pick = choose(self.core, destination=b, connection=policy, up=up, via=route,
                              traffic=traffic, size=control, **args)
                check(pick.nodes == route and pick.edges == rules and
                      pick.session == self.sessions[route[1]], "refresh selection")
        _window(k, self.us())
        if not self.killed:
            self.offer(k, lane)
