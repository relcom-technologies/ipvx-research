"""Replay authenticated ROUTE-007 reports using the public BCP core.

The caller checks signatures, global timing, export coverage and tap bytes.
Each replacement gets a clean core. Old sessions are retained separately
by the offline observer for paired negative controls only.
"""
from contextlib import closing

from profile7 import (ATTEMPTS, END, FAIL, PAIRS, PATHS, PEER_LINKS, PEERS, PROFILE,
                      SLACK, check, connection, edge, elapsed, initiates, mac)
from protocol import PublicCore, Worker, content
from six_protocol import Generation, control, lookup
from bcp.journal import Journal
from bcp.wire import Reject
from select_path import choose


def probe_replacement(state, n, raw, clock, old, new):
    # A previous responder may now initiate. Require the same two identities.
    check(old.identity != new.identity and
          {old.initiator, old.responder} == {new.initiator, new.responder},
          "unchanged session or peer")
    check(control(state, n, raw, clock, old) == "CACHE_ROUTE", "old session control")
    try:
        control(state, n, raw, clock, new)
    except Reject as err:
        check(err.code == "AUTH_FAILED", "wrong reason for stale session rejection")
    else:
        raise ValueError("replacement accepted stale session")


class Recovery(Generation):
    def __init__(self, core, seen, failed, due, previous, tested, reopened):
        super().__init__(core, seen, failed, due, previous, tested)
        self.rounds = (1, 2, 3)
        self.failed, self.reopened = failed, reopened
        self.first_batch = set(PEER_LINKS[self.node]) if reopened else set()
        self.preferred, self.held, self.stale = set(), set(), {}

    def handshake(self, frame, peer, sending, clock):
        k, f = frame.kind, frame.fields
        n = self.node
        if k == 1:
            phase = self.handshakes.pop(peer, None)
            if sending:
                check((self.reopened or initiates(n, peer)) and peer not in self.sessions
                      and phase in (None, (n, 1)), "HELLO initiation or retry")
            elif self.reopened:
                # The local router sent on every port before processing RX.
                check(peer in self.failed and phase == (n, 1) and peer not in self.sessions
                      and (f["node"], f["mac"]) == (peer, mac(peer)), "crossed HELLO")
                if initiates(n, peer):
                    # The core has authenticated the other HELLO. Preserve our
                    # own transcript and require an explicit local decision.
                    check(peer not in self.preferred, "repeated preference")
                    self.preferred.add(peer)
                    self.handshakes[peer] = phase
                    self.pending = ("prefer", peer)
                    return
            elif peer in self.sessions:
                check(peer in self.failed and peer not in self.tested and peer in self.previous
                      and phase is not None and phase[1] == 3, "unexpected replacement HELLO")
            else:
                check(phase is None and initiates(peer, n), "initial HELLO direction")
            self.nonces[peer] = f["nonce"]
        else:
            check(f["initiator_nonce"] == self.nonces.get(peer), "wrong HELLO attempt")
        # ROUTE-005 validates an individual transcript in either direction.
        Worker.handshake(self, frame, peer, sending, clock)
        if k != 3:
            return
        current = self.core._sessions[self.sessions[peer]]
        if peer in self.previous:
            old, raw = self.previous[peer]
            check(peer not in self.tested and old.identity not in self.core._sessions and
                  not any(sid == old.identity for sid, _ in self.core._floors),
                  "old session or floor survived")
            probe_replacement(self.core.state, n, raw, clock, old, current)
            # Also compare any actual old-session arrivals during recovery.
            # Count only one directed replacement per peer in the result.
            for stale in self.stale.pop(peer, []):
                probe_replacement(self.core.state, n, stale, clock, old, current)
            self.tested.add(peer)
        for direction in (False, True):
            self.sequence[peer, direction] = 0

    def advertisement(self, frame, peer, sending, key, clock):
        super().advertisement(frame, peer, sending, key, clock)
        f = frame.fields
        ready = len(self.sessions) == len(PEER_LINKS[self.node])
        if sending:
            check(ready and (f["nonce"], f["path"][1:]) not in self.held,
                  "export while incomplete or reuse of held suffix")
        elif not ready:
            check(self.reopened and self.node > 2, "unexpected partial cache")
            self.held.add((f["nonce"], f["path"]))
            self.pending = ("hold", peer, key)

    def pick(self, args, clock, us):
        n = self.node
        j, kind, path, cost, count = args
        check(n in (1, 2) and type(j) is int and j in range(4) and type(kind) is int and
              kind in (5, 6) and (j, kind) not in self.picked and type(cost) is int and
              type(count) is int and type(path) is list and all(type(v) is int for v in path),
              "invalid choice")
        if kind == 5:
            check(0 <= us-self.due[n][j] <= SLACK, "choice deadline")
        else:
            check((j, 5) in self.delivered, "receipt before delivery")
        self.picked.add((j, kind))
        paths = {(n,)+r.fields["path"] for r in self.core.routes(**clock)
                 if r.fields["path"][-1] == 3-n}
        expected = {p if n == 1 else p[::-1] for p in PATHS
                    if j and (j != 2 or self.failed.isdisjoint(p))}
        check(count == len(paths) and paths == expected, "unique candidate count or set")
        # All paths here have seven hops. Rank by the admitted snapshot's
        # edge prices independently of the sender and the common selector.
        edges = self.core.state.packet.edges
        ranks = ((sum(edges[edge(a, b)].cost for a, b in zip(p, p[1:])), p) for p in paths)
        check((cost, tuple(path)) == min(ranks, default=(0, ())), "candidate rank")
        plain = content(n if kind == 5 else 3-n, j, kind)[2]
        try:
            choice = choose(self.core, destination=3-n, connection=(connection(n, 3-n), 1),
                            up={p: {s} for p, s in self.sessions.items()}, traffic=kind-5,
                            size=len(plain)+16, **clock)
        except Reject as err:
            check(err.code == "NO_AUTHORIZED_ROUTE" and kind == 5 and j == 0
                  and not path and cost == count == 0, "unexpected refusal")
            return
        check(j in self.rounds and tuple(path) == choice.nodes and cost == choice.cost,
              "wrong selected route")
        self.pending = ("send", j, kind, choice, clock["now"])

    def event(self, us, op, args, wires):
        if self.first_batch:
            check(op == "tx" and len(args) == 2 and args[0] in self.first_batch and
                  lookup(self.node, *args, wires)[20] == 1, "incomplete HELLO batch")
            self.first_batch.remove(args[0])
        if self.pending is not None and self.pending[0] in ("prefer", "hold"):
            check((op, *args) == self.pending and type(args[0]) is int, "local decision binding")
            self.pending = None
            return
        if op == "rx" and self.pending is None:
            peer, key = args
            raw = lookup(self.node, peer, key, wires)
            if raw[20] == 4 and peer not in self.sessions:
                check(self.reopened and peer in self.previous, "unexpected unbound route")
                clock = elapsed(us)
                try:
                    self.wire(peer, False, key, raw, clock)
                except Reject as err:
                    old, _ = self.previous[peer]
                    check(err.code == "AUTH_FAILED" and
                          control(self.core.state, self.node, raw, clock, old) == "CACHE_ROUTE",
                          "old advertisement binding")
                    self.stale.setdefault(peer, []).append(raw)
                    self.pending = ("reject", peer, key, err.code)
                    return
                raise ValueError("accepted advertisement without session")
        super().event(us, op, args, wires)
        if op == "rx" and self.pending == ("prefer", args[0]):
            self.pending += (args[1],)

    def complete(self):
        super().complete()
        expected = {p for p in PEER_LINKS[self.node] if self.reopened and p in self.failed
                    and initiates(self.node, p)}
        check(not self.first_batch and self.preferred == expected and not self.stale,
              "crossing or stale control coverage")


def replay(state, n, events, wires, journal, seen, failed, due, recovery=Recovery):
    stages = [("boot", 0), ("finish", int(n in failed))]
    if n in failed:
        stages[1:1] = [("halt", 0), ("down", 9), ("boot", 1)]
    active, drop, last = None, None, 0
    previous, tested = {}, set()
    for us, op, *args in events:
        check(type(us) is int and last <= us and stages and
              (END <= us <= END+SLACK if op == "finish" else us <= END), "worker clock order")
        last = us
        if drop is not None:
            check((op, *args) == drop and type(args[0]) is int, "drop binding")
            drop = None
        elif op in ("boot", "halt", "down", "finish"):
            check((op, *args) == stages.pop(0) and type(args[0]) is int, "generation order")
            if op == "boot":
                core = PublicCore(PROFILE, n, mac(n), state, journal)
                active = recovery(core, seen, failed, due, previous, tested, bool(args[0]))
            elif op != "down":
                active.complete()
                active = None
        elif active is not None:
            active.event(us, op, args, wires)
        else:
            check(op == "rx" and stages[0][0] == "boot", "unexpected offline event")
            peer, key = args
            raw = lookup(n, peer, key, wires)
            # Authenticate what the wrapper discarded in a private copy. The
            # standby wrapper itself neither answers nor carries over state.
            if stages[0][1] == 0:
                check(raw[20] == 1 and control(state, n, raw, elapsed(us)) == "PENDING_CHALLENGE",
                      "unexpected preboot frame")
            else:
                check(raw[20] == 4 and peer in previous and
                      control(state, n, raw, elapsed(us), previous[peer][0]) == "CACHE_ROUTE",
                      "unexpected outage frame")
            drop = ("drop", peer, key)
    check(not stages and drop is None and tested ==
          {p for p in PEER_LINKS[n] if n in failed or p in failed}, "restart coverage")
    return len(tested)


def verify(state, rows, wires, *, recovery=Recovery):
    """Replay joined reports and return the number of stale-session negative controls."""
    check(set(rows) == set(PEERS), "worker roster")
    failed = {n for n in PEERS if rows[n]["restart"]}
    check(any(set(nodes) == failed for nodes in FAIL.values()), "restart set")
    due = {}
    for n in (1, 2):
        start, = [e[0] for e in rows[n]["events"] if e[1] == "boot"]
        due[n] = [start+t for t in ATTEMPTS]
    seen, probes = set(), 0
    for n in PEERS:
        with closing(Journal()) as journal:
            probes += replay(state, n, rows[n]["events"], wires, journal, seen, failed, due, recovery)
    check(probes == sum(a in failed or b in failed for a, b in PAIRS), "probe count")
    return probes
