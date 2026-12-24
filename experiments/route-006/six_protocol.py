"""Replay authenticated ROUTE-006 event streams against public BCP state.

The outer verifier checks signed reports, time bounds, capture correspondence
and the export schedule. The controls below operate on disposable offline
cores. They never deliver test frames to running routers.
"""
from contextlib import closing

from profile6 import ATTEMPTS, END, FAIL, SLACK, initiates
from profile5 import PAIRS, PEER_LINKS, PEERS, PROFILE, check, connection, elapsed, mac
from protocol import PublicCore, Worker, content
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet, digest
from select_path import choose


def control(state, n, raw, clock, session=None):
    """Use a fresh replay floor to isolate session identity from replay protection."""
    with closing(Journal()) as journal:
        core = Core(PROFILE, n, mac(n), state, journal)
        if session is not None:
            core._sessions[session.identity] = session
        return core.receive(raw, **clock).action


def probe_replacement(state, n, raw, clock, old, new):
    check(old.identity != new.identity and
          (old.initiator, old.responder) == (new.initiator, new.responder),
          "unchanged session or peer")
    # At the same instant even the original signed advertisement is still
    # within its UTC and session lifetimes when given the original session.
    check(control(state, n, raw, clock, old) == "CACHE_ROUTE", "old session control")
    try:
        control(state, n, raw, clock, new)
    except Reject as err:
        check(err.code == "AUTH_FAILED", "wrong reason for stale session rejection")
    else:
        raise ValueError("replacement accepted stale session")


class Generation(Worker):
    def __init__(self, core, seen, failed, due, previous, tested):
        super().__init__(core, (1, 3) if len(failed) == 2 else (1, 2, 3), seen, len(failed) == 1)
        self.due, self.previous, self.tested = due, previous, tested
        self.nonces = {}

    def handshake(self, frame, peer, sending, clock):
        k, f = frame.kind, frame.fields
        if k == 1:
            # One initiator per link. A retry supersedes an unanswered nonce.
            check(sending == initiates(self.node, peer), "HELLO direction")
            old = self.handshakes.pop(peer, None)
            check((not sending or peer not in self.sessions) and
                  (old is None or old[1] == (1 if sending else 3)), "HELLO phase")
            self.nonces[peer] = f["nonce"]
        else:
            check(f["initiator_nonce"] == self.nonces.get(peer), "wrong HELLO attempt")
        super().handshake(frame, peer, sending, clock)
        if k != 3:
            return
        current = self.core._sessions[self.sessions[peer]]
        if peer in self.previous:
            old, raw = self.previous[peer]
            check(peer not in self.tested and old.identity not in self.core._sessions and
                  not any(sid == old.identity for sid, _ in self.core._floors),
                  "old session or floor survived")
            probe_replacement(self.core.state, self.node, raw, clock, old, current)
            self.tested.add(peer)
        for direction in (False, True):
            self.sequence[peer, direction] = 0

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
        paths = {r.fields["path"] for r in self.core.routes(**clock)
                 if r.fields["path"][-1] == 3-n}
        check(count == len(paths), "unique candidate count")
        plain = content(n if kind == 5 else 3-n, j, kind)[2]
        try:
            choice = choose(self.core, destination=3-n, connection=(connection(n, 3-n), 1),
                            up={p: {s} for p, s in self.sessions.items()}, traffic=kind-5,
                            size=len(plain)+16, **clock)
        except Reject as err:
            check(err.code == "NO_AUTHORIZED_ROUTE" and kind == 5 and j not in self.rounds
                  and not path and cost == count == 0, "unexpected refusal")
            return
        check(j in self.rounds and tuple(path) == choice.nodes and cost == choice.cost and
              (cost, count) == ((14, 6) if j == 2 and self.alternate else (7, 12)),
              "wrong selected route")
        self.pending = ("send", j, kind, choice, clock["now"])

    def event(self, us, op, args, wires):
        clock = elapsed(us)
        if self.pending is not None:
            action = self.pending[0]
            if action == "reject":
                check((op, *args) == self.pending and type(args[0]) is int, "rejection binding")
                self.pending = None
                return
            if action == "receipt":
                check(op == "choose" and args[:2] == [self.pending[1], 6], "response ordering")
                self.pending = None
            else:
                check(op == ("deliver" if action == "deliver" else "tx"), "pending packet action")
        if op == "choose":
            self.pick(args, clock, us)
        elif op == "deliver":
            j, kind, _, _ = args
            check(type(j) is int and type(kind) is int and self.pending == (op, *args),
                  "endpoint evidence")
            origin = 3-self.node if kind == 5 else self.node
            check(0 <= us-self.due[origin][j] <= 750_000, "delivery deadline")
            self.delivered.add((j, kind))
            self.pending = ("receipt", j) if kind == 5 else None
        else:
            check(op in ("tx", "rx"), "unexpected worker action")
            peer, key = args
            raw = lookup(self.node, peer, key, wires)
            last = self.core._hello_at
            try:
                self.wire(peer, op == "tx", key, raw, clock)
            except Reject as err:
                check(op == "rx" and raw[20] == 1 and err.code == "POLICY_DENIED" and
                      last is not None and 0 <= clock["monotonic"]-last < 1 and
                      control(self.core.state, self.node, raw, clock) == "PENDING_CHALLENGE",
                      "unexpected receive rejection")
                self.pending = ("reject", peer, key, err.code)
            else:
                if op == "rx" and raw[20] == 4:
                    self.previous[peer] = (self.core._sessions[self.sessions[peer]], raw)

    def complete(self):
        check(self.pending is None and set(self.sessions) == set(PEER_LINKS[self.node])
              and set(self.sessions.values()) == set(self.core._sessions)
              and all(self.handshakes[p][1] == 3 for p in self.sessions), "unfinished node")
        if self.node <= 2:
            check(self.picked == {(j, 5) for j in range(4)} | {(j, 6) for j in self.rounds}
                  and self.delivered == {(j, kind) for j in self.rounds for kind in (5, 6)},
                  "application coverage")


def lookup(n, peer, key, wires):
    check(type(peer) is int and (n, peer) in PAIRS and
          type(key) is str and key in wires and 21 <= len(wires[key]) <= 1514 and
          digest(wires[key]).hex() == key, "event lookup")
    return wires[key]


def replay(state, n, events, wires, journal, seen, failed, due):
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
                active = Generation(core, seen, failed, due, previous, tested)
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


def verify(state, rows, wires):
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
            probes += replay(state, n, rows[n]["events"], wires, journal, seen, failed, due)
    check(probes == 8*len(failed), "probe count")
    return probes
