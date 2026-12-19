"""Replay each ROUTE-005 worker's signed event order against BCP public state.

The caller authenticates the event records, joins each tx/rx to the captured
bytes and checks the global schedule. Endpoint plaintext hashes are signed
claims compared with the experiment's fixed inputs. This replay never opens
an endpoint ciphertext or reconstructs a worker's private key.
"""
from collections import Counter
from contextlib import closing

from profile5 import (NOW, PROFILE, PEERS, PEER_LINKS, PAIRS, mac, check, connection,
                      edge, payload, message, elapsed, END, PICKS)
from bcp import build
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet, digest
from select_path import choose


class PublicCore(Core):
    """Distinguish a missing decryption key from earlier state lookup errors."""

    @property
    def decryption_key(self):
        self.key_requested = True
        return None

    @decryption_key.setter
    def decryption_key(self, key):
        check(key is None, "private key in replay")
        self.key_requested = False

    def accept(self, raw, frame, clock):
        self.key_requested = False
        terminal = frame.kind in (5, 6) and frame.fields["destination"] == self.local_nft
        try:
            result = self.receive(raw, **clock)
        except Reject as err:
            if not (terminal and self.key_requested and err.code == "STATE_UNAVAILABLE"):
                raise
            return
        expected = {1: "PENDING_CHALLENGE", 2: "CONFIRM_SESSION", 3: "ADMIT_SESSION",
                    4: "CACHE_ROUTE", 5: "FORWARD", 6: "FORWARD"}
        check(not terminal and not self.key_requested and result.action == expected[frame.kind]
              and result.plaintext is None, "unexpected receive action")


def content(origin, j, kind):
    body = payload(origin, j)
    msg, request = message(origin, j), digest(body)
    plain = body if kind == 5 else build.receipt_plaintext(origin, msg, request, 1)
    return msg, request, plain


def fresh(seen, value):
    check(any(value) and value not in seen, "empty or repeated identifier")
    seen.add(value)


class Worker:
    def __init__(self, core, rounds, seen, alternate):
        self.core, self.node = core, core.local_nft
        self.rounds, self.seen, self.alternate = rounds, seen, alternate
        self.handshakes, self.sessions = {}, {}
        self.sequence = Counter()
        self.cached, self.omitted = {}, set()
        self.picked, self.delivered = set(), set()
        self.pending = None

    def handshake(self, frame, peer, sending, clock):
        n = self.node
        k, f = frame.kind, frame.fields
        first = sending != (k == 2)
        a, b = (n, peer) if first else (peer, n)
        if k == 1:
            check(peer not in self.handshakes and (f["node"], f["mac"]) == (a, mac(a)),
                  "unexpected HELLO")
            if sending:
                fresh(self.seen, f["nonce"])
                self.core.sent_hello(frame, clock["monotonic"])
        else:
            check(self.handshakes.get(peer) == (a, k-1) and
                  (f["initiator"], f["responder"]) == (a, b) and
                  (f["initiator_mac"], f["responder_mac"]) == (mac(a), mac(b)) and
                  f["expires"] == NOW+200, "handshake order or binding")
            if k == 2 and sending:
                fresh(self.seen, f["responder_nonce"])
                self.core.sent_challenge(frame, clock["monotonic"])
            if k == 3:
                if sending:
                    fresh(self.seen, f["session"])
                    self.core.sent_confirm(frame, **clock)
                self.sessions[peer] = f["session"]
        self.handshakes[peer] = (a, k)
        if not sending and k < 3:
            self.pending = ("handshake", peer, k+1)

    def link(self, peer, sending, f, clock):
        self.sequence[peer, sending] += 1
        check(f["sequence"] == self.sequence[peer, sending] and
              f["session"] == self.sessions.get(peer), "link sequence or session")
        session = self.core._sessions.get(f["session"])
        check(session is not None and clock["now"] <= session.expires and
              clock["monotonic"] <= session.monotonic_deadline, "expired session")

    def advertisement(self, frame, peer, sending, key, clock):
        f = frame.fields
        route = f["path"]
        check(route[0] == (self.node if sending else peer) and
              (peer if sending else self.node) not in route and
              f["expires"] == f["issued"]+30 and clock["now"] <= f["expires"] and
              f["edges"] == tuple((edge(a, b), 1) for a, b in zip(route, route[1:])),
              "advertisement scope")
        if not sending:
            self.cached[key] = frame
        elif len(route) == 1:
            fresh(self.seen, f["nonce"])
            check(self.node in (1, 2) and clock["now"]-1 <= f["issued"] <= clock["now"],
                  "advertisement origin")
        else:
            # Require the exact signed suffix in this sender's own live cache.
            check(any(all(f[k][1:] == old.fields[k] for k in ("nodes", "edges", "node_signatures"))
                      and all(f[k] == old.fields[k] for k in ("nonce", "issued", "expires"))
                      for old in self.core.routes(**clock)), "unavailable route suffix")

    def age_control(self, args):
        # Re-evaluate the same material in a disposable core without local
        # cache expiry. Keep UTC lifetimes, sessions and policy unchanged.
        t = args["monotonic"]
        with closing(Journal()) as journal:
            control = Core(PROFILE, self.node, mac(self.node), self.core.state, journal)
            control._sessions = self.core._sessions.copy()
            for key, (frame, until, cost) in self.core._routes.items():
                check(frame.fields["expires"] >= args["now"], "expired UTC lifetime")
                control._routes[key] = (frame, max(t, until), cost)
            fresh_clock = {k: args[k] for k in ("now", "monotonic", "clock_trusted")}
            paths = {f.fields["path"] for f in control.routes(**fresh_clock)
                     if f.fields["path"][-1] == 3-self.node}
            check(len(paths) == 12 and choose(control, **args).cost == 7, "age control")

    def pick(self, args, clock, us):
        n = self.node
        j, kind, path, cost, count = args
        check(n in (1, 2) and type(j) is int and j in range(4) and type(kind) is int and
              kind in (5, 6) and (j, kind) not in self.picked and type(cost) is int and
              type(count) is int and type(path) is list and all(type(v) is int for v in path),
              "invalid choice")
        if kind == 6:
            check((j, 5) in self.delivered and us <= PICKS[j]+750_000, "receipt before request or late")
        else:
            check(PICKS[j] <= us <= PICKS[j]+250_000, "choice deadline")
        self.picked.add((j, kind))
        paths = {r.fields["path"] for r in self.core.routes(**clock)
                 if r.fields["path"][-1] == 3-n}
        check(count == len(paths), "unique candidate count")
        up = {p: {s} for p, s in self.sessions.items()}
        plain = content(n if kind == 5 else 3-n, j, kind)[2]
        request = dict(destination=3-n, connection=(connection(n, 3-n), 1),
                       up=up, traffic=kind-5, size=len(plain)+16, **clock)
        try:
            choice = choose(self.core, **request)
        except Reject as err:
            check(err.code == "NO_AUTHORIZED_ROUTE" and kind == 5 and j not in self.rounds
                  and not path and cost == count == 0, "unexpected refusal")
            self.age_control(request)
            return
        check(j in self.rounds and tuple(path) == choice.nodes and cost == choice.cost,
              "wrong selected route")
        if self.alternate and j == 1:
            check(cost == 14 and count == 6, "alternate rank")
            self.age_control(request)
        else:
            check(cost == 7 and count == 12, "primary rank")
        self.pending = ("send", j, kind, choice, clock["now"])

    def packet(self, frame, peer, sending, clock):
        kind, f = frame.kind, frame.fields
        n = self.node
        origin = f["source"] if kind == 5 else f["destination"]
        ids = [j for j in self.rounds if f["message"] == message(origin, j)]
        check(origin in (1, 2) and f["destination"] == 3-f["source"] and len(ids) == 1,
              "unknown application message")
        j = ids[0]
        msg, request, plain = content(origin, j, kind)
        check((f["sender"], f["next"]) == ((n, peer) if sending else (peer, n)) and
              f["rule"] == connection(f["source"], f["destination"]) and
              f["version"] == 1 and f["request_hash"] == request and
              len(f["ciphertext"]) == len(plain)+16 and
              f["expires"] == f["issued"]+60 and clock["now"] <= f["expires"],
              "packet binding or time")
        if sending:
            check(self.pending is not None, "unsolicited packet")
            if f["hop_index"] == 0:
                task, index, label, route, issued = self.pending
                check((task, index, label) == ("send", j, kind) and
                      (f["path"], f["edges"], f["session"]) ==
                      (route.nodes, route.edges, route.session) and
                      clock["now"]-1 <= issued == f["issued"] <= clock["now"], "packet choice")
                fresh(self.seen, f["packet"])
                fresh(self.seen, f["enc"])
                if kind == 5:
                    self.core.journal.remember_request(n, 3-n, msg, request, plain)
            else:
                check(self.pending == ("forward", kind, f["hop_index"], f["immutable"]),
                      "changed packet or hop")
            self.pending = None
        elif f["destination"] != n:
            self.pending = ("forward", kind, f["hop_index"]+1, f["immutable"])
        else:
            check((j, kind) not in self.delivered, "repeated endpoint delivery")
            # The signed endpoint must claim the canonical plaintext and
            # journal result. Neither value is inferred by decrypting here.
            if kind == 5:
                result = self.core.journal.deliver(origin, msg, request)
                check(result == "NEW", "duplicate request")
            else:
                result = self.core._response(f, plain, kind)
                check(result == "RECEIPT", "missing receipt")
            self.pending = ("deliver", j, kind, digest(plain).hex(), result)

    def wire(self, peer, sending, key, raw, clock):
        dst, src, frame = decode_ethernet(raw, PROFILE)
        k, f = frame.kind, frame.fields
        a, b = (self.node, peer) if sending else (peer, self.node)
        if self.pending is not None and self.pending[0] == "handshake":
            check(sending and self.pending == ("handshake", peer, k), "handshake response")
            self.pending = None
        check(1 <= k <= 6 and (self.pending is None or k in (5, 6)) and
              f["checkpoint"] == self.core.state.packet.checkpoint and
              src == mac(a) and dst == (b"\xff"*6 if k == 1 else mac(b)), "link binding")
        if not sending:
            self.core.accept(raw, frame, clock)
        if k <= 3:
            self.handshake(frame, peer, sending, clock)
        else:
            self.link(peer, sending, f, clock)
            if k == 4:
                self.advertisement(frame, peer, sending, key, clock)
            else:
                self.packet(frame, peer, sending, clock)

    def run(self, events, wires):
        previous = 0
        for us, op, *args in events:
            check(type(us) is int and previous <= us < END, "worker clock order")
            previous = us
            clock = elapsed(us)
            if self.pending is not None and self.pending[0] == "receipt":
                check(op == "choose" and args[:2] == [self.pending[1], 6], "response ordering")
                self.pending = None
            elif self.pending is not None:
                check(op == ("deliver" if self.pending[0] == "deliver" else "tx"),
                      "pending packet action")
            if op == "choose":
                self.pick(args, clock, us)
            elif op == "deliver":
                check(len(args) == 4 and type(args[0]) is int and type(args[1]) is int and
                      self.pending == (op, *args) and PICKS[args[0]] <= us <= PICKS[args[0]]+750_000,
                      "endpoint evidence or deadline")
                self.delivered.add((args[0], args[1]))
                self.pending = ("receipt", args[0]) if args[1] == 5 else None
            else:
                peer, key = args
                check(type(peer) is int and (self.node, peer) in PAIRS and
                      type(key) is str and key in wires, "event lookup")
                if op == "omit":
                    check(key in self.cached and peer not in self.cached[key].fields["path"]
                          and self.cached[key] in self.core.routes(**clock) and
                          (key, peer) not in self.omitted, "invalid suppression")
                    self.omitted.add((key, peer))
                else:
                    check(op in ("tx", "rx"), "unexpected link action")
                    self.wire(peer, op == "tx", key, wires[key], clock)
        check(self.pending is None and set(self.sessions) == set(PEER_LINKS[self.node])
              and set(self.sessions.values()) == set(self.core._sessions), "unfinished node")
        if self.node <= 2:
            check(self.picked == {(j, 5) for j in range(4)} | {(j, 6) for j in self.rounds}
                  and self.delivered == {(j, kind) for j in self.rounds for kind in (5, 6)},
                  "application coverage")


def verify(state, rows, wires):
    """Call only after validating the public roster, signed rows and tap correspondence."""
    check(set(rows) == set(PEERS), "worker roster")
    rounds = (0, 2) if rows[3]["quiet"] and rows[23]["quiet"] else (0, 1, 2)
    alternate = rows[3]["quiet"] and not rows[23]["quiet"]
    seen = set()
    for n in PEERS:
        with closing(Journal()) as journal:
            core = PublicCore(PROFILE, n, mac(n), state, journal)
            Worker(core, rounds, seen, alternate).run(rows[n]["events"], wires)
