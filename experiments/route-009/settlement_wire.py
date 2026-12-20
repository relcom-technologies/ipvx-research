"""Replay signed ROUTE-009 frames with two messages sharing one request hash.

The schedule supplies arrival times, omissions, the registry update and the
expected plaintexts. Signatures cover the public fields and ciphertext. The
reader checks lengths and models endpoint journals without decryption. It
cannot attest the actual phase, result bytes or effects at either endpoint.
"""
from contextlib import ExitStack
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_contracts import BACKUP, PRIMARY, PROFILE, check, digest
from grant_evm_review import OFFER, REFRESH as T, _Contracts
from transit_review import build, elapsed, fresh, message, payload
from bcp.wire import Reject, uint

LIMIT = 2_000_000
UPDATE = 2_200_000


def _checkpoint(core, state):
    rows = core.journal.db.execute("SELECT key,value FROM meta").fetchall()
    check(core.state is state and rows == [("checkpoint", state.latest.checkpoint.encode())],
          "local checkpoint journal")


class _Settlement(_Contracts):
    def __init__(self, case, states, links, rights, rows, stack):
        super().__init__(states["same"], rows, stack, links, rights)
        self.case, self.base = case, states["same"]
        self.src, self.dst = case.src, 3-case.src
        reverse = "reverse" if self.src == 1 else "forward"
        self.update = states[reverse if case.withdraw else "enroll"]
        direction = 1 if self.src == 1 else -1
        self.paths = {"P": PRIMARY[::direction], "B": BACKUP[::direction]}
        self.messages = {"X": message(self.src, 11), "Y": message(self.src, 12)}
        self.body = payload(self.src, 11)
        self.request = digest(self.body)
        self.pending, self.events = [], []
        self.phases = {}

    def prepare(self):
        for nodes, us in ((PRIMARY, 100_000), (BACKUP, 1_250_000)):
            for a, b in zip(nodes, nodes[1:]):
                self.finish(self.begin(us, a, b))
        paths = PRIMARY, PRIMARY[::-1], BACKUP, BACKUP[::-1]
        for nodes in paths:
            self.announce(nodes, 1_500_000)
        check(len(self.trace) == 70 and len(self.sessions) == 14 and
              not self.cores[self.src].routes(**elapsed(OFFER)), "initial offer")
        for nodes in paths:
            self.announce(nodes, T)
        check(len(self.trace) == self.received == 98, "control traffic")

    def authorize(self, core, nodes, kind, size):
        state = core.state
        state.node(nodes[0], role=1)
        state.node(nodes[-1], role=1)
        return state.authorize_path(nodes, self.edges(nodes),
                                    connection=(self.rights[nodes[0], nodes[-1]], 1),
                                    traffic=kind-5, size=size, max_hops=len(nodes)-1)

    def route(self, us, branch, kind, size):
        """Check both signed candidates and the chosen first-hop session."""
        direction = 1 if kind == 5 else -1
        core = self.cores[self.src if kind == 5 else self.dst]
        routes = core.routes(**elapsed(us))
        check(len(routes) == 2, "renewed route count")
        sessions = {}
        for label, route in zip(("P", "B"), routes, strict=True):
            nodes = self.paths[label][::direction]
            f = route.fields
            check(f["path"] == nodes[1:] and f["edges"] == self.edges(nodes)[1:]
                  and f["issued"] == elapsed(T)["now"], "renewed route binding")
            cost = self.authorize(core, nodes, kind, size)
            check(cost == (7 if label == "P" else 14), "route rank")
            sessions[label] = f["session"]
        return sessions[branch]

    def transmit(self, delta, label, branch, kind, plain, arrival=None):
        """All hops are immediate except the last hop of each receipt."""
        us = T + delta
        nodes = self.paths[branch][::1 if kind == 5 else -1]
        msg = self.messages[label]
        size = len(plain)+16
        session = self.route(us, branch, kind, size)
        issued = elapsed(us)["now"]
        for i, (a, b) in enumerate(zip(nodes, nodes[1:])):
            final = kind == 6 and b == self.src
            lost = final and arrival == -1
            due = T + arrival if final and not lost else None
            flight = self.send(us, a, b, kind, due, lost=lost)
            f = flight.frame.fields
            check((f["sender"], f["next"], f["hop_index"]) == (a, b, i), "packet hop")
            if i == 0:
                check(f["path"] == nodes and f["edges"] == self.edges(nodes)
                      and f["session"] == session and f["checkpoint"] == self.base.packet.checkpoint
                      and (f["rule"], f["version"]) == (self.rights[nodes[0], nodes[-1]], 1)
                      and (f["message"], f["request_hash"]) == (msg, self.request)
                      and (f["issued"], f["expires"]) == (issued, issued+60)
                      and len(f["ciphertext"]) == size, "signed message binding")
                fresh(self.seen, f["packet"])
                fresh(self.seen, f["enc"])
                immutable = f["immutable"]
            check(f["immutable"] == immutable, "changed forwarded packet")
        return flight

    def exchange(self, label, branch, start, reply, phase, arrival):
        msg = self.messages[label]
        retry = label == "X" and branch == "B"
        if not retry:
            self.cores[self.src].journal.remember_request(self.src, self.dst, msg,
                                                          self.request, self.body)
        data = self.transmit(start, label, branch, 5, self.body)
        receiver = self.cores[self.dst]
        check(data.dst == self.dst and receiver.key_requested, "DATA endpoint boundary")
        disposition = receiver.journal.deliver(self.src, msg, self.request)
        check(disposition == ("DUPLICATE" if retry else "NEW"), "modeled delivery")
        result = self.request if phase == 2 else b""
        plain = build.receipt_plaintext(self.src, msg, self.request, phase, result)
        flight = self.transmit(reply, label, branch, 6, plain, arrival)
        if arrival != -1:
            self.pending.append((flight.received, label, branch, phase, flight, plain))

    def verify_receipts(self):
        # A late phase 1 cannot downgrade a completed X or settle Y.
        expected = [(uint(self.src, 32), self.messages[label], phase,
                     digest(self.request if phase == 2 else b""), None)
                    for label, phase in self.phases.items()]
        db = self.cores[self.src].journal.db
        actual = db.execute("SELECT source,message,phase,result,error FROM receipts").fetchall()
        check(sorted(actual) == sorted(expected), "modeled receipt journal")

    def arrive(self, us, label, branch, phase, flight, plain):
        delta = us-T
        core = self.cores[self.src]
        _checkpoint(core, self.update if delta >= UPDATE else self.base)
        denied = self.case.withdraw and delta >= UPDATE
        try:
            self.authorize(core, self.paths[branch][::-1], 6, len(plain)+16)
        except Reject as err:
            if not denied or err.code != "POLICY_DENIED":
                raise
        else:
            check(not denied, "withdrawn return grant still active")
        try:
            self.receive(flight)
        except Reject as err:
            if not denied or err.code != "POLICY_DENIED":
                raise
            check(not core.key_requested, "refusal after endpoint boundary")
            self.received += 1
            action = err.code
        else:
            check(not denied and core.key_requested, "RECEIPT endpoint boundary")
            action = core._response(flight.frame.fields, plain, 6)
            check(action == "RECEIPT", "modeled receipt linkage")
            self.phases[label] = max(phase, self.phases.get(label, 0))
        self.verify_receipts()
        self.events.append([delta, label, branch, phase, action])

    def drain(self, through):
        self.pending.sort(key=lambda item: item[0])
        while self.pending and self.pending[0][0] <= T+through:
            self.arrive(*self.pending.pop(0))

    def publish(self):
        core = self.cores[self.src]
        _checkpoint(core, self.base)
        state = self.update
        state.check(PROFILE, self.base.packet.checkpoint, elapsed(T+UPDATE)["now"])
        core.journal.checkpoint(state.latest.checkpoint, state.attestation.latest_extends_saved)
        core.state = state
        _checkpoint(core, state)

    def finish_case(self):
        missing = (self.case.p, self.case.b).count(-1)
        check(len(self.rows) == len(self.trace) == self.received+missing == 140
              and not self.pending and len(self.events) == self.queued == 3-missing,
              "settlement coverage")
        a, b = uint(self.src, 32), uint(self.dst, 32)
        requests = sorted((a, b, msg, self.request, self.body) for msg in self.messages.values())
        writes = sorted((a, msg, self.request) for msg in self.messages.values())
        for n, core in self.cores.items():
            _checkpoint(core, self.update if n == self.src else self.base)
            db = core.journal.db
            actual = db.execute("SELECT source,destination,message,request,plaintext FROM requests")
            check(sorted(actual) == (requests if n == self.src else []), "modeled requests")
            actual = db.execute("SELECT source,message,request FROM deliveries")
            check(sorted(actual) == (writes if n == self.dst else []), "modeled deliveries")
            if n != self.src:
                check(not db.execute("SELECT 1 FROM receipts").fetchall(), "unexpected receipt")
        self.verify_receipts()

    def run_case(self):
        case = self.case
        self.prepare()
        self.exchange("X", "P", 0, 100_000, case.phase, case.p)
        self.exchange("X", "B", 1_000_000, 1_100_000, 2, case.b)
        self.drain(2_100_000)
        # There is no newer announcement after T. Only a timely confirmation
        # via the disjoint retry holds the primary out of the choice for Y.
        hold = any(t <= LIMIT and branch == "B" and action == "RECEIPT"
                   for t, _, branch, _, action in self.events)
        check(case.y == ("B" if hold else "P"), "next request branch")
        self.exchange("Y", case.y, 2_100_000, 2_150_000, 2, 2_500_000)
        self.drain(UPDATE-1)
        self.publish()
        self.drain(2_750_000)
        self.finish_case()


def replay(case, states, links, rights, rows, seen):
    """Return normalized sends and receipt arrivals for one trusted schedule."""
    check(type(rows) is list and len(rows) == 140, "settlement frame count")
    with ExitStack() as stack:
        reader = _Settlement(case, states, links, rights, rows, stack)
        reader.run_case()
        check(seen.isdisjoint(reader.seen), "repeated identifier across trials")
        seen.update(reader.seen)
        return reader.trace, reader.events
