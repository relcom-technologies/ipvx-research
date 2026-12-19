"""Replay signed frames under the exercise's trusted per-node update times.

The public receiver checks signatures, sessions and policy through the point
where an endpoint would need its private key. NEW and RECEIPT model journal
effects using the known exercise inputs. They cannot establish decryption,
actual application writes, installation times or the cause of silence.
"""
from collections import deque
from contextlib import ExitStack
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from grant_contracts import BACKUP, PRIMARY, PROFILE, check, digest
from grant_evm_review import OFFER, REFRESH, _Contracts
from propagation_cases import HOP, T
from transit_review import build, elapsed, fresh, message, payload
from bcp.wire import Reject, uint


def _saved(core):
    point = core.state.latest.checkpoint
    meta = core.journal.db.execute("SELECT key,value FROM meta").fetchall()
    check(meta == [("checkpoint", point.encode())], "local checkpoint journal")
    return point.number


class _Propagation(_Contracts):
    def __init__(self, case, states, links, rights, rows, stack):
        super().__init__(states["same"], rows, stack, links, rights)
        self.base, self.update = states["same"], states[case.change]
        self.updates = deque(case.updates)
        self.decisions = []
        self.path = case.path
        self.msg = message(case.src, 11)
        self.body = payload(case.src, 11)
        self.request = digest(self.body)
        self.reply = build.receipt_plaintext(case.src, self.msg, self.request, 2, self.request)
        check(len(self.updates) == len(self.cores) == 14 and
              {n for _, n in self.updates} == set(self.cores) and
              list(self.updates) == sorted(self.updates) and
              OFFER < self.updates[0][0] <= self.updates[-1][0] < 7_000_000,
              "publication schedule")

    def send(self, *args, **kwargs):
        check(len(self.trace) < len(self.rows), "missing scheduled frame")
        return super().send(*args, **kwargs)

    def publish(self, through):
        while self.updates and self.updates[0][0] <= through:
            at, node = self.updates.popleft()
            core = self.cores[node]
            check(core.state is self.base and _saved(core) == 1, "prior local view")
            state = self.update
            state.check(PROFILE, core.state.packet.checkpoint, elapsed(at)["now"])
            core.journal.checkpoint(state.latest.checkpoint, state.attestation.latest_extends_saved)
            core.state = state
            check(_saved(core) == 2, "published local view")

    def prepare(self):
        for nodes, us in ((PRIMARY, 100_000), (BACKUP, 1_250_000)):
            for a, b in zip(nodes, nodes[1:]):
                self.finish(self.begin(us, a, b))
        for nodes in (PRIMARY, PRIMARY[::-1], BACKUP, BACKUP[::-1]):
            self.announce(nodes, 1_500_000)
        check(len(self.trace) == 70 and len(self.sessions) == 14 and
              not self.cores[self.path[0]].routes(**elapsed(OFFER)), "route at offer")
        self.publish(T)
        for nodes in (PRIMARY, PRIMARY[::-1]):
            self.announce(nodes, T)
        check(len(self.trace) == self.received == 84, "control traffic")

    def record(self, us, node, action):
        tick = len(self.decisions)
        check(us == T + tick*HOP and node == (self.path+self.path[::-1])[tick],
              "application decision order")
        self.decisions.append([us, node, _saved(self.cores[node]), action])

    def permitted(self, core, nodes, kind):
        size = len(self.body if kind == 5 else self.reply)+16
        check(700 + 72*len(nodes) + size <= 1500, "packet size")
        state = core.state
        state.node(nodes[0], role=1)
        state.node(nodes[-1], role=1)
        try:
            state.authorize_path(nodes, self.edges(nodes),
                                 connection=(self.rights[nodes[0], nodes[-1]], 1),
                                 traffic=kind-5, size=size, max_hops=len(nodes)-1)
        except Reject as err:
            if err.code != "POLICY_DENIED":
                raise
            return False
        return True

    def select(self, us, nodes, kind):
        """Only one renewed signed suffix may remain at the sending endpoint."""
        origin = nodes[0]
        core = self.cores[origin]
        routes = core.routes(**elapsed(us))
        check(len(routes) == 1, "renewed route count")
        f = routes[0].fields
        check((origin,)+f["path"] == nodes and f["edges"] == self.edges(nodes)[1:]
              and f["issued"] == elapsed(T)["now"], "renewed route binding")
        allowed = self.permitted(core, nodes, kind)
        if kind == 5:
            check(OFFER < us < REFRESH+1, "exclusive start deadline")
            back = self.permitted(core, nodes[::-1], 6)
            if not (allowed and back):
                self.record(us, origin, "POLICY_DENIED")
                return None
            core.journal.remember_request(origin, nodes[-1], self.msg, self.request, self.body)
            self.record(us, origin, "START")
        else:
            if not allowed:
                self.record(us, origin, "NO_AUTHORIZED_ROUTE")
                return None
            self.record(us, origin, "RETURN")
        return f["session"]

    def bind(self, flight, nodes, session, kind):
        f = flight.frame.fields
        issued = elapsed(flight.sent)["now"]
        size = len(self.body if kind == 5 else self.reply)+16
        check(f["path"] == nodes and f["edges"] == self.edges(nodes)
              and f["session"] == session and f["checkpoint"] == self.base.packet.checkpoint
              and (f["rule"], f["version"]) == (self.rights[nodes[0], nodes[-1]], 1)
              and (f["message"], f["request_hash"]) == (self.msg, self.request)
              and (f["issued"], f["expires"]) == (issued, issued+60)
              and len(f["ciphertext"]) == size, "signed application packet")
        fresh(self.seen, f["packet"])
        fresh(self.seen, f["enc"])
        return f["immutable"]

    def arrive(self, flight, nodes, kind):
        """Even a refused packet must pass the public receive checks up to policy."""
        core = self.cores[flight.dst]
        allowed = self.permitted(core, nodes, kind)
        try:
            self.receive(flight)
        except Reject as err:
            if allowed or err.code != "POLICY_DENIED":
                raise
            # _Replay counts successful accepts only. This frame also arrived.
            self.received += 1
            return "POLICY_DENIED"
        check(allowed, "receive without directional permission")
        if flight.dst != nodes[-1]:
            return "FORWARD"
        check(core.key_requested, "expected public endpoint boundary")
        f = flight.frame.fields
        if kind == 5:
            result = core.journal.deliver(f["source"], f["message"], f["request_hash"])
            check(result == "NEW", "duplicate modeled delivery")
        else:
            result = core._response(f, self.reply, kind)
            check(result == "RECEIPT", "modeled receipt linkage")
        return result

    def leg_at(self, us, nodes, kind):
        self.publish(us)
        session = self.select(us, nodes, kind)
        if session is None:
            return False
        for i, (a, b) in enumerate(zip(nodes, nodes[1:])):
            arrival = us + HOP
            flight = self.send(us, a, b, kind, arrival)
            f = flight.frame.fields
            check((f["sender"], f["next"], f["hop_index"]) == (a, b, i), "packet hop")
            if i == 0:
                immutable = self.bind(flight, nodes, session, kind)
            check(f["immutable"] == immutable, "changed forwarded packet")
            self.publish(arrival)
            action = self.arrive(flight, nodes, kind)
            self.record(arrival, b, action)
            if action == "POLICY_DENIED":
                return False
            us = arrival
        return True

    def finish_case(self):
        # A stopped exchange never cancels publication on the remaining nodes.
        self.publish(7_000_000)
        check(not self.updates and all(c.state is self.update and _saved(c) == 2
                                       for c in self.cores.values()), "incomplete publication")
        check(len(self.trace) == len(self.rows) == self.received == 84+self.queued,
              "unaccounted propagation frame")
        actions = {row[3] for row in self.decisions}
        src, dst = self.path[0], self.path[-1]
        a, b = uint(src, 32), uint(dst, 32)
        for n, core in self.cores.items():
            db = core.journal.db
            requests = db.execute("SELECT source,destination,message,request,plaintext FROM requests")
            writes = db.execute("SELECT source,message,request FROM deliveries")
            receipts = db.execute("SELECT source,message,phase,result,error FROM receipts")
            check(requests.fetchall() == [(a, b, self.msg, self.request, self.body)]*(
                      n == src and "START" in actions)
                  and writes.fetchall() == [(a, self.msg, self.request)]*(n == dst and "NEW" in actions)
                  and receipts.fetchall() == [(a, self.msg, 2, digest(self.request), None)]*(
                      n == src and "RECEIPT" in actions), "modeled application journals")


def replay(case, states, links, rights, rows, seen):
    """Return normalized sends and per-tick decisions for one trusted case."""
    check(type(rows) is list and 84 <= len(rows) <= 98, "propagation frame count")
    with ExitStack() as stack:
        reader = _Propagation(case, states, links, rights, rows, stack)
        reader.prepare()
        if reader.leg_at(T, case.path, 5):
            reader.leg_at(T+8*HOP, case.path[::-1], 6)
        reader.finish_case()
        check(seen.isdisjoint(reader.seen), "repeated identifier across trials")
        seen.update(reader.seen)
        return reader.trace, reader.decisions
