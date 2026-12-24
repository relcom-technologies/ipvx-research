"""Replay ROUTE-008 over signed local logs joined to Ethernet captures.

The outer audit checks the fault schedule, timing, traffic and signatures.
A tap-visible omission is validated on a disposable BCP copy. It never
advances the replaying receiver's handshake, route cache or replay floor.
"""
from contextlib import closing
from copy import copy
from functools import partial

from profile8 import FAIL, HALT, PEER_LINKS, PROFILE, check, elapsed
from protocol import Worker, fresh
from six_protocol import control, lookup
from seven_protocol import Recovery, probe_replacement, verify as replay
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet


def omitted(core, raw, clock):
    """Use the exact pre-loss session and pending transcript in isolation."""
    with closing(Journal()) as journal:
        core.journal.db.backup(journal.db)
        observer = copy(core)
        observer.journal = journal
        # The tables contain immutable records. Isolate all mutable ledgers.
        for key in ("_sessions", "_floors", "_routes", "_hellos", "_confirms", "_challenges"):
            setattr(observer, key, getattr(core, key).copy())
        return observer.receive(raw, **clock)


class Confirmation(Recovery):
    def __init__(self, core, seen, failed, due, previous, tested, reopened, *, losses, final):
        super().__init__(core, seen, failed, due, previous, tested, reopened)
        self.losses, self.final = losses, final
        # Keep the pre-outage sample even if an intermediate handshake
        # succeeds at one or both peers and is subsequently superseded.
        self.original = previous.copy() if reopened else {}
        self.installed = {}
        self.provisional = set()
        self.return_due = None

    def handshake(self, frame, peer, sending, clock):
        k, f = frame.kind, frame.fields
        n = self.node
        if k == 1 and not sending and peer in self.sessions and peer not in self.original:
            check(not self.reopened and peer in self.failed and peer in self.previous,
                  "missing original session")
            self.original[peer] = self.previous[peer]
        if peer not in self.original:
            return super().handshake(frame, peer, sending, clock)

        if k == 1:
            phase = self.handshakes.get(peer)
            if sending and peer in self.provisional:
                check(self.reopened and phase == (n, 3), "unconfirmed retry")
            elif not sending and (phase == (peer, 2) or peer in self.installed):
                # Before a lost CONFIRM the receiver still has a pending
                # challenge. With lost return traffic it has a new session.
                check(peer in self.failed, "retry from surviving neighbour")
            else:
                # The initial batch and the single crossed HELLO retain
                # exactly the ROUTE-007 policy, including the prefer event.
                return super().handshake(frame, peer, sending, clock)
            self.handshakes.pop(peer)
            self.nonces[peer] = f["nonce"]
        else:
            check(self.nonces.get(peer) == f["initiator_nonce"], "superseded HELLO")
        prior = self.sessions.get(peer)
        Worker.handshake(self, frame, peer, sending, clock)
        if k != 3:
            return
        current = self.sessions[peer]
        original = self.original[peer][0].identity
        retired = {prior, original}
        check(current not in retired and current in self.core._sessions and
              retired.isdisjoint(self.core._sessions) and
              all(sid not in retired for sid, _ in self.core._floors), "session retirement")
        self.installed[peer] = clock
        for direction in (False, True):
            self.sequence[peer, direction] = 0
        if sending:
            check(self.reopened, "unexpected surviving initiator")
            self.provisional.add(peer)
        else:
            check(self.return_due is None and peer not in self.provisional, "overlapping return")
            self.return_due = peer

    def advertisement(self, frame, peer, sending, key, clock):
        f = frame.fields
        direct = len(f["path"]) == 1 and f["path"][0] > 2
        if sending and self.return_due is not None:
            check(direct and peer == self.return_due, "missing direct return")
            self.return_due = None
        elif sending:
            check(not direct, "unsolicited direct return")
        if direct:
            check(f["path"] == ((self.node if sending else peer),) and f["sequence"] == 1
                  and not f["edges"] and f["expires"] == f["issued"]+2
                  and clock["now"]-1 <= f["issued"] <= clock["now"], "return scope")
            if sending:
                fresh(self.seen, f["nonce"])
            else:
                check(peer in self.provisional, "unsolicited session proof")
                self.provisional.remove(peer)
            return
        Worker.advertisement(self, frame, peer, sending, key, clock)
        if not sending:
            # A normal signed ROUTE on this exact session is also evidence.
            # PublicCore.accept and Worker.link have already checked it.
            self.provisional.discard(peer)
        ready = not self.provisional and len(self.sessions) == len(PEER_LINKS[self.node])
        if sending:
            check(ready and (f["nonce"], f["path"][1:]) not in self.held,
                  "export while provisional or reuse of held suffix")
        elif not ready:
            check(self.reopened and self.node > 2, "unexpected partial cache")
            self.held.add((f["nonce"], f["path"]))
            self.pending = ("hold", peer, key)

    def loss(self, peer, key, raw, clock):
        check({self.node, peer} == {7, 13} and peer in self.original and
              raw[20] in (3, 4), "loss outside replacement link")
        decision = omitted(self.core, raw, clock)
        f = decision.frame.fields
        if decision.action == "ADMIT_SESSION":
            check(self.handshakes[peer] == (peer, 2) and
                  f["initiator_nonce"] == self.nonces[peer], "lost CONFIRM binding")
        else:
            check(decision.action == "CACHE_ROUTE" and peer in self.provisional,
                  "lost announcement outside provisional session")
            # This counter tracks observed transmissions, not accepted
            # sequence floors. An omitted first ROUTE leaves a real gap.
            self.link(peer, False, f, clock)
        self.pending = ("loss", peer, key)

    def event(self, us, op, args, wires):
        if self.pending is not None and self.pending[0] == "loss":
            check((op, *args) == self.pending and type(args[0]) is int, "loss binding")
            self.pending = None
            return
        if self.return_due is not None:
            check(op == "tx" and args[0] == self.return_due and
                  lookup(self.node, *args, wires)[20] == 4, "return ordering")
        if op == "rx" and self.pending is None and not self.first_batch:
            peer, key = args
            if (self.node, peer, key) in self.losses:
                check(us >= HALT, "loss before restart")
                self.losses.remove((self.node, peer, key))
                return self.loss(peer, key, lookup(self.node, peer, key, wires), elapsed(us))
            if peer in self.provisional:
                raw = lookup(self.node, peer, key, wires)
                frame = decode_ethernet(raw, PROFILE)[2]
                if frame.kind == 4 and frame.fields["session"] != self.sessions[peer]:
                    clock = elapsed(us)
                    try:
                        self.wire(peer, False, key, raw, clock)
                    except Reject as err:
                        old = self.original[peer][0]
                        check(err.code == "AUTH_FAILED" and
                              control(self.core.state, self.node, raw, clock, old) == "CACHE_ROUTE",
                              "old announcement binding")
                        self.stale.setdefault(peer, []).append(raw)
                        self.pending = ("reject", peer, key, err.code)
                        return
                    raise ValueError("accepted stale provisional announcement")
        super().event(us, op, args, wires)

    def complete(self):
        check(not self.provisional and self.return_due is None and
              self.original.keys() == self.installed.keys(), "missing session proof")
        for peer, clock in self.installed.items():
            current = self.core._sessions[self.sessions[peer]]
            old, sample = self.original[peer]
            probe_replacement(self.core.state, self.node, sample, clock, old, current)
            for raw in self.stale.pop(peer, []):
                probe_replacement(self.core.state, self.node, raw, clock, old, current)
            self.tested.add(peer)
            self.final[self.node, peer] = current.identity
        super().complete()


def verify(state, rows, wires):
    """Check all public local histories, including discarded and provisional input."""
    failed = {n for n, row in rows.items() if row["restart"]}
    check(any(set(nodes) == failed for nodes in FAIL.values()), "restart set")
    losses = {(n, e[2], e[3]) for n, row in rows.items() for e in row["events"] if e[1] == "loss"}
    check(len(losses) in (1, 2), "missing or excessive injected loss")
    final = {}
    recovery = partial(Confirmation, losses=losses, final=final)
    probes = replay(state, rows, wires, recovery=recovery)
    check(len(final) == probes and all(final.get((b, a)) == s for (a, b), s in final.items()),
          "disagreement on final session")
    check(not losses, "unbound loss")
    return probes
