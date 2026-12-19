"""Replay signed ROUTE-009 Ethernet histories with one deferred reply.

The outer audit joins the signed reports to the tap and checks the global
schedule. Here rx is the actual wire receipt. Only resume charges the
receiver's control budget. The independent slot replay is a separate check.
"""
from contextlib import closing
from copy import copy
from functools import partial

from profile8 import FAIL, HALT, NOW, PROFILE, check, elapsed, mac
from eight_protocol import Confirmation
from seven_protocol import verify as replay
from six_protocol import lookup
from bcp.journal import Journal
from bcp.wire import decode_ethernet


def placement(events, wires, receiver, peer, key, kind):
    """Bind the presentation to the second attempt on this local port."""
    replies = [(i, e[3]) for i, e in enumerate(events)
               if e[0] >= HALT and e[1:3] == ["rx", peer]
               and lookup(receiver, peer, e[3], wires)[20] == kind]
    check(len(replies) == 2 and replies[0][1] == key and replies[1][1] != key,
          "expected the first of two recovery replies")
    (first, _), (second, other) = replies
    resumes = [i for i, e in enumerate(events) if e[1] == "resume"]
    check(len(resumes) == 1 and resumes[0] > first+1, "presentation order")
    i = resumes[0]
    trigger = events[i-1]
    check(len(trigger) == 4 and trigger[2] == peer, "presentation trigger port")
    frame = decode_ethernet(lookup(receiver, *trigger[2:], wires), PROFILE)[2]
    current = decode_ethernet(wires[other], PROFILE)[2].fields
    pending = i < second
    if pending:
        check(trigger[1] == "tx" and frame.kind == kind-1, "wrong retry trigger")
        if kind == 2:
            check(frame.fields["nonce"] == current["initiator_nonce"], "retry HELLO")
        else:
            check(frame.fields["session"] == current["session"], "retry CHALLENGE")
    else:
        f = frame.fields
        check(trigger[1] == ("rx" if kind == 2 else "tx") and frame.kind == 4
              and f["path"] == ((peer if kind == 2 else receiver),)
              and f["session"] == current["session"] and f["sequence"] == 1
              and f["expires"] == f["issued"]+2, "wrong direct return trigger")
    return pending, current


def authenticate(core, raw, us, *, charge):
    """Test full ordinary BCP admission without installing the older session."""
    with closing(Journal()) as journal:
        core.journal.db.backup(journal.db)
        observer = copy(core)
        observer.journal = journal
        for name in ("_sessions", "_floors", "_routes", "_hellos", "_confirms", "_challenges"):
            setattr(observer, name, getattr(core, name).copy())
        decision = observer.receive(raw, **elapsed(us))
        if charge:
            core._last_monotonic = observer._last_monotonic
            core._control_at = observer._control_at
            core._control_tokens = observer._control_tokens
    check(decision.action == {2: "CONFIRM_SESSION", 3: "ADMIT_SESSION"}[decision.frame.kind],
          "unexpected reply action")
    return decision.frame.fields


class Deferred(Confirmation):
    def __init__(self, *args, target, pending_phase, current, **kwargs):
        super().__init__(*args, losses=set(), **kwargs)
        self.target, self.pending_phase, self.current = target, pending_phase, current
        self.saved = False

    def event(self, us, op, args, wires):
        receiver, peer, key = self.target
        if self.pending is not None and self.pending[0] in ("defer", "superseded"):
            check((op, *args) == self.pending and type(args[0]) is int, "deferred decision binding")
            self.pending = None
            return
        if op != "resume" and not (op == "rx" and self.node == receiver and args == [peer, key]):
            return super().event(us, op, args, wires)

        presenting = op == "resume"
        check(self.node == receiver and args == [peer, key] and type(args[0]) is int
              and self.saved == presenting and self.pending is None and not self.first_batch
              and self.return_due is None and peer in self.original and us >= HALT,
              "unexpected deferred input")
        raw = lookup(receiver, peer, key, wires)
        kind = raw[20]
        initiator, responder = (receiver, peer) if kind == 2 else (peer, receiver)
        f = authenticate(self.core, raw, us, charge=presenting)
        check((f["initiator"], f["responder"]) == (initiator, responder)
              and (f["initiator_mac"], f["responder_mac"]) == (mac(initiator), mac(responder))
              and f["checkpoint"] == self.core.state.packet.checkpoint and f["expires"] == NOW+200
              and f["initiator_nonce"] != self.current["initiator_nonce"]
              and f["session"] != self.current["session"] and self.sessions.get(peer) != f["session"],
              "deferred reply identity")
        phase = 3 if presenting and not self.pending_phase else kind-1
        expected = self.current if presenting else f
        check(self.handshakes.get(peer) == (initiator, phase)
              and self.nonces.get(peer) == expected["initiator_nonce"], "deferred attempt order")
        if phase == 3:
            check(self.sessions.get(peer) == self.current["session"]
                  and peer not in self.provisional, "unconfirmed replacement")
        self.saved = not presenting
        self.pending = ("superseded" if presenting else "defer", peer, key)

    def complete(self):
        check(not self.saved, "deferred input never presented")
        super().complete()


def verify(state, rows, wires, receiver, peer, key):
    """Replay all generations and return the directed stale-session probe count."""
    failed = {n for n, row in rows.items() if row["restart"]}
    check(any(set(nodes) == failed for nodes in FAIL.values())
          and type(receiver) is int and type(peer) is int and {receiver, peer} == {7, 13},
          "deferred trial scope")
    kind = lookup(receiver, peer, key, wires)[20]
    initiator = 13 if failed == {13} else 7
    check(kind in (2, 3) and (receiver if kind == 2 else peer) == initiator,
          "deferred reply direction")
    for op in ("tx", "rx"):
        keys = [e[3] for row in rows.values() for e in row["events"] if e[1] == op]
        check(len(keys) == len(wires) and set(keys) == wires.keys(), "wire coverage")
    pending, current = placement(rows[receiver]["events"], wires, receiver, peer, key, kind)
    final = {}
    recovery = partial(Deferred, target=(receiver, peer, key), pending_phase=pending,
                       current=current, final=final)
    probes = replay(state, rows, wires, recovery=recovery)
    check(len(final) == probes and final.get((receiver, peer)) == current["session"]
          and all(final.get((b, a)) == sid for (a, b), sid in final.items()),
          "disagreement on final session")
    return probes
