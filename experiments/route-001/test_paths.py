"""Two authorized branches, real signatures, synthetic sessions and link events."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest

from bcp import build
from bcp.core import Core, Session
from bcp.journal import Journal
from bcp.wire import Reject, digest, ethernet
from runners.bcp02.routes import advertise
from select_path import choose

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "bcp"))
from fixtures import MONO, NOW, PROFILE, encryption, signing, state

A, B, R, S = 1, 2, 3, 4
CLOCK = dict(now=NOW, monotonic=MONO, clock_trusted=True)


def mac(n):
    return b"\x02" + n.to_bytes(5, "big")


def link(a, b):
    return digest(bytes(sorted((a, b))))


class Paths(unittest.TestCase):
    def network(self, *, costs=(1, 2), order=(R, S), cheap=False):
        view = state()
        snap = view.packet
        template = next(iter(snap.edges.values()))
        self.policy = next(p for p in snap.connections.values() if p.source == A)
        edges = {}
        for relay, cost in zip((R, S), costs):
            for a, b in ((A, relay), (relay, A), (relay, B), (B, relay)):
                rule = digest(bytes((a, b)))
                edges[rule] = replace(template, rule=rule, source=a, destination=b, cost=cost)
        self.policy = replace(self.policy, allowed_edges=frozenset(edges))
        if cheap:
            extra = replace(edges[digest(bytes((A, S)))], rule=digest(b"forbidden"), cost=0)
            edges[extra.rule] = extra
        snap = replace(snap, edges=edges, connections={self.policy.rule: self.policy})
        self.view = replace(view, packet=snap, latest=snap)
        self.cores = {}
        for n in (A, B, R, S):
            journal = Journal()
            self.addCleanup(journal.close)
            self.cores[n] = Core(PROFILE, n, mac(n), self.view, journal,
                                 decryption_key=encryption(n) if n in (A, B) else None)
        self.up = {}
        for relay in order:
            for a, b in ((A, relay), (relay, B)):
                sid = link(a, b)
                for n in (a, b):
                    core = self.cores[n]
                    core._sessions[sid] = Session(sid, a, b, mac(a), mac(b), 1, 1, NOW+200, MONO+200)
                    core._floors[sid, a] = core._floors[sid, b] = 0
            self.up[relay] = {link(A, relay)}
            self.announce(relay)

    def send(self, a, b, frame):
        raw = ethernet(mac(b), mac(a), frame.encode())
        return self.cores[b].receive(raw, **CLOCK)

    def announce(self, relay, seq=1, tamper=False):
        snap = self.view.packet
        nonce = digest(bytes((relay, seq)))
        origin = advertise(PROFILE, snap.checkpoint, snap.nodes[B], signing(B), link(relay, B),
                           seq, nonce, NOW, NOW+30)
        self.assertEqual(self.send(B, relay, origin).action, "CACHE_ROUTE")
        suffix = advertise(PROFILE, snap.checkpoint, snap.nodes[relay], signing(relay), link(A, relay),
                           seq, nonce, NOW, NOW+30, suffix=origin,
                           edge=(digest(bytes((relay, B))), 1), view=self.view)
        self.assertEqual(suffix.fields["node_signatures"][1:], origin.fields["node_signatures"])
        if tamper:
            raw = bytearray(suffix.encode())
            raw[-1] ^= 1
            self.cores[A].receive(ethernet(mac(A), mac(relay), bytes(raw)), **CLOCK)
        self.assertEqual(self.send(relay, A, suffix).action, "CACHE_ROUTE")
        return suffix

    def pick(self, **args):
        return choose(self.cores[A], **dict(CLOCK, destination=B, up=self.up,
                      connection=(self.policy.rule, 1), traffic=0, size=20) | args)

    def deliver(self, path, attempt):
        snap = self.view.packet
        relay = path.nodes[1]
        frame = build.packet(PROFILE, 5, snap.checkpoint, snap.nodes[A], snap.nodes[B], self.policy,
            digest(b"same logical message"), digest(bytes([attempt])), b"test", path.nodes, path.edges,
            path.session, attempt, 0, signing(A), signing(A), encryption(B).public_key(),
            issued=NOW, expires=NOW+60)
        decision = self.send(A, relay, frame)
        self.assertEqual(decision.action, "FORWARD")
        self.assertIsNone(decision.plaintext)
        out = build.rewrap(frame, link(relay, B), attempt, 1, signing(relay))
        return self.send(relay, B, out)

    def test_loss_retry_and_recovery(self):
        self.network()
        first = self.pick()
        self.assertEqual(first.nodes, (A, R, B))
        self.assertEqual(self.deliver(first, 1).disposition, "NEW")
        self.up.pop(R)
        backup = self.pick()
        self.assertEqual(backup.nodes, (A, S, B))
        self.assertEqual(self.deliver(backup, 2).disposition, "DUPLICATE")
        self.up[R] = {link(A, R)}
        self.assertEqual(self.pick(), first)

    def test_equal_cost_has_stable_tie_break(self):
        for order in ((R, S), (S, R)):
            self.network(costs=(2, 2), order=order)
            self.assertEqual(self.pick().nodes, (A, R, B))

    def test_parallel_rules_with_equal_cost_ignore_arrival_order(self):
        """Only the rule differs. The core list then keeps arrival order, the choice must not."""
        listed, chosen = [], []
        for order in ((0, 1), (1, 0)):
            self.network(costs=(1, 9))
            snap = self.view.packet
            first = snap.edges[digest(bytes((R, B)))]
            rules = (first, replace(first, rule=digest(b"parallel rule")))
            self.policy = replace(self.policy, allowed_edges=frozenset([*snap.edges, rules[1].rule]))
            snap = replace(snap, edges={**snap.edges, rules[1].rule: rules[1]},
                           connections={self.policy.rule: self.policy})
            self.view = replace(self.view, packet=snap, latest=snap)
            for core in self.cores.values():
                core.state = self.view
                core._routes.clear()
            for seq, i in enumerate(order, 5):
                nonce = digest(bytes([seq]))
                origin = advertise(PROFILE, snap.checkpoint, snap.nodes[B], signing(B), link(R, B),
                                   seq, nonce, NOW, NOW+30)
                self.send(B, R, origin)
                self.send(R, A, advertise(PROFILE, snap.checkpoint, snap.nodes[R], signing(R), link(A, R),
                                          seq, nonce, NOW, NOW+30, suffix=origin,
                                          edge=(rules[i].rule, 1), view=self.view))
            listed.append([f.fields["edges"][0][0] for f in self.cores[A].routes(**CLOCK)])
            chosen.append(self.pick().edges[1][0])
        self.assertEqual(listed[0], listed[1][::-1])
        self.assertEqual(chosen, [min(rule.rule for rule in rules)]*2)

    def test_ineligible_cheap_first_edge_cannot_win(self):
        self.network(costs=(2, 3), cheap=True)
        self.assertEqual(self.pick().cost, 4)
        self.up.pop(R)
        self.assertEqual(self.pick().cost, 6)

    def test_withdrawn_backup_prevents_retry(self):
        self.network()
        self.up.pop(R)
        snapshot = self.view.packet
        edges = dict(snapshot.edges)
        rule = digest(bytes((S, B)))
        edges[rule] = replace(edges[rule], version=2, status=2)
        point = replace(snapshot.checkpoint, number=snapshot.checkpoint.number+1,
                        block_hash=digest(b"new block"), state_root=digest(b"new state"))
        self.cores[A].state = replace(self.view, latest=replace(snapshot, checkpoint=point, edges=edges))
        self.assertEqual(self.pick(up={R: {link(A, R)}}).nodes, (A, R, B))
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.pick()

    def test_signature_and_loop(self):
        self.network()
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.announce(S, seq=2, tamper=True)
        frame = self.announce(R, seq=2)
        with self.assertRaisesRegex(Reject, "ROUTE_INVALID"):
            advertise(PROFILE, self.view.packet.checkpoint, self.view.packet.nodes[R], signing(R),
                      link(A,R), 3, frame.fields["nonce"], NOW, NOW+30, suffix=frame, view=self.view)

    def test_wrong_session_oversize_and_expiry(self):
        self.network()
        self.assertEqual(self.pick(size=584).nodes, (A, R, B))
        for change in (dict(up={S: {link(A, R)}}), dict(up={}), dict(size=585), dict(monotonic=MONO+6)):
            with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
                self.pick(**change)
