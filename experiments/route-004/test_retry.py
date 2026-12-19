"""Exercise the local retry policy with signed routes and verified receipts."""
from collections import Counter
from dataclasses import replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "route-003"))
from retry import Flow, response
from topology import NOW, PROFILE, connection, edge, encrypt, mac, path, payload, sign, state, state_root, tag
from bcp import build
from bcp.core import Core, Decision, Session
from bcp.journal import Journal
from bcp.wire import Reject, digest, ethernet
from runners.bcp02.routes import advertise
from select_path import choose

PRIMARY = path(3, 0)
BACKUP = path(23, 0)
# A different first hop still reaches relays 7 and 13 on the primary route.
SHARED = BACKUP[:3] + PRIMARY[3:5] + BACKUP[5:]
MESSAGE, DATA = tag("message", 1, 1), payload(1, 1)
SIZE = len(DATA) + 16
RECEIPT = build.receipt_plaintext(1, MESSAGE, digest(DATA), 1)
SENT = 100_000
DUE, END = SENT + 1_000_000, SENT + 2_000_000


def view():
    original = state()
    snap = original.packet
    edges = dict(snap.edges)
    for a, b in ((24, 7), (7, 24), (13, 39), (39, 13)):
        edges[edge(a, b)] = replace(edges[edge(7, 13)], rule=edge(a, b), source=a, destination=b)
    policies = {k: replace(v, allowed_edges=frozenset(edges)) for k, v in snap.connections.items()}
    root = state_root(snap.nodes, edges, policies)
    point = replace(snap.checkpoint, block_hash=digest(PROFILE + root), state_root=root)
    snap = replace(snap, checkpoint=point, edges=edges, connections=policies)
    return replace(original, packet=snap, latest=snap)


def withdraw(core, a, b):
    snap = core.state.latest
    key = edge(a, b)
    edges = dict(snap.edges)
    edges[key] = replace(edges[key], version=2, status=2)
    root = state_root(snap.nodes, edges, snap.connections)
    point = replace(snap.checkpoint, number=2, block_hash=digest(snap.checkpoint.block_hash + root),
                    state_root=root)
    core.state = replace(core.state, latest=replace(snap, checkpoint=point, edges=edges))


def context(at):
    return dict(now=NOW + at // 1_000_000, clock_trusted=True)


def session(a, b):
    return tag("retry/session", *sorted((a, b)))


class Retry(unittest.TestCase):
    def setUp(self):
        self.view = view()
        self.cores = {}
        self.sequence = Counter()
        for nodes in (PRIMARY, SHARED, BACKUP):
            for n in nodes:
                if n not in self.cores:
                    journal = Journal()
                    self.addCleanup(journal.close)
                    self.cores[n] = Core(PROFILE, n, mac(n), self.view, journal,
                                         decryption_key=encrypt(n) if n == 1 else None)
            for a, b in zip(nodes, nodes[1:]):
                sid = session(a, b)
                link = Session(sid, a, b, mac(a), mac(b), 1, 1, NOW + 60, 60)
                for n in (a, b):
                    self.cores[n]._sessions[sid] = link
        for nodes in (PRIMARY, SHARED, BACKUP):
            self.announce(nodes)
        self.up = {n: {session(1, n)} for n in (3, 23)}
        self.flow = Flow(self.cores[1], 2, (connection(1, 2), 1))

    def seq(self, a, b):
        self.sequence[a, b] += 1
        return self.sequence[a, b]

    def receive(self, a, b, frame, at):
        raw = ethernet(mac(b), mac(a), frame.encode())
        return self.cores[b].receive(raw, monotonic=at / 1e6, **context(at))

    def announce(self, nodes):
        suffix = None
        snap = self.view.packet
        for i in range(len(nodes) - 1, 0, -1):
            a, b = nodes[i], nodes[i - 1]
            frame = advertise(PROFILE, snap.checkpoint, snap.nodes[a], sign(a), session(a, b),
                              self.seq(a, b), tag("route", *nodes), NOW, NOW + 30,
                              suffix=suffix, edge=(edge(a, nodes[i + 1]), 1) if suffix else None,
                              view=self.view)
            decision = self.receive(a, b, frame, 0)
            self.assertEqual(decision.action, "CACHE_ROUTE")
            suffix = decision.frame

    def first(self, at):
        return self.flow.initial(at, SIZE, up=self.up, **context(at)).nodes

    def start(self, at=SENT):
        nodes = self.first(at)
        self.assertEqual(nodes, PRIMARY)
        self.flow.start(at, nodes, MESSAGE, DATA)

    def retry(self, at=DUE):
        return self.flow.retry(at, up=self.up, **context(at)).nodes

    def reverse(self, forward, at):
        up = {n: {session(2, n)} for n in (22, 42)}
        return response(self.cores[2], (connection(2, 1), 1), forward, len(RECEIPT) + 16,
                        up=up, monotonic=at / 1e6, **context(at))

    def receipt(self, forward, at):
        route = self.reverse(forward, at)
        snap = self.view.packet
        frame = build.packet(PROFILE, 6, snap.checkpoint, snap.nodes[2], snap.nodes[1],
                             snap.connections[connection(2, 1)], MESSAGE, tag("reply", at),
                             RECEIPT, route.nodes, route.edges, route.session,
                             self.seq(2, route.nodes[1]), 0, sign(2), sign(2), encrypt(1).public_key(),
                             issued=NOW, expires=NOW + 60, request_hash=digest(DATA))
        for hop, (a, b) in enumerate(zip(route.nodes, route.nodes[1:])):
            if hop:
                frame = build.rewrap(got.frame, session(a, b), self.seq(a, b), hop, sign(a))
            if b == 1:
                return frame
            got = self.receive(a, b, frame, at)
            self.assertEqual(got.action, "FORWARD")

    def test_wait_and_single_disjoint_retry(self):
        self.start()
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.retry(DUE - 1)
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.first(DUE)
        # Ordinary selection favors the overlapping route if only hop 3 is excluded.
        for up, expected in ((self.up, PRIMARY), ({23: self.up[23]}, SHARED)):
            choice = choose(self.cores[1], destination=2, connection=(connection(1, 2), 1),
                            up=up, traffic=0, size=SIZE, monotonic=DUE / 1e6, **context(DUE))
            self.assertEqual(choice.nodes, expected)
        self.assertEqual(self.retry(), BACKUP)
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.retry(DUE + 1)

    def test_retry_limit_exclusive(self):
        self.start()
        with self.assertRaisesRegex(Reject, "EXPIRED"):
            self.retry(END)
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.retry(END + 1)

    def test_finish_limit_inclusive_and_hold_exclusive(self):
        self.announce(BACKUP[::-1])
        self.start()
        self.assertEqual(self.retry(END - 1), BACKUP)
        frame = self.receipt(BACKUP, END)
        got = self.receive(BACKUP[1], 1, frame, END)
        self.assertTrue(self.flow.finish(END, got))
        self.assertEqual(self.first(END + 1_999_999), BACKUP)
        self.assertEqual(self.first(END + 2_000_000), PRIMARY)

    def test_late_backup_receipt_does_not_start_hold(self):
        self.announce(BACKUP[::-1])
        self.start()
        self.retry()
        frame = self.receipt(BACKUP, END + 1)
        got = self.receive(BACKUP[1], 1, frame, END + 1)
        self.assertFalse(self.flow.finish(END + 1, got))
        self.assertEqual(self.first(END + 1), PRIMARY)

    def test_late_original_receipt_does_not_confirm_backup(self):
        self.announce(PRIMARY[::-1])
        self.start()
        self.retry()
        frame = self.receipt(PRIMARY, DUE + 1)
        got = self.receive(PRIMARY[1], 1, frame, DUE + 1)
        self.assertTrue(self.flow.finish(DUE + 1, got))
        self.assertEqual(self.first(DUE + 1), PRIMARY)
        with self.assertRaisesRegex(Reject, "INVALID_PAYLOAD"):
            self.flow.finish(DUE + 1, got)

    def test_early_receipt_in_journal_suppresses_retry(self):
        self.announce(PRIMARY[::-1])
        self.start()
        frame = self.receipt(PRIMARY, DUE - 1)
        self.receive(PRIMARY[1], 1, frame, DUE - 1)
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.retry()
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.flow.start(DUE, PRIMARY, MESSAGE, DATA)

    def test_invalid_evidence_cannot_finish_request(self):
        self.announce(PRIMARY[::-1])
        self.start()
        frame = self.receipt(PRIMARY, DUE)
        with self.assertRaisesRegex(Reject, "INVALID_PAYLOAD"):
            self.flow.finish(DUE, Decision("DELIVER", frame, RECEIPT, "RECEIPT"))
        bad = replace(frame, body=frame.body[:-1] + bytes([frame.body[-1] ^ 1]))
        with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
            self.receive(PRIMARY[1], 1, bad, DUE)
        got = self.receive(PRIMARY[1], 1, frame, DUE)
        wrong = replace(frame, fields=dict(frame.fields, request_hash=digest(b"other")))
        for invalid in (replace(got, action="FORWARD"), replace(got, disposition="NEW"),
                        replace(got, frame=wrong)):
            with self.assertRaisesRegex(Reject, "INVALID_PAYLOAD"):
                self.flow.finish(DUE, invalid)
        self.assertTrue(self.flow.finish(DUE, got))

    def test_exact_reverse_requires_advertisement_and_current_rights(self):
        self.announce(PRIMARY[::-1])
        self.announce(SHARED[::-1])
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.reverse(BACKUP, 0)
        self.announce(BACKUP[::-1])
        self.assertEqual(self.reverse(BACKUP, DUE).nodes, BACKUP[::-1])
        withdraw(self.cores[2], 33, 27)
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.reverse(BACKUP, DUE)

    def test_withdrawal_denies_only_disjoint_path_and_consumes_retry(self):
        self.start()
        withdraw(self.cores[1], 27, 33)
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.retry()
        with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
            self.retry(DUE + 1)

    def test_disconnected_source(self):
        self.start()
        self.up.clear()
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.retry()

    def test_expired_session_despite_fresh_announcement_and_carrier(self):
        sessions = self.cores[1]._sessions
        sid = session(1, 23)
        sessions[sid] = replace(sessions[sid], monotonic_deadline=(DUE - 1) / 1e6)
        self.start()
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.retry()
        self.assertEqual(self.first(DUE), PRIMARY)

    def test_expired_advertisements(self):
        self.start(4_000_001)
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.retry(5_000_001)

    def test_clock_rollback_and_loss_of_trust(self):
        self.start()
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.retry(SENT - 1)
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            self.flow.retry(DUE, up=self.up, now=NOW + 1, clock_trusted=False)
