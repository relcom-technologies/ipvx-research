"""Exercise the local selector with signed advertisements and two IXO3 receipts."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from fixture13 import LocalOpening
from choice import choose_pair
import rank
from bcp.wire import Reject
from topology import connection, edge, path, state_root, state, tag


HERE = Path(__file__).resolve().parent


def restrict(lab, *, limits=(), reverse=None, extra_first=False, extra_return=False):
    """Create a fresh public genesis before any handshake. Keep the cached fixture intact."""
    view = state()
    packet = view.packet
    edges, policies = dict(packet.edges), dict(packet.connections)
    for a, b, size in limits:
        key = edge(a, b)
        edges[key] = replace(edges[key], max_ciphertext=size)
    if reverse is not None:
        key = connection(3-lab.source, lab.source)
        policies[key] = replace(policies[key], **reverse)
    if extra_first:
        a, b = path(3, 0, lab.source)[:2]
        key = tag("parallel", a, b)
        # Copy the unrestricted genesis edge, before the first rule was capped.
        edges[key] = replace(packet.edges[edge(a, b)], rule=key)
        cid = connection(lab.source, 3-lab.source)
        policy = policies[cid]
        policies[cid] = replace(policy, allowed_edges=policy.allowed_edges | {key})
    if extra_return:
        b, a = path(3, 0, lab.source)[-2:]
        key = tag("reply", a, b)
        edges[key] = replace(packet.edges[edge(a, b)], rule=key, cost=0)
        cid = connection(a, lab.source)
        policy = policies[cid]
        policies[cid] = replace(policy, allowed_edges=policy.allowed_edges | {key})
    root = state_root(packet.nodes, edges, policies)
    point = replace(packet.checkpoint, state_root=root, block_hash=sha256(packet.profile+root).digest())
    lab.snap = replace(packet, edges=edges, connections=policies, checkpoint=point)
    for core in lab.cores.values():
        core.state = replace(view, packet=lab.snap, latest=lab.snap)


def start(lab):
    return lab.open_pair(17, sha256(b"local path choice").digest(), secrets.token_bytes(16),
                         tuple(secrets.token_bytes(32) for _ in range(4)))


class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.go = Path(temp.name)/"rank"
        subprocess.run(["go", "build", "-o", cls.go, "rank.go"], cwd=HERE, check=True, timeout=120)

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch("socket.socket", side_effect=AssertionError("network use")))

    def compare(self, lab, want):
        opts = lab.options(lab.us())
        raw = rank.encode(opts)
        reply = subprocess.run([self.go], input=raw, check=True, capture_output=True, timeout=5)
        self.assertEqual(reply.stdout, rank.select(raw))
        if want:
            self.assertEqual([x.nodes for x in choose_pair(opts)], want)
        else:
            self.assertEqual(reply.stdout, b"\x00")
            with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
                choose_pair(opts)

    def opened(self, lab, primary, backup):
        _, accepted = start(lab)
        self.assertEqual([m.total for m in accepted], [17, 17])
        self.assertEqual(lab.paths, [primary, backup])
        self.assertEqual((len(lab.frames), len(lab.packets)), (320, 28))
        self.compare(lab, lab.paths)
        for i in (0, 1):
            lab.renew(i)
        self.assertEqual((len(lab.frames), len(lab.report["renewals"])), (348, 2))
        self.compare(lab, lab.paths)

    def test_base_and_bulk_only_limit(self):
        for source in (1, 2):
            low, high = path(3, 0, source), path(23, 0, source)
            for limit in (None, 1307, 1308):
                with self.subTest(source=source, limit=limit):
                    lab = LocalOpening(source, self.stack)
                    if limit is not None:
                        restrict(lab, limits=[(*low[3:5], limit)])
                    self.opened(lab, path(3, 1, source) if limit == 1307 else low, high)

    def test_alternate_first_rule_for_same_signed_suffix(self):
        lab = LocalOpening(1, self.stack)
        low = path(3, 0)
        restrict(lab, limits=[(*low[:2], 144)], extra_first=True)
        self.opened(lab, low, path(23, 0))
        self.assertEqual(lab.selected[0].edges[0], (tag("parallel", *low[:2]), 1))

    def test_short_return_cannot_be_backup(self):
        for source in (1, 2):
            lab = LocalOpening(source, self.stack)
            low, high = path(3, 0, source), path(23, 0, source)
            restrict(lab, limits=[(high[-1], high[-2], 185)])
            self.opened(lab, high, low)

    def test_no_pair_sends_no_request(self):
        for config in (dict(reverse={"max_ciphertext": 185}), dict(reverse={"traffic_mask": 1}),
                       dict(reverse={"max_hops": 6}), dict(limits=[(1, 3, 1307)]),
                       dict(limits=[(2, 22, 153)])):
            with self.subTest(config=config):
                lab = LocalOpening(1, self.stack)
                restrict(lab, **config)
                with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
                    start(lab)
                self.assertEqual((len(lab.frames), lab.paths, lab.packets), (292, [], []))
                self.compare(lab, [])

    def test_no_reverse_advertisement_withholds_receipt(self):
        class Missing(LocalOpening):
            def discover(self):
                super().discover()
                self.cores[3-self.source]._routes.clear()

        for source in (1, 2):
            lab = Missing(source, self.stack)
            with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
                start(lab)
            self.assertEqual([f.kind for f in lab.packets], [5]*7)
            self.assertEqual((lab.paths, lab.report["opens"]), ([], []))
            self.compare(lab, [path(3, 0, source), path(23, 0, source)])

    def test_no_substitution_after_loss_of_authority(self):
        lab = LocalOpening(1, self.stack)
        start(lab)
        old = lab.paths[1]
        lab.cores[1].state = state(1)
        self.compare(lab, [path(3, 0), path(23, 1)])
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            lab.renew(1)
        self.assertEqual((lab.paths[1], lab.report["renewals"], len(lab.frames)), (old, [], 320))

    def test_change_during_opening_prevents_publication(self):
        class Withdraw(LocalOpening):
            def transmit(self, a, b, frame, expected):
                decision = super().transmit(a, b, frame, expected)
                if len(self.frames) == 320:
                    self.cores[self.source].state = state(1)
                return decision

        lab = Withdraw(2, self.stack)
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            start(lab)
        self.assertEqual((len(lab.frames), lab.paths, lab.report["opens"]), (320, [], []))

    def test_return_rule_withdrawn_during_refresh(self):
        lab = LocalOpening(1, self.stack)
        restrict(lab, extra_return=True)
        start(lab)
        selected = tag("reply", 2, 22)
        self.assertEqual(lab.packets[7].fields["edges"][0], (selected, 1))
        announce = lab._announce

        def update(nodes):
            announce(nodes)
            if len(lab.frames) == 334:
                # The destination still has a legal
                # fallback via the same nodes, but the reply binding is gone.
                core = lab.cores[2]
                snap = lab.snap
                edges = dict(snap.edges)
                edges[selected] = replace(edges[selected], status=2, version=2)
                root = state_root(snap.nodes, edges, snap.connections)
                point = replace(snap.checkpoint, number=2, state_root=root,
                                block_hash=sha256(snap.checkpoint.block_hash+root).digest())
                core.state = replace(core.state, latest=replace(snap, checkpoint=point, edges=edges))

        with patch.object(lab, "_announce", side_effect=update), self.assertRaisesRegex(
                Reject, "NO_AUTHORIZED_ROUTE"):
            lab.renew(0)
        self.assertEqual(lab.report["renewals"], [])
        fallback = lab._choose(2, lab.us(), 1, 154, via=lab.paths[0][::-1])
        self.assertEqual(fallback.edges[0], (edge(2, 22), 1))

    def test_clock_rollback_after_empty_projection(self):
        lab = LocalOpening(1, self.stack)
        lab.discover()
        before = lab.us()
        self.assertEqual(len(lab.options(before)), 12)
        self.assertFalse(lab.options(before+5_000_001))
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            lab.options(before)

    def test_journal_error_is_distinct_from_no_pair(self):
        lab = LocalOpening(2, self.stack)
        lab.discover()
        core = lab.cores[2]
        successor = state(1)
        core.state = replace(successor, attestation=replace(
            successor.attestation, latest_extends_saved=None))
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            lab.options(lab.us())
        core.state = successor
        self.assertTrue(lab.options(lab.us()))
        core.state = state()
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            lab.options(lab.us())

    def test_carrier_expiry_state_and_time(self):
        lab = LocalOpening(1, self.stack)
        lab.discover()
        with patch.object(lab.circuit, "up", side_effect=lambda a, b: b != 3):
            self.compare(lab, [])
        with self.assertRaisesRegex(Reject, "TIME_UNTRUSTED"):
            lab.options(0)
        lab.circuit.now += 5_000_001
        self.compare(lab, [])
        lab.cores[1].state = None
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            lab.options(lab.us())
