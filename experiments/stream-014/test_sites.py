"""Admission, renewal and failure cases with synthetic time and no I/O."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from sites import Reject, Sites, TOTAL, edge, expected, state_root


class SiteTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch("socket.socket", side_effect=AssertionError("network use")))
        self.lab = lab = Sites(1, "final", stack)
        lab.admit(bytes(TOTAL))
        self.now = 0
        lab.start_clock(lambda: self.now)
        lab.cut()
        self.now = 2_500_000

    def test_loss_disables_each_primary_link(self):
        lab = self.lab
        self.assertEqual(tuple(lab.paths), expected(1, "final"))
        for index, nodes in enumerate(lab.paths):
            for a, b in zip(nodes, nodes[1:]):
                self.assertEqual(lab.up_link(a, b), index == 1)
                self.assertEqual(lab.up_link(b, a), index == 1)
        with self.assertRaises(ValueError):
            lab.cut()
        self.assertEqual(lab.extend(), 6_700_000)
        with self.assertRaises(ValueError):
            lab.extend()

    def test_outside_refresh_window(self):
        for self.now in (2_499_999, 2_650_001, 4_000_000):
            with self.assertRaises(ValueError):
                self.lab.extend()
        self.assertEqual(self.lab.report["renewals"], [])

    def test_neighbour_session_replaced(self):
        lab = self.lab
        a, b = lab.paths[1][3:5]
        lab.session[a, b] = bytes(32)
        with self.assertRaises(ValueError):
            lab.extend()
        self.assertEqual(lab.report["renewals"], [])

    def test_return_rule_withdrawn_before_extension(self):
        lab = self.lab
        nodes = lab.paths[1][::-1]
        rule = edge(*nodes[:2])
        core = lab.cores[nodes[0]]
        snap = lab.snap
        edges = dict(snap.edges)
        edges[rule] = replace(edges[rule], status=2, version=2)
        root = state_root(snap.nodes, edges, snap.connections)
        point = replace(snap.checkpoint, number=2, state_root=root,
                        block_hash=sha256(snap.checkpoint.block_hash+root).digest())
        core.state = replace(core.state, latest=replace(snap, checkpoint=point, edges=edges))
        with self.assertRaises(Reject):
            lab.extend()
        self.assertEqual((len(lab.frames), lab.report["renewals"]), (320, []))

    def test_expired_before_commit(self):
        lab = self.lab
        original = lab._announce

        def delayed(nodes):
            original(nodes)
            if len(lab.frames) == 334:
                self.now = 4_000_000

        with patch.object(lab, "_announce", side_effect=delayed), self.assertRaises(ValueError):
            lab.extend()
        self.assertEqual(len(lab.frames), 334)


if __name__ == "__main__":
    unittest.main()
