"""Exercise each refresh speaker with authenticated in-memory Ethernet frames."""
from collections import deque
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from refresh21 import FIRST, STEP, Refresh, nonce
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-006"))
from exchange import MemoryCircuit, OfflineControl
from topology import connection, sign


class Local(Refresh):
    def __init__(self, lab, n, contexts):
        self.lab, self.n, self.source = lab, n, lab.source
        self.core, self.sign = lab.cores[n], sign(n)
        self.point, self.me = lab.snap.checkpoint, lab.snap.nodes[n]
        self.sessions = {b: sid for (a, b), sid in lab.session.items() if a == n}
        self.paths = lab.paths
        self.opened = {i: contexts[i] for i, p in enumerate(self.paths) if n in p}
        self.killed = False
        self.init_refresh()

    def us(self):
        return self.lab.us()

    def next_sequence(self, peer):
        return self.lab.seq(self.n, peer)

    def tx(self, peer, frame):
        self.lab.pending.append((self.n, peer, frame))

    def offer(self, k, lane):
        self.lab.grants.append((self.n, k, lane))


class Rounds(unittest.TestCase):
    def prepare(self, source=1):
        stack = ExitStack()
        self.addCleanup(stack.close)
        lab = self.lab = OfflineControl(source, MemoryCircuit(), stack)
        keys = tuple(bytes([i])*32 for i in range(1, 5))
        (_, contexts, _), _ = lab.open_pair(706561, bytes(32), bytes(range(16)), keys)
        lab.pending, lab.grants = deque(), []
        lab.circuit.now = FIRST
        self.nodes = {n: Local(lab, n, contexts) for n in set().union(*lab.paths)}

    def deliver(self):
        a, b, frame = self.lab.pending.popleft()
        got = self.lab.transmit(a, b, frame, "CACHE_ROUTE")
        self.nodes[b].refresh(got.frame, self.lab.us())
        return got.frame

    def drain(self):
        while self.lab.pending:
            self.deliver()

    def test_orders_and_failure(self):
        for source in (1, 2):
            with self.subTest(source=source):
                self.prepare(source)
                lab = self.lab
                for k in range(4):
                    lab.circuit.now = FIRST+k*STEP
                    lab.grants.clear()
                    if k == 2:
                        self.nodes[7].killed = True
                    before = len(lab.frames)
                    first = 1+k%2
                    self.nodes[first].announce(k)
                    if k % 2:
                        # Both nodes may have a cached route, but only one has sent.
                        self.drain()
                        self.assertFalse(lab.grants)
                    self.nodes[3-first].announce(k)
                    self.drain()
                    self.assertEqual(len(lab.frames)-before, 28 if k < 2 else 21)
                    self.assertCountEqual(lab.grants, [(n, k, lane)
                                                      for lane, path in enumerate(lab.paths)
                                                      if k < 2 or lane == 1 for n in path])

    def test_never_join_different_rounds(self):
        self.prepare()
        self.nodes[1].announce(0)
        self.drain()
        self.lab.circuit.now = FIRST+STEP
        self.nodes[2].announce(1)
        self.drain()
        self.assertFalse(self.lab.grants)

    def test_time_bounds_and_stale_signed_nonce(self):
        self.prepare()
        self.lab.circuit.now = FIRST-1
        with self.assertRaisesRegex(ValueError, "window"):
            self.nodes[1].announce(0)
        self.lab.circuit.now = FIRST
        self.nodes[1].announce(0)
        self.lab.circuit.now = FIRST+999_999
        with self.assertRaisesRegex(ValueError, "window"):
            self.deliver()
        self.lab.circuit.now = FIRST+STEP
        with self.assertRaisesRegex(ValueError, "binding"):
            self.deliver()
        self.assertFalse(self.lab.pending or self.lab.grants)
        self.lab.circuit.now = FIRST+STEP+999_999
        self.nodes[2].announce(1)
        self.assertEqual(len(self.lab.pending), 2)

    def test_duplicate_and_binding(self):
        self.prepare()
        self.nodes[1].announce(0)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.nodes[1].announce(0)
        got = self.deliver()
        self.assertEqual(got.fields["nonce"], nonce(self.nodes[3].opened[0], 0, 0, 1))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.nodes[3].refresh(got, self.lab.us())
        self.nodes[23].opened[1] = self.nodes[3].opened[0]
        with self.assertRaisesRegex(ValueError, "binding"):
            self.deliver()
        self.nodes[4].sessions[3] = bytes(32)
        with self.assertRaisesRegex(ValueError, "binding"):
            self.deliver()
        self.assertFalse(self.lab.pending or self.lab.grants)

    def test_discovery_cannot_substitute_for_current_proof(self):
        self.prepare()
        self.nodes[1].announce(0)
        self.drain()
        core = self.nodes[2].core
        # The discovery route is identical, and still inside the BCP cache lifetime.
        proof = self.nodes[2]._seen21[0, 1]
        core._routes.pop(proof.encode())
        self.assertTrue(any(f.fields["path"] == proof.fields["path"]
                            for f, _, _ in core._routes.values()))
        with self.assertRaisesRegex(ValueError, "no longer live"):
            self.nodes[2].announce(0)
        self.assertFalse(self.lab.grants)

    def test_relay_requires_both_permissions_and_both_sizes(self):
        self.prepare()
        relay = self.nodes[27]
        relay.core.state = view = replace(relay.core.state)
        authorize = type(view).authorize_path
        seen = []

        def observe(state, *args, **kwargs):
            if state is view and kwargs.get("connection"):
                seen.append((kwargs["traffic"], kwargs["size"], kwargs["connection"]))
            return authorize(state, *args, **kwargs)

        with patch.object(type(view), "authorize_path", observe):
            self.nodes[2].announce(0)
            self.nodes[1].announce(0)
            self.drain()
        self.assertCountEqual(seen, [(t, size, (connection(t+1, 2-t), 1))
                                     for t, sizes in enumerate(((144, 1308), (186, 60)))
                                     for size in sizes])
        self.lab.grants.clear()
        self.lab.circuit.now += STEP
        self.nodes[2].announce(1)
        self.drain()
        connections = dict(view.latest.connections)
        rule = connection(2, 1)
        connections[rule] = replace(connections[rule], status=2)
        relay.core.state = replace(view, latest=replace(view.latest, connections=connections))
        self.nodes[1].announce(1)
        with self.assertRaisesRegex(ValueError, "POLICY_DENIED"):
            self.drain()
        self.assertNotIn((27, 1, 1), self.lab.grants)


if __name__ == "__main__":
    unittest.main()
