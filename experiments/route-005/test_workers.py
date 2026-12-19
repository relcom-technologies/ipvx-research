"""Exercise the actual ROUTE-005 speakers with in-memory links and a synthetic clock."""
from collections import deque
from contextlib import ExitStack, closing
from copy import deepcopy
from itertools import groupby
import unittest
from unittest.mock import patch

import worker
from profile5 import PEER_LINKS, PEERS, check, view
from protocol import verify
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet, digest


def simulate(mode):
    """Return a test state, unsigned per-node logs and frame bytes by hash."""
    quiet = {"full": (), "primary": (3,), "both": (3, 23)}[mode]
    pending, actors, wires = deque(), {}, {}
    now = 0

    class Port:
        def __init__(self, node, peer):
            self.node, self.peer = node, peer

        def send(self, raw):
            key = digest(raw).hex()
            check(key not in wires, "repeated wire record")
            wires[key] = raw
            pending.append((self.peer, self.node, raw))
            return len(raw)

        def recvfrom(self, limit):
            n, p, raw = pending.popleft()
            check((n, p) == (self.node, self.peer) and len(raw) <= limit, "test interface")
            return raw, (f"r{n}p{p}", 0x88b5, int(raw[0] == 255))

    keys = {n: (worker.Ed25519PrivateKey.generate(), worker.X25519PrivateKey.generate())
            for n in PEERS}
    roster = [worker.public_keys(*keys[n]) for n in PEERS]
    with ExitStack() as stack:
        stack.enter_context(patch.object(worker, "clock", lambda: now))
        stack.enter_context(patch("socket.socket", side_effect=AssertionError))
        for n in PEERS:
            journal = stack.enter_context(closing(Journal()))
            ports = {p: Port(n, p) for p in PEER_LINKS[n]}
            config = dict(origin=0, roster=roster, quiet=n in quiet)
            actors[n] = worker.Speaker(n, keys[n], ports, config, journal)

        # Queue all actions due at one instant before delivering frames.
        jobs = sorted((t, n, op, arg) for n in PEERS for t, op, arg in worker.timers(n))
        for due, group in groupby(jobs, key=lambda job: job[0]):
            check(now <= due, "simulated actions overlap")
            now = due
            for _, n, op, arg in group:
                if op == "advertise":
                    actors[n].export()
                elif op == "send":
                    actors[n].send(arg)
                else:
                    check(op == "hello", "unknown timer")
                    actors[n].hello(arg)
            while pending:
                node, peer, _ = pending[0]
                now += 151
                actors[node].rx(peer)
    return view(roster), {n: a.log for n, a in actors.items()}, wires


class Speakers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state, cls.rows, cls.wires = simulate("both")

    def test_all_modes(self):
        for mode, count in (("full", 648), ("primary", 609), ("both", 542)):
            with self.subTest(mode=mode):
                state, rows, wires = simulate(mode)
                self.assertEqual(len(wires), count)
                with patch("socket.socket", side_effect=AssertionError):
                    verify(state, rows, wires)

    def test_false_event_claims(self):
        changes = [(1, "choose", -1, 65, "candidate count"),
                   (1, "choose", -2, 99, "selected route"),
                   (1, "deliver", -1, "DUPLICATE", "endpoint evidence"),
                   (1, "deliver", -2, "00"*32, "endpoint evidence"),
                   (3, "omit", -1, "00"*32, "event lookup")]
        for n, op, field, value, reason in changes:
            with self.subTest(action=op, field=field):
                rows = deepcopy(self.rows)
                event = next(e for e in rows[n]["events"] if e[1] == op)
                event[field] = value
                with self.assertRaisesRegex(ValueError, reason):
                    verify(self.state, rows, self.wires)

    def test_missing_state_before_decryption_is_fatal(self):
        receive = Core.receive

        def unavailable(core, raw, **clock):
            frame = decode_ethernet(raw, core.profile)[2]
            if frame.kind == 6 and frame.fields["destination"] == core.local_nft:
                raise Reject("STATE_UNAVAILABLE")
            return receive(core, raw, **clock)

        with patch.object(Core, "receive", unavailable):
            with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
                verify(self.state, self.rows, self.wires)
