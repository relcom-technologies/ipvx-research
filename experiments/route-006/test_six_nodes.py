"""Exercise ROUTE-006 with actual speaker methods and synthetic in-memory links."""
from contextlib import ExitStack, closing
from copy import deepcopy
from heapq import heappop, heappush
from itertools import count
import unittest
from unittest.mock import patch

from profile6 import (ATTEMPTS, END, FAIL, GAP, HALT, HELLO, MODES, PEER_LINKS, PEERS, REFRESH,
                      RETRY, check, initiates, startup, view)
import worker
import six_protocol
from node6 import Router
from six_protocol import verify
from bcp.journal import Journal
from bcp.wire import Reject, digest


def simulate(mode):
    """Return public state, unsigned reports and frames from a synthetic timer queue."""
    events = {n: [] for n in PEERS}
    links, actors, wires = {}, {}, {}
    jobs, serial = [], count()
    now = 0

    def schedule(at, n, action, arg=None):
        heappush(jobs, (at, next(serial), n, action, arg))

    class Port:
        def __init__(self, n, peer):
            self.n, self.peer, self.waiting = n, peer, None

        def send(self, raw):
            key = digest(raw).hex()
            check(key not in wires, "repeated frame")
            wires[key] = raw
            schedule(now+100, self.peer, "rx", (self.n, key))
            return len(raw)

        def recvfrom(self, limit):
            raw, self.waiting = self.waiting, None
            check(len(raw) <= limit, "frame size")
            return raw, (f"r{self.n}p{self.peer}", 0x88b5, int(raw[0] == 255))

    keys = [(worker.Ed25519PrivateKey.generate(), worker.X25519PrivateKey.generate())
            for _ in PEERS]
    roster = [worker.public_keys(*pair) for pair in keys]
    state = view(roster)
    failed = FAIL[mode]
    with ExitStack() as stack:
        stack.enter_context(patch.object(worker, "clock", lambda: now))
        stack.enter_context(patch("socket.socket", side_effect=AssertionError))
        journals = {n: stack.enter_context(closing(Journal())) for n in PEERS}
        for n in PEERS:
            links[n] = {p: Port(n, p) for p in PEER_LINKS[n]}
            schedule(startup(n), n, "boot", 0)
            if n in failed:
                schedule(HALT, n, "halt")
            schedule(END, n, "finish")
        while jobs:
            now, _, n, action, arg = heappop(jobs)
            if action == "boot":
                config = dict(origin=0, roster=roster, restart=n in failed)
                actor = Router(n, keys[n-1], links[n], config, journals[n])
                actors[n] = actor
                actor.boot(arg)
                schedule(now+HELLO, n, "hello")
                if n in (1, 2):
                    for j, t in enumerate(ATTEMPTS):
                        schedule(now+t, n, "send", j)
                    for t in REFRESH:
                        schedule(now+t, n, "export")
            elif action == "hello":
                actor = actors[n]
                for peer in links[n]:
                    if initiates(n, peer) and peer not in actor.sessions:
                        actor.hello(peer)
                if len(actor.sessions) < len(links[n]):
                    schedule(now+RETRY, n, "hello")
            elif action == "rx":
                peer, key = arg
                if n in actors:
                    links[n][peer].waiting = wires[key]
                    actors[n].rx(peer)
                else:
                    events[n].extend([[now, "rx", peer, key], [now, "drop", peer, key]])
            elif action == "send":
                actors[n].send(arg)
            elif action == "export":
                actors[n].export()
            else:
                events[n].extend(actors.pop(n).log["events"])
                if action == "halt":
                    events[n].extend([[now, "halt", 0], [now+500, "down", 9]])
                    schedule(now+500+GAP, n, "boot", 1)
                else:
                    check(action == "finish", "unknown timer")
                    events[n].append([now, "finish", int(n in failed)])
    point = state.packet.checkpoint.encode().hex()
    rows = {n: dict(schema="ROUTE-006/node/1", node=n, checkpoint=point, restart=n in failed,
                    events=events[n]) for n in PEERS}
    return state, rows, wires


class RestartReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state, cls.rows, cls.wires = simulate("split")

    def test_all_modes(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                state, rows, wires = simulate(mode) if mode != "split" else (
                    self.state, self.rows, self.wires)
                with patch("socket.socket", side_effect=AssertionError):
                    self.assertEqual(verify(state, rows, wires), 8*len(FAIL[mode]))

    def test_replacement_must_reject_the_last_old_advertisement(self):
        # Endpoint 1 stays up while relay 3 is restarted in the split trial.
        incoming = [self.wires[e[3]] for e in self.rows[1]["events"] if e[1:3] == ["rx", 3]]
        before = max(i for i, raw in enumerate(incoming) if raw[20] == 1)
        last = next(raw for raw in reversed(incoming[:before]) if raw[20] == 4)
        control, sessions = six_protocol.control, []

        def accept_stale(state, n, raw, clock, session=None):
            if n == 1 and raw == last:
                sessions.append(session.identity)
                if len(sessions) == 2:
                    self.assertNotEqual(*sessions)
                    with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
                        control(state, n, raw, clock, session)
                    return "CACHE_ROUTE"
            return control(state, n, raw, clock, session)

        with patch.object(six_protocol, "control", accept_stale):
            with self.assertRaisesRegex(ValueError, "replacement accepted stale session"):
                verify(self.state, self.rows, self.wires)
        self.assertEqual(len(sessions), 2)

    def test_changed_observations(self):
        for op, value, failure in (("down", 0, "generation order"),
                                   ("drop", "00"*32, "drop binding"),
                                   ("reject", "AUTH_FAILED", "rejection binding"),
                                   ("choose", 99, "candidate count"),
                                   ("deliver", "DUPLICATE", "endpoint evidence")):
            with self.subTest(op=op):
                rows = deepcopy(self.rows)
                event = next(e for row in rows.values() for e in row["events"] if e[1] == op)
                event[-1] = value
                with self.assertRaisesRegex(ValueError, failure):
                    verify(self.state, rows, self.wires)
