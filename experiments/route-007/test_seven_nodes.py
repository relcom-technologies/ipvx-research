"""Exercise ROUTE-007 with actual speaker methods and synthetic in-memory links."""
from contextlib import ExitStack, closing
from copy import deepcopy
from heapq import heappop, heappush
from itertools import count
import unittest
from unittest.mock import patch

from profile7 import (ATTEMPTS, END, FAIL, GAP, HALT, HELLO, MODES, PEER_LINKS, PEERS, REFRESH,
                      REOPEN, RETRY, SLACK, check, path, startup, view)
import worker
from node7 import Router
from bcp.journal import Journal
from bcp.wire import Reject, digest


def identities():
    keys = [(worker.Ed25519PrivateKey.generate(), worker.X25519PrivateKey.generate())
            for _ in PEERS]
    return keys, [worker.public_keys(*pair) for pair in keys]


def simulate(mode, *, skew=None, router=Router, on_halt=None):
    """Return public state, unsigned reports and frames from a synthetic timer queue."""
    failed = router.failures[mode]
    if skew is None:
        skew = {}
    check(set(skew) <= set(failed) and
          all(type(t) is int and 0 <= t <= SLACK for t in skew.values()), "test reboot skew")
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

    keys, roster = identities()
    state = view(roster)
    # Replacements service RX only after the entire first probe batch.
    # A peer's earlier HELLO can already be in the local socket queue.
    blocked = {}

    def ingest(n, peer, key):
        links[n][peer].waiting = wires[key]
        actors[n].rx(peer)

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
                actor = router(n, keys[n-1], links[n], config, journals[n])
                actors[n] = actor
                actor.boot(arg)
                if arg:
                    blocked[n] = []
                schedule(now+(REOPEN if arg else HELLO), n, "hello")
                if n in (1, 2):
                    for j, t in enumerate(ATTEMPTS):
                        schedule(now+t, n, "send", j)
                    for t in REFRESH:
                        schedule(now+t, n, "export")
            elif action == "hello":
                actor = actors[n]
                for peer in links[n]:
                    if actor.needs_probe(peer):
                        actor.hello(peer)
                for peer, key in blocked.pop(n, []):
                    ingest(n, peer, key)
                if now+RETRY < END and any(actor.needs_probe(p) for p in links[n]):
                    schedule(now+RETRY, n, "hello")
            elif action == "rx":
                peer, key = arg
                if n in blocked:
                    blocked[n].append((peer, key))
                elif n in actors:
                    ingest(n, peer, key)
                else:
                    events[n].extend([[now, "rx", peer, key], [now, "drop", peer, key]])
            elif action == "send":
                actors[n].send(arg)
            elif action == "export":
                actors[n].export()
            else:
                actor = actors.pop(n)
                check(actor.ready(), "incomplete generation")
                events[n].extend(actor.log["events"])
                if action == "halt":
                    if on_halt is not None:
                        on_halt(n, now)
                    events[n].extend([[now, "halt", 0], [now+500, "down", 9]])
                    schedule(now+500+GAP+skew.get(n, 0), n, "boot", 1)
                else:
                    check(action == "finish", "unknown timer")
                    events[n].append([now, "finish", int(n in failed)])
    point = state.packet.checkpoint.encode().hex()
    rows = {n: dict(schema=router.schema, node=n, checkpoint=point, restart=n in failed,
                    events=events[n]) for n in PEERS}
    return state, rows, wires


class NodeRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {mode: simulate(mode) for mode in MODES}

    def test_all_modes(self):
        from seven_protocol import verify

        for mode, (state, rows, wires) in self.cases.items():
            with self.subTest(mode=mode), patch("socket.socket", side_effect=AssertionError):
                pairs = {frozenset((n, p)) for n in FAIL[mode] for p in PEER_LINKS[n]}
                self.assertEqual(verify(state, rows, wires), 2*len(pairs))
                base, lane, cost, candidates = {
                    "shared": (3, 4, 11, 8), "branch": (23, 0, 14, 6)
                }.get(mode, (3, 1, 8, 11))
                for n in (1, 2):
                    full = [list(path(3, 0, n)), 7, 12]
                    surviving = [list(path(base, lane, n)), cost, candidates]
                    for kind in (5, 6):
                        picks = [e[4:] for e in rows[n]["events"]
                                 if e[1] == "choose" and e[3] == kind]
                        refusal = [[[], 0, 0]] if kind == 5 else []
                        self.assertEqual(picks, refusal+[full, surviving, full])

    def test_reopening_requires_a_saved_checkpoint(self):
        keys, roster = identities()
        with closing(Journal()) as journal:
            config = dict(origin=worker.clock(), roster=roster, restart=True)
            actor = Router(7, keys[6], dict.fromkeys(PEER_LINKS[7]), config, journal)
            with self.assertRaisesRegex(ValueError, "unexpected local generation"):
                actor.boot(1)
            journal.db.execute("INSERT INTO meta(key,value) VALUES ('checkpoint',?)", (b"other",))
            with self.assertRaisesRegex(ValueError, "checkpoint mismatch"):
                actor.boot(1)

    def test_crossed_hellos_with_both_orders_of_boot(self):
        from seven_protocol import verify

        # On this equal-degree pair node 7 is preferred by ID. Even when
        # node 13 sends first, neither peer handles RX before local TX.
        for late in (7, 13):
            with self.subTest(late=late):
                state, rows, wires = simulate("cross", skew={late: SLACK})
                self.assertEqual(verify(state, rows, wires), 6)
                for n, peer in ((7, 13), (13, 7)):
                    events = rows[n]["events"]
                    link = [e for e in events if e[0] > HALT and e[1] in ("tx", "rx")
                            and e[2] == peer and wires[e[3]][20] <= 3]
                    self.assertEqual([(e[1], wires[e[3]][20]) for e in link],
                                     [("tx", 1), ("rx", 1), ("rx" if n == 7 else "tx", 2),
                                      ("tx" if n == 7 else "rx", 3)])
                    self.assertEqual(link[1][0]-link[0][0], 0 if n == late else SLACK+100)
                    self.assertEqual(sum(e[1] == "prefer" for e in events), int(n == 7))

    def test_shared_receiver_handles_partial_recovery(self):
        from seven_protocol import verify

        # Either peer can reach node 3 first. The second must recover by retry.
        for n in (4, 5):
            with self.subTest(delayed=n):
                if n == 4:
                    state, rows, wires = simulate("shared", skew={n: 200_000})
                    self.assertEqual(verify(state, rows, wires), 12)
                else:
                    _, rows, wires = self.cases["shared"]
                rejected, = [e for e in rows[3]["events"]
                             if e[0] > HALT and e[1] == "reject"]
                self.assertEqual(rejected[4], "POLICY_DENIED")
                self.assertEqual(rejected[2], n)
                slow = rows[n]["events"]
                retries = [e for e in slow if e[0] > HALT and e[1:3] == ["tx", 3]
                           and wires[e[3]][20] == 1]
                self.assertEqual(len(retries), 2)
                self.assertEqual(retries[1][0]-retries[0][0], RETRY)
                between = [e for e in slow if retries[0][0] < e[0] < retries[1][0]]
                self.assertTrue(any(e[1] == "hold" for e in between))
                self.assertTrue(any(e[1] == "reject" and e[4] == "AUTH_FAILED" for e in between))
                self.assertFalse(any(e[1] == "tx" and wires[e[3]][20] == 4 for e in between))

    def test_boot_limit_does_not_guarantee_the_shared_retry_deadline(self):
        from audit6 import lifecycle
        from audit7 import handshakes
        from profile7 import PROFILE, best
        from bcp.wire import decode_ethernet

        # A boot at the limit is legal in isolation. With 500 us to
        # observe death, the second HELLO then starts at 23.9505 s.
        _, rows, wires = simulate("shared", skew={4: SLACK})
        boots, sent, arrivals, decision, _ = lifecycle(rows, "shared", failures=FAIL, select=best)
        traffic = []
        for rx, _, _, h in arrivals:
            a, b, tx = sent[h]
            frame = decode_ethernet(wires[h], PROFILE)[2]
            traffic.append((a, b, tx, rx, decision.get(h), frame))
        latest = max(t for _, _, t, _, _, f in traffic if f.kind == 1)
        self.assertEqual(latest, 23_950_500)
        with self.assertRaisesRegex(ValueError, "discovery window"):
            handshakes("shared", traffic, boots)

    def test_changed_observations(self):
        from seven_protocol import verify

        changes = (("cross", "prefer", 3, "00"*32, "local decision binding"),
                   ("shared", "hold", 3, "00"*32, "local decision binding"),
                   ("shared", "reject", 4, "POLICY_DENIED", "rejection binding"),
                   ("single", "choose", -1, 12, "candidate count"),
                   ("passive", "deliver", -1, "DUPLICATE", "endpoint evidence"))
        for mode, op, field, value, failure in changes:
            with self.subTest(mode=mode, action=op):
                state, original, wires = self.cases[mode]
                rows = deepcopy(original)
                event = next(e for row in rows.values() for e in row["events"]
                             if e[0] > HALT and e[1] == op and e[field] != value)
                event[field] = value
                with self.assertRaisesRegex(ValueError, failure):
                    verify(state, rows, wires)

    def test_old_route_cannot_survive_role_reversal(self):
        import seven_protocol

        # 7 opened the original session. After recovery node 13 initiates.
        state, rows, wires = self.cases["passive"]
        old = [wires[e[3]] for e in rows[7]["events"] if e[0] < HALT
               and e[1:3] == ["rx", 13] and wires[e[3]][20] == 4][-1]
        control, probes = seven_protocol.control, []

        def accept_stale(state, n, raw, clock, session=None):
            if n == 7 and raw == old and session is not None:
                probes.append(session.initiator)
                if session.initiator == 13:
                    with self.assertRaisesRegex(Reject, "AUTH_FAILED"):
                        control(state, n, raw, clock, session)
                    return "CACHE_ROUTE"
            return control(state, n, raw, clock, session)

        with patch.object(seven_protocol, "control", accept_stale):
            with self.assertRaisesRegex(ValueError, "replacement accepted stale session"):
                seven_protocol.verify(state, rows, wires)
        self.assertEqual(probes, [7, 13])
