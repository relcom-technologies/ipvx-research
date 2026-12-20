"""Exercise the actual participants together with memory ports and child stubs."""
from collections import deque
from contextlib import ExitStack, closing
from hashlib import sha256
import unittest
from unittest.mock import patch

import participant21 as p
from layout import assigned, binding
from replay21 import replay


class Port:
    def __init__(self, a, b, bus):
        self.a, self.b, self.bus = a, b, bus

    def send(self, raw):
        self.bus.append((self.a, self.b, raw))
        return len(raw)

    def recvfrom(self, _):
        return self.raw, (f"r{self.a}p{self.b}", 0x88b5, 0)


class Network(unittest.TestCase):
    def exercise(self, source):
        now = 0
        bus = deque()
        packets = {}
        launches, grants = {}, []
        actors = {}
        with ExitStack() as stack:
            def drain():
                nonlocal now
                while bus:
                    a, b, raw = bus.popleft()
                    packets[sha256(raw).hexdigest()] = raw
                    actors[b].ports[a].raw = raw
                    now += 1
                    actors[b].rx(a)

            for n in p.PEERS:
                args = dict(origin=0, source=source, total=706561)
                if n == 7:
                    args["mode"] = "control"
                ports = {peer: Port(n, peer, bus) for peer in p.PEER_LINKS[n]}
                fds = {pair: j+3 for j, pair in enumerate(assigned(source)) if pair[0] == n}
                actor = p.Participant(n, ports, fds, args, stack.enter_context(closing(p.Journal())), stack)
                actor.us = lambda: now
                actors[n] = actor

            def write(proc, data):
                if "Lanes" in data:
                    proc.pid = data["Node"]
                    launches[proc.pid] = data
                else:
                    grants.append((proc.pid, data["ID"], data["Until"]))

            for due, n, peer in sorted((t, n, peer) for n in p.PEERS
                                       for t, action, peer in p.timers(n) if action == "hello"):
                now = max(due, now)
                actors[n].hello(peer)
                drain()
            now = 4_000_000
            for n in (1, 2):
                actors[n].export()
            drain()
            now = 5_100_000
            with patch.object(p, "write", write), patch.object(p, "os"), \
                    patch.object(p, "cleanup"), patch.object(p, "subprocess") as processes:
                from types import SimpleNamespace
                processes.Popen.side_effect = lambda *a, **k: SimpleNamespace(pid=100)
                actors[source].begin()
                drain()
                self.assertEqual(len(launches), 14)
                events = {n: [e for e in a.log["events"] if e[1] in ("choose", "tx", "rx")]
                          for n, a in actors.items()}
                _, lanes, _ = replay(events, packets, source, 706561, actors[source].checksum, stack)
                for n, cfg in launches.items():
                    actors[n].ready = True
                    self.assertEqual("Seed" in cfg, n == source)
                    self.assertEqual("Hash" in cfg, n <= 2)
                    self.assertEqual("Fault" in cfg, n == 7)
                    for item in cfg["Lanes"]:
                        i = item["ID"]
                        self.assertEqual(bytes.fromhex(item["Context"]), lanes[i]["context"])
                        for port in item["Ports"]:
                            peer = port["Peer"]
                            self.assertEqual(port["Send"], binding(lanes, i, n, peer).hex())
                            self.assertEqual(port["Read"], binding(lanes, i, peer, n).hex())
                for k in range(5):
                    now = p.FIRST+k*p.STEP
                    if k == 4:
                        actors[7].killed = actors[7].finished = True
                    grants.clear()
                    for n in (1, 2):
                        actors[n].announce(k)
                    drain()
                    expected = {(n, i, p.FIRST+k*p.STEP+p.TTL)
                                for i, lane in enumerate(lanes) for n in lane["nodes"]
                                if (k >= 3 or n != source) and (k < 4 or i)}
                    self.assertCountEqual(grants, expected)

    def test_both_directions(self):
        for source in (1, 2):
            with self.subTest(source=source):
                self.exercise(source)

    def test_expired_offer_cannot_resume(self):
        actor = object.__new__(p.Participant)
        actor.granted = {1: p.FIRST+p.TTL}
        actor.us = lambda: p.FIRST+p.TTL
        with self.assertRaisesRegex(ValueError, "stale renewal"):
            actor.issue(3, 1)
