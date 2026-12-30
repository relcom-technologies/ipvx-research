from collections import Counter
import os, select, time
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from adapters.bcp02.binding import Selection
from bcp import build
from bcp.state import Attestation, Connection, Edge, Node, Snapshot, StateView
from bcp.wire import Checkpoint, digest, require, ethernet, uint
from integration.bcp02.journal import BoundJournal
from neighbor_admission import Link, admit
from runners.bcp02.routes import advertise
from runners.bcp02.runtime import Runtime
from ipc_api import check as need
LIFETIME, SESSION_LIFETIME = 60, 200

TIMEOUT = 8

class Peer:
    def clock(self):
        return self.instant

    def read(self, port):
        sock = self.ports[port]
        need(select.select([sock], [], [], TIMEOUT)[0], "no frame on " + port)
        raw = sock.recv()
        need(raw is not None, "no inbound frame")
        self.sequence += 1
        return raw

    def _admit(self, port, target, **options):
        admit(self.core, self.link_policy(port, target), self.keys[self.nft],
              self.encryption_public, self.clock, **options)

    def send(self, port, target, frame):
        if frame.kind <= 3:
            self._admit(port, target, frame=frame)
            action = ("sent_hello", "sent_challenge", "sent_confirm")[frame.kind-1]
            getattr(self.core, action)(frame, **self.instant)
            self._admit(port, target, frame=frame)
            self.sequence += 1
        dest = b"\xff"*6 if frame.kind == 1 else self.links[target]
        self.ports[port].send(ethernet(dest, self.links[self.nft], frame.encode()))

    def receive(self, port, kind):
        result = self.core.receive(self.read(port), **self.instant)
        need(result.frame.kind == kind, "unexpected frame kind")
        return result

    def session(self, state, port, src, dst):
        self._admit(port, dst if self.nft == src else src, point=state.checkpoint)
        first, second = state.nodes[src], state.nodes[dst]
        if self.nft == src:
            hello = build.hello(state.profile, src, first.epoch, self.random(32), state.checkpoint,
                                first.roles, self.links[src], self.keys[src])
            self.send(port, dst, hello)
            challenge = self.receive(port, 2).frame
            confirm = build.handshake(state.profile, 3, challenge.body[:248], self.keys[src])
            self.send(port, dst, confirm)
        else:
            hello = self.receive(port, 1).frame
            transcript = (uint(src, 32) + uint(dst, 32) + uint(first.epoch, 8) + uint(second.epoch, 8)
                          + hello.fields["nonce"] + self.random(32) + self.links[src] + self.links[dst]
                          + state.checkpoint.encode() + bytes((first.roles, second.roles, 0, 0))
                          + uint(self.instant["now"]+SESSION_LIFETIME, 8))
            self.send(port, src, build.handshake(state.profile, 2, transcript, self.keys[dst]))
            confirm = self.receive(port, 3).frame
        return confirm.fields["session"]

IDS = dict(A=1, R=3, B=2, S=4)

PORTS = {r: (r.lower()+"0", r.lower()+"1") for r in IDS}

MAC = {p: f"02:bc:02:00:{IDS[r]:02x}:{i:02x}" for r in PORTS for i, p in enumerate(PORTS[r], 1)}

LINKS = (("r0", "a0"), ("r1", "b0"), ("s0", "a1"), ("s1", "b1"))

PROFILE = digest(b"offline four VM diamond v1")

SOAK_PROFILE = digest(b"offline four VM directional diamond v1")

BASE = 1800000000

POINT = Checkpoint(1, digest(b"fixture block"), digest(b"fixture root"), BASE)

def rule(a, b):
    return digest(bytes((a, b)))

def edges(path):
    return tuple((rule(a, b), 1) for a, b in zip(path, path[1:]))

class Fixture:
    """Static trusted inputs for an offline profile. No claims about real finality."""
    limits = SimpleNamespace(deadline_seconds=1)

    def __init__(self, public, restricted, *, directional=False):
        self.binding = SimpleNamespace(profile=SOAK_PROFILE if directional else PROFILE)
        nodes = {n: Node(n, n.to_bytes(20, "big"), 1, bytes.fromhex(public[r][0]),
                         bytes.fromhex(public[r][1]), 1, 1 if n <= 2 else 2) for r, n in IDS.items()}
        links = {}
        for relay in (3, 4):
            for endpoint in (1, 2):
                for a, b in ((endpoint, relay), (relay, endpoint)):
                    k = rule(a, b)
                    cost = relay-2
                    if directional and (a == 2 or b == 1):
                        cost = 3-cost  # B to A prefers the other relay.
                    links[k] = Edge(k, a, b, 1, 1, 1, cost, 1024, 3, 1)
        allowed = frozenset(k for k, e in links.items() if not restricted or 4 not in (e.source, e.destination))
        cons = {rule(a, b): Connection(rule(a, b), a, b, 1, 1, 1, 3, 2, 1024, 1, allowed)
                for a, b in ((1, 2), (2, 1))}
        self.scope = Selection(tuple(nodes), tuple(links), tuple(cons))
        self.state = Snapshot(self.binding.profile, POINT, nodes, links, cons)
        self.view = StateView(self.state, self.state, Attestation(
            authenticated=True, chain_identity_matches=True, el_synced=True, cl_synced=True,
            execution_hash_matches=True, finality_tag="finalized", optimistic=False,
            checkpoint_available=True, latest_extends_saved=True))

    def view_for(self, point):
        require(point == self.state.checkpoint, "STATE_UNAVAILABLE")
        return self.view

    def read(self, scope, *, now, clock_trusted, packet_checkpoint, confirmed_core_checkpoint):
        require(scope == self.scope and clock_trusted and packet_checkpoint in (None, POINT)
                and confirmed_core_checkpoint in (None, POINT), "STATE_UNAVAILABLE")
        return SimpleNamespace(view=self.view)

class DualPeer(Peer):
    fixture_type = Fixture

    def __init__(self, cfg, ports, key):
        self.role, self.ports = cfg["role"], ports
        self.nft = IDS[self.role]
        self.links = {n: bytes.fromhex(MAC[PORTS[r][0]].replace(":", "")) for r, n in IDS.items()}
        self.key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key["signing"]))
        self.keys = {self.nft: self.key}
        decrypt = X25519PrivateKey.from_private_bytes(bytes.fromhex(key["encryption"])) if self.nft <= 2 else None
        self.encryption_public = (decrypt.public_key().public_bytes_raw() if decrypt is not None
                                  else bytes.fromhex(cfg["public"][self.role][1]))
        self.fixture = self.fixture_type(cfg["public"], cfg["restricted"], directional=cfg.get("soak", False))
        self.profile = self.fixture.binding.profile
        self.journal = BoundJournal(":memory:", self.profile, self.nft)
        self.core = Runtime(self.fixture, self.journal, self.fixture.scope, self.nft,
                            self.links[self.nft], decryption_key=decrypt)
        self.random, self.sequence = os.urandom, 0
        self.sids, self.nic, self.hold = {}, {}, {}
        self.seq = Counter()
        self.accepted = []
        self.omit_second_receipt = cfg.get("omit_second_receipt", False)
        self.begin = time.monotonic() - cfg["elapsed"]
        self.buffered = {}
        self.refresh = None

    def link_policy(self, port, target):
        peer_port = next(b if a == port else a for a, b in LINKS if port in (a, b))
        require(port in PORTS[self.role] and IDS[peer_port[0].upper()] == target, "POLICY_DENIED")
        return Link(self.nft, target, 1 if self.nft <= 2 else 2, 1 if target <= 2 else 2,
                    rule(self.nft, target), rule(target, self.nft), 2, versions=(1, 1))

    def next_seq(self, peer):
        self.seq[peer] += 1
        return self.seq[peer]

    def announce(self, peer):
        now = self.instant["now"]
        offer = advertise(self.profile, self.fixture.state.checkpoint, self.fixture.state.nodes[self.nft], self.key,
                          self.sids[peer], self.next_seq(peer), os.urandom(32), now, now+10)
        self.send(self.nic[peer], peer, offer)

    def export(self, suffix, destination=2):
        target = 3 - destination
        f = suffix.fields
        need(f["path"] == (destination,), "wrong destination")
        offer = advertise(self.profile, f["checkpoint"], self.fixture.state.nodes[self.nft], self.key,
                          self.sids[target], self.next_seq(target), f["nonce"], f["issued"], f["expires"],
                          suffix=suffix, edge=(rule(self.nft, destination), 1), view=self.fixture.view_for(f["checkpoint"]))
        self.send(self.nic[target], target, offer)

    def read(self, port):
        if port in self.buffered:
            return self.buffered.pop(port)
        return super().read(port)

