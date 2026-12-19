"""STACK-012. A real A-S-B forwarding path at D2, with memory-only link I/O."""
from contextlib import ExitStack
from pathlib import Path
from secrets import token_bytes
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT/name) for name in ("bootstrap-004", "stack-011")]
from generate import seed, signing
from change_peer import ChangePeer
from actor import EthernetActor
from bootstrap import Pins, Port
from link_record import accept
from links import check
from network import A, B, S, EPOCH, mac
from peer import Peer
from rotate import plan, initial_view, certificate, successor_view
from transfer import datagram, message_id
from bcp.wire import decode_ethernet, ethernet


class Sink:
    def __init__(self, packets):
        self.packets = packets

    def send(self, raw):
        self.packets.append(raw)
        return len(raw)


def wire(slot, raw):
    return dict(to=slot, destination=raw[:6].hex(), mode="full", body=raw[14:].hex())


class RelayFixture:
    """Preload D2 from INTEROP-004 case 32. The caller supplies the gate."""

    def __init__(self, directory, row, relay_type=ChangePeer):
        check((row["id"], row["slot"]) == (32, S), "expected slot 4 case 32")
        self.directory, self.row, self.relay_type = Path(directory), row, relay_type
        self.sent, self.records = [], {}

    def checkpoint(self):
        rot = self.row
        local, policy, old = (bytes.fromhex(rot[k]) for k in ("local", "policy", "old"))
        proof = bytes.fromhex(rot["events"][1]["proof"])
        update = bytes.fromhex(rot["events"][0]["successor"])
        p = plan(local, policy, S)
        first = initial_view(p, old, rot["commissioned"])
        change = certificate(p, first, proof)
        now = p.switch+1
        successor_view(p, first, change, update, now)
        return p, old, change, {S: update}

    def __enter__(self):
        p, old, change, updates = self.checkpoint()
        now = p.switch+1
        pins = Pins(p.local.profile, 1, p.initial, change.witnesses)
        keys = signing(b"device")
        self.directory.mkdir(parents=True, exist_ok=True)
        with ExitStack() as cleanup:
            def home():
                return cleanup.enter_context(tempfile.TemporaryDirectory(dir=self.directory))

            s = self.relay = self.relay_type.__new__(self.relay_type)
            EthernetActor.__init__(s, S, home(), {n: Sink(self.sent) for n in (A, B)})
            s.excluded, s.local, s.changed = set(), p.local, True
            s.policy, s.proof, s.initial_wire = p, change, old
            self.a, self.b = Peer(A, home()), Peer(B, home())
            for actor in (s, self.a, self.b):
                cleanup.callback(actor.close)
                actor.key = keys[actor.n-1]
                actor.decrypt = X25519PrivateKey.from_private_bytes(seed(b"encryption", actor.n))
                actor.port = Port(actor.path, pins, provision=True)
                actor.namespace, actor.compact = p.local.namespace, False
                actor.name = {A: "two.lab", B: "one.lab"}.get(actor.n)
            self.set_time(now)
            shared = accept(s.port, S, updates[S], now=now, trusted=True, namespace=s.namespace)
            for actor in (s, self.a, self.b):
                # With a per-slot bootstrap, each endpoint checks its own received envelope.
                bundle = shared if actor is s or actor.n not in updates else accept(
                    actor.port, actor.n, updates[actor.n], now=now, trusted=True, namespace=actor.namespace)
                result = Peer.install(actor, bundle)
                check(result["digest"] == change.final.hex(), "D2")
            # Establish both sessions and propagate B's signed route to A.
            # Setup tickets are consumed locally, outside the DATA sink.
            for endpoint in (self.a, self.b):
                hello = self._pop(s.hello(endpoint.n))
                challenge = endpoint.receive(S, hello)["out"]
                confirm = self._setup(endpoint.n, challenge)
                check(endpoint.receive(S, confirm)["out"] is None, "handshake")
            self.a.receive(S, self._setup(B, self.b.announce(S)))
            check(not s.queue and not self.sent, "setup data")
            self.cleanup = cleanup.pop_all()
        return self

    def __exit__(self, *exc):
        self.cleanup.close()

    def _setup(self, peer, message):
        return self._pop(Peer.receive(self.relay, peer, message)["out"])

    def _pop(self, ticket):
        dest, raw = self.relay.queue.pop(ticket["ticket"])
        return wire(dest, raw)

    def set_time(self, now):
        for actor in (self.a, self.relay, self.b):
            actor.ms = (now-EPOCH)*1000

    def ingress(self):
        clear = datagram(token_bytes(16), b"STACK-012")
        packet = self.a.packet(clear)
        check(packet["to"] == S and packet["kind"] == 5, "expected DATA via S")
        raw = ethernet(mac(S), mac(A), bytes.fromhex(packet["body"]))
        self.records[raw] = clear
        return raw

    def admit(self, raw):
        self.relay.current()
        check(raw[:12] == mac(S)+mac(A) and raw[12:14] == b"\x88\xb5", "ingress link")
        result = Peer.receive(self.relay, A, wire(S, raw))
        check(result["action"] == "FORWARD" and result["out"]["to"] == B, "expected forwarding")
        return result["out"]

    def check(self, raw, sent):
        original = decode_ethernet(raw, self.a.core.profile)[2].fields
        decision = self.b.core.receive(sent, **self.b.clock())
        final = decision.frame.fields
        check(decision.action == "DELIVER" and decision.disposition == "NEW"
              and (original["hop_index"], final["hop_index"]) == (0, 1)
              and final["path"] == (A, S, B) and final["immutable"] == original["immutable"]
              and decision.plaintext == self.records[raw] and final["message"] == message_id(decision.plaintext),
              "unexpected delivery")
        return True
