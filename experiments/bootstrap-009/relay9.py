"""A first DATA waits on a single-threaded relay while witnesses decide.

Only test clocks, disposable keys, local ports and memory sinks. Each lab
has fresh sessions and queues. Only the selected relay sees the successor.
"""
from contextlib import ExitStack, contextmanager
from pathlib import Path
from secrets import token_bytes
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT/name) for name in ("bootstrap-008", "stack-012", "stack-010")]
from bodies8 import messages, verify_initial
from audit7 import RECORD, provision
from gate import Gate
from local_peer import LocalPeer
from actor import EthernetActor
from bootstrap import DOMAIN, Pins, Port, digest, require
from link_record import accept, encode, respond, unwrap, wrap
from network import EPOCH, LABELS, PEERS, S, mac, owner, prove, registry
from peer import Peer
from relay_fixture import Sink, wire
from transfer import datagram, message_id
from verify_boot import records
from bcp.wire import Reject, decode_ethernet, ethernet


def devices():
    """Return disposable in-process device key pairs and the public roster suffix."""
    actors = {n: (Ed25519PrivateKey.generate(), X25519PrivateKey.generate()) for n in PEERS}
    return actors, b"".join(k.public_key().public_bytes_raw() for n in PEERS for k in actors[n])


def _rows(actors):
    return [[k.public_key().public_bytes_raw().hex() for k in actors[n]] for n in PEERS]


def enroll(actors, local, questions):
    pins = provision.parse(local)
    require(type(questions) is bytes and len(questions) == 4*83, "questions")
    replies = []
    for n, pair in zip(PEERS, _rows(actors)):
        require(digest(bytes.fromhex("".join(pair))) == pins.devices[n-1], "device binding")
        q = questions[83*(n-1):83*n]
        replies += [q, respond(n, q, pair, actors[n][0], expected_profile=pins.profile)]
    return b"".join(replies)


def _initial(local, pins, rows, enrollment, votes):
    initial, _ = messages(local, enrollment, None)
    verify_initial(local, initial, votes)
    require(votes[::65] == bytes(PEERS), "initial signer order")
    record = initial[len(DOMAIN):]+b"\x0f"+b"".join(votes[i+1:i+65] for i in range(0, 260, 65))
    leaves = {label: RECORD.pack(1, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for n, label in LABELS.items()}
    proofs = {label.decode(): prove(leaves, label, profile=pins.profile,
                                    namespace=pins.namespace)[1].hex() for label in leaves}
    return digest(initial).hex(), dict(record=record.hex(), proofs=proofs, registry=registry(rows))


def _raw(sender, msg):
    return ethernet(bytes.fromhex(msg["destination"]), mac(sender), bytes.fromhex(msg["body"]))


class Lab:
    def __init__(self, source, relay, local, actors, enrollment, first_votes):
        require(type(source) is int and source in (1, 2) and type(relay) is int and relay in (3, 4), "path")
        self.a, self.b, self.r = source, 3-source, relay
        self.local, self.pins, self.actors = local, provision.parse(local), actors
        self.enrollment = enrollment
        self.first, self.initial = _initial(local, self.pins, _rows(actors), enrollment, first_votes)
        self.log = dict(source=source, relay=relay, initial=self.first, setup=[], queued_at=EPOCH)
        self.sent = []

    def __enter__(self):
        p = self.pins
        with ExitStack() as cleanup:
            self.peers = {}
            for n in (self.a, self.b, self.r):
                home = cleanup.enter_context(tempfile.TemporaryDirectory())
                if n == self.r:
                    # As in STACK-012, use memory links instead of AF_PACKET.
                    actor = LocalPeer.__new__(LocalPeer)
                    EthernetActor.__init__(actor, n, home, {i: Sink(self.sent) for i in LABELS})
                    actor.excluded, actor.local = set(), p
                else:
                    actor = Peer(n, home)
                cleanup.callback(actor.close)
                self.peers[n] = actor
                actor.key, actor.decrypt = self.actors[n]
                actor.namespace, actor.compact = p.namespace, False
                actor.name = LABELS[3-n].decode() if n in LABELS else None
                actor.port = Port(actor.path, Pins(p.profile, 0, p.start, p.witnesses), provision=True)
                initial = encode(n, self.initial)
                self._install(actor, initial, self.first)
                if n == self.r:
                    self.log["initial_update"] = initial.hex()
            self.relay = self.peers[self.r]
            self.sender, self.receiver = self.peers[self.a], self.peers[self.b]
            for endpoint in (self.sender, self.receiver):
                hello = self._pop(self.relay.hello(endpoint.n))
                challenge = endpoint.receive(self.r, hello)["out"]
                confirm = self._setup(endpoint.n, challenge)
                require(endpoint.receive(self.r, confirm)["out"] is None, "handshake")
            for src, dst in ((self.a, self.b), (self.b, self.a)):
                self.peers[src].receive(self.r, self._setup(dst, self.peers[dst].announce(self.r)))
            require(len(self.log["setup"]) == 10 and not self.relay.queue and not self.sent, "setup")
            self.gate = Gate(self, self.relay, self._admit, receipts=True)
            self.sender.sender = self.sender.new_sender(8)
            chunk, = self.sender.sender.poll(0)
            raw = _raw(self.a, self.sender.packet(chunk))
            self.ticket, self.pending = self._queue(raw, self.a, 5)
            self.log.update(ingress=raw.hex(), queued=self.pending.hex(),
                            stream_id=self.sender.sender.manifest[0].hex())
            self.cleanup = cleanup.pop_all()
        return self

    def __exit__(self, *exc):
        self.cleanup.close()

    def _install(self, actor, raw, expected):
        bundle = accept(actor.port, actor.n, raw, now=actor.clock()["now"],
                        trusted=True, namespace=actor.namespace)
        require(actor.install(bundle)["digest"] == expected, "installed head")

    def _pop(self, ticket):
        dst, raw = self.relay.queue.pop(ticket["ticket"])
        self.log["setup"].append(raw.hex())
        return wire(dst, raw)

    def _setup(self, src, msg):
        self.log["setup"].append(_raw(src, msg).hex())
        return self._pop(Peer.receive(self.relay, src, msg)["out"])

    @contextmanager
    def observation(self, send, now, *, trusted):
        # One event loop, no concurrent writers. Gate compares this saved head
        # to the actor's installed view before both admission and emission.
        head = self.relay.port.current(now=now, trusted=trusted)
        yield dict(code="ACTIVE", head=head.identity.hex()), head.identity

    def _admit(self, raw):
        peer = raw[11]
        require(peer in LABELS and raw[:14] == mac(self.r)+mac(peer)+b"\x88\xb5", "ingress link")
        result = Peer.receive(self.relay, peer, wire(self.r, raw))
        require(result["action"] == "FORWARD" and result["out"]["to"] == 3-peer, "relay")
        return result["out"]

    def _queue(self, raw, src, kind):
        result, ticket = self.gate.receive(None, raw)
        require(result == "QUEUED" and len(self.relay.queue) == 1, "queue")
        dst, pending = self.relay.queue[ticket]
        packet, out = (decode_ethernet(x, self.pins.profile)[2] for x in (raw, pending))
        require(dst == 3-src and packet.kind == out.kind == kind
                and out.fields["path"] == (src, self.r, dst)
                and (packet.fields["hop_index"], out.fields["hop_index"]) == (0, 1)
                and packet.fields["immutable"] == out.fields["immutable"], "packet binding")
        return ticket, pending

    def _advance(self):
        require("checked_at" not in self.log, "already checked")
        for peer in self.peers.values():
            peer.ms = 4000
        self.log["checked_at"] = EPOCH+4
        require(not self.sent and self.receiver.receiver is None and not self.sender.sender.complete
                and self.relay.queue == {self.ticket: (self.b, self.pending)}
                and self.gate._pending(self.b, self.pending, self.relay.clock()) is None, "held output")

    def _send(self, key, pending):
        count = len(self.sent)
        require(self.gate.transmit(None, key) == "SENT" and len(self.sent) == count+1
                and self.sent[-1] == pending and not self.relay.queue and not self.gate.tickets, "emission")

    def unchanged(self):
        self._advance()
        self._send(self.ticket, self.pending)
        result = self.receiver.receive(self.r, wire(self.b, self.sent[-1]))
        require(result["disposition"] == "NEW" and self.receiver.receiver.result() == bytes(range(8)),
                "stream content")
        ack = _raw(self.b, result["out"])
        self._send(*self._queue(ack, self.b, 6))
        reply = self.sender.receive(self.r, wire(self.a, self.sent[-1]))
        require(reply["disposition"] == "RECEIPT" and self.sender.sender.complete, "receipt")
        return dict(self.log, release="SENT", delivered_bytes=8, receipt="RECEIPT",
                    receipt_ingress=ack.hex(), outputs=[x.hex() for x in self.sent])

    def withdraw(self, pcap):
        self._advance()
        review = provision.replay(self.local, pcap, source=self.a, now=EPOCH+4, trusted=True)
        frames, _ = records(pcap, 15)
        require(review["initial"] == self.first and b"".join(frames[:8]) == self.enrollment, "origin")
        # Founding's 15-frame transcript addresses its first update to S.
        # Route the very same signed statement and support to the selected relay.
        data = unwrap(S, frames[12])
        update = wrap(self.r, data[:4]+bytes([self.r])+data[5:])
        self._install(self.relay, update, review["final"])
        require(self.relay.queue == {self.ticket: (self.b, self.pending)}, "lost queue before gate")
        release = self.gate.transmit(None, self.ticket)
        require(release == "STALE" and self.gate.transmit(None, self.ticket) == "NO_TICKET"
                and not self.sent and not self.relay.queue and not self.gate.tickets, "stale emission")

        # A stale ticket alone would show only a change of binding. Verify
        # the policy on a fresh input from an endpoint still at height one.
        fresh_id, reverse_id = token_bytes(16), token_bytes(16)
        denied = _raw(self.a, self.sender.packet(datagram(fresh_id, b"after")))
        try:
            self.gate.receive(None, denied)
        except Reject as err:
            require(err.code == "POLICY_DENIED", "unexpected refusal")
        else:
            raise ValueError("revoked direction admitted")
        require(not self.sent and not self.relay.queue and not self.gate.tickets
                and self.receiver.receiver is None and not self.sender.sender.complete, "forward leak")

        # No receipt requested on the withdrawn return path.
        plain = datagram(reverse_id, b"reverse")
        reverse = _raw(self.b, self.receiver.packet(plain))
        self._send(*self._queue(reverse, self.b, 5))
        decision = self.sender.core.receive(self.sent[-1], **self.sender.clock())
        require(decision.action == "DELIVER" and decision.disposition == "NEW"
                and decision.plaintext == plain and decision.frame.fields["message"] == message_id(plain),
                "reverse delivery")
        return dict(self.log, release=release, final=review["final"], update=update.hex(),
                    readdressed=self.r != S, delivered_bytes=0, receipt=None, retry_ticket="NO_TICKET",
                    fresh_id=fresh_id.hex(), reverse_id=reverse_id.hex(),
                    fresh_ingress=denied.hex(), fresh="POLICY_DENIED", reverse_ingress=reverse.hex(),
                    reverse="NEW", outputs=[x.hex() for x in self.sent])
