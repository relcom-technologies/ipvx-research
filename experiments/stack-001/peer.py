"""One STACK-001 actor. Only public registrations and test traffic leave it."""
import json
import secrets
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def deny_sockets(event, args):
    if event.startswith("socket."):
        raise RuntimeError("STACK-001 does not use sockets")


if __name__ == "__main__":
    sys.addaudithook(deny_sockets)

from network import EPOCH, PROFILE, START, LABELS, PEERS, LINKS, Pins, NameFailure, mac, rule, resolve, snapshot, view
from network import REGISTRY
from bootstrap import Port
from bcp import build
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, decode, digest, ethernet, require, uint
from compact import Context, Receiver as Decoder
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from runners.bcp02.routes import advertise
from select_path import choose
from transfer import ACK, Receiver, Sender, message_id, parse


class Peer:
    namespace = REGISTRY

    def __init__(self, number, directory):
        require(number in PEERS, "PROFILE_MISMATCH")
        self.n = number
        self.path = Path(directory) / "checkpoint.db"
        self.key = Ed25519PrivateKey.generate()
        self.decrypt = X25519PrivateKey.generate()
        self.port = self.core = self.sender = self.receiver = self.target = None
        self.links, self.sequences, self.warm = {}, {}, set()
        self.ms = 0

    def close(self):
        if self.port:
            self.port.close()
        if self.core:
            self.core.journal.close()

    def clock(self):
        return dict(now=EPOCH+self.ms//1000, monotonic=self.ms/1000, clock_trusted=True)

    def public(self):
        return [k.public_key().public_bytes_raw().hex() for k in (self.key, self.decrypt)]

    def open_journal(self):
        return Journal()

    def new_sender(self, size):
        content = (bytes(range(251))*(size//251+1))[:size]
        return Sender(secrets.token_bytes(16), content)

    def new_receiver(self, identity, total, checksum):
        return Receiver(identity, total, checksum)

    def result(self):
        raw = self.receiver.result()
        return dict(size=len(raw), digest=digest(raw).hex())

    def install(self, bundle, keys=None, compact=False, name=None):
        if self.port is None:
            pins = Pins(PROFILE, 0, START, tuple(bytes.fromhex(k) for k in keys))
            self.port = Port(self.path, pins, provision=True)
            self.compact, self.name = compact, name
        else:
            require(keys is None and name is None, "PROFILE_MISMATCH")
        now = self.clock()["now"]
        head = self.port.receive(bytes.fromhex(bundle["record"]), now=now, trusted=True)
        profile = self.port.pins.profile
        latest = snapshot(head, bundle["registry"], profile=profile, namespace=self.namespace)
        local = latest.nodes[self.n]
        require([local.signing_key.hex(), local.encryption_key.hex()] == self.public(), "KEY_REVOKED")
        c = self.core.state.packet if self.core else latest
        state = view(c, latest)
        state.check(profile, c.checkpoint, now)
        if self.name is not None:
            target = resolve(head, latest, self.name, bundle["proofs"][self.name], now)
            require(self.target is None or self.target == target, "NODE_CHANGED")
            self.target = target
        if self.core is None:
            self.core = Core(profile, self.n, mac(self.n), state, self.open_journal(),
                             decryption_key=self.decrypt if self.n in LABELS else None)
            self.decoder = Decoder(self.core)
        require(self.core.profile == profile, "PROFILE_MISMATCH")
        self.core.state = state
        self.core.journal.checkpoint(latest.checkpoint, True)
        return dict(height=head.height, digest=head.identity.hex(), resolved=self.target)

    def sequence(self, peer):
        sid = self.links[peer]
        self.sequences[sid] = self.sequences.get(sid, 0)+1
        return self.sequences[sid]

    def emit(self, peer, frame):
        raw = frame.encode()
        mode = "full"
        if frame.kind >= 5 and self.compact:
            ctx = Context.from_frame(frame)
            if ctx.identity in self.warm:
                raw = ctx.pack(raw)
                mode = "compact"
            elif len(self.warm) < 64:
                self.warm.add(ctx.identity)
        destination = b"\xff"*6 if frame.kind == 1 else mac(peer)
        # Compact bytes have no EtherType. This tag is harness metadata only.
        return dict(to=peer, mode=mode, kind=frame.kind, destination=destination.hex(), body=raw.hex())

    def hello(self, peer):
        local = self.core.state.node(self.n)
        frame = build.hello(self.core.profile, self.n, local.epoch, secrets.token_bytes(32),
                            self.core.state.packet.checkpoint, local.roles, mac(self.n), self.key)
        self.core.sent_hello(frame, self.clock()["monotonic"])
        return self.emit(peer, frame)

    def handshake(self, peer, frame):
        f = frame.fields
        clock = self.clock()
        if frame.kind == 1:
            local = self.core.state.node(self.n)
            transcript = (uint(peer, 32)+uint(self.n, 32)+uint(f["epoch"], 8)+uint(local.epoch, 8)
                          + f["nonce"]+secrets.token_bytes(32)+mac(peer)+mac(self.n)
                          + f["checkpoint"].encode()+uint(f["roles"], 1)+uint(local.roles, 1)
                          + bytes(2)+uint(clock["now"]+200, 8))
            reply = build.handshake(self.core.profile, 2, transcript, self.key)
            self.core.sent_challenge(reply, clock["monotonic"])
        elif frame.kind == 2:
            reply = build.handshake(self.core.profile, 3, frame.body[:248], self.key)
            self.core.sent_confirm(reply, clock["monotonic"], clock["now"], clock_trusted=True)
            self.links[peer] = reply.fields["session"]
        else:
            self.links[peer] = f["session"]
            return None
        return self.emit(peer, reply)

    def announce(self, peer, suffix=None):
        state = self.core.state
        local = state.node(self.n)
        kwargs = {}
        if suffix is None:
            issued = self.clock()["now"]
            expires, nonce = issued+30, secrets.token_bytes(32)
        else:
            f = suffix.fields
            issued, expires, nonce = f["issued"], f["expires"], f["nonce"]
            kwargs = dict(suffix=suffix, edge=(rule(self.n, f["path"][0]), 1), view=state)
        out = advertise(self.core.profile, state.packet.checkpoint, local, self.key, self.links[peer],
                        self.sequence(peer), nonce, issued, expires, **kwargs)
        return self.emit(peer, out)

    def packet(self, plain, *, response=None):
        kind = 6 if response is not None else 5
        dest = self.target
        rule_id = rule(self.n, dest)
        path = choose(self.core, destination=dest, connection=(rule_id, 1), traffic=kind-5,
                      size=len(plain)+16, up={p: {s} for p, s in self.links.items()}, **self.clock())
        s = self.core.state.packet
        if kind == 5:
            mid, rh = message_id(plain), digest(plain)
            self.core.journal.remember_request(self.n, dest, mid, rh, plain)
        else:
            mid, rh = response["message"], response["request_hash"]
        now = self.clock()["now"]
        frame = build.packet(self.core.profile, kind, s.checkpoint, s.nodes[self.n], s.nodes[dest],
            s.connections[rule_id], mid, secrets.token_bytes(32), plain, path.nodes, path.edges,
            path.session, self.sequence(path.nodes[1]), 0, self.key, self.key,
            X25519PublicKey.from_public_bytes(s.nodes[dest].encryption_key),
            issued=now, expires=now+60, request_hash=rh)
        return self.emit(path.nodes[1], frame)

    def receive(self, peer, wire):
        require(wire["to"] == self.n, "AUTH_FAILED")
        dest = bytes.fromhex(wire["destination"])
        body = bytes.fromhex(wire["body"])
        clock = self.clock()
        if wire["mode"] == "compact":
            require(self.compact and dest == mac(self.n), "AUTH_FAILED")
            decision = self.decoder.receive(mac(peer), body, **clock)
        else:
            require(wire["mode"] == "full", "UNSUPPORTED_VERSION")
            frame = decode(body, self.core.profile)
            if frame.kind >= 5 and self.compact:
                require(dest == mac(self.n), "AUTH_FAILED")
                decision = self.decoder.full(mac(peer), body, **clock)
            else:
                decision = self.core.receive(ethernet(dest, mac(peer), body), **clock)
        frame = decision.frame
        f = frame.fields
        out = None
        status = dict(action=decision.action, kind=frame.kind, disposition=decision.disposition)
        if frame.kind <= 3:
            out = self.handshake(peer, frame)
        elif frame.kind == 4:
            if self.n not in LABELS:
                other, = set(self.links)-{peer}
                out = self.announce(other, suffix=frame)
        else:
            status.update(message=f["message"].hex(), packet=f["packet"].hex(),
                          immutable=digest(f["immutable"]).hex())
            if decision.action == "FORWARD":
                require(decision.plaintext is None, "INVALID_PAYLOAD")
                other = f["path"][f["hop_index"]+2]
                require(other in self.links, "NO_AUTHORIZED_ROUTE")
                self.core.state.neighbors(self.n, other)
                forwarded = build.rewrap(frame, self.links[other], self.sequence(other), f["hop_index"]+1, self.key)
                out = self.emit(other, forwarded)
            else:
                require(f["source"] == self.target and decision.action == "DELIVER", "AUTH_FAILED")
                if frame.kind == 5:
                    plain = decision.plaintext
                    require(message_id(plain) == f["message"], "INVALID_PAYLOAD")
                    if self.receiver is None:
                        _, identity, _, total, checksum, _ = parse(plain)
                        require(total <= 1_000_000, "POLICY_DENIED")
                        self.receiver = self.new_receiver(identity, total, checksum)
                    ack = self.receiver.accept(plain)
                    receipt = build.receipt_plaintext(self.target, f["message"], f["request_hash"], 2, ack)
                    out = self.packet(receipt, response=f)
                else:
                    require(frame.kind == 6 and self.sender is not None, "INVALID_PAYLOAD")
                    ack = decision.plaintext[-ACK.size:]
                    require(decision.plaintext == build.receipt_plaintext(
                        self.n, f["message"], f["request_hash"], 2, ack), "INVALID_PAYLOAD")
                    self.sender.receipt(f["message"], ack)
        return dict(status, out=out)

    def run(self, op, ms, **kwargs):
        require(type(ms) is int and self.ms <= ms <= 4000, "TIME_UNTRUSTED")
        self.ms = ms
        if op == "public":
            return self.public()
        if op == "install":
            return self.install(**kwargs)
        require(self.core is not None, "STATE_UNAVAILABLE")
        head = self.port.current(now=self.clock()["now"], trusted=True)
        require(head.identity == self.core.state.latest.checkpoint.block_hash, "STATE_CONFLICT")
        if "peer" in kwargs:
            peer = kwargs["peer"]
            require((self.n, peer) in LINKS or (peer, self.n) in LINKS, "AUTH_FAILED")
        if op == "hello":
            return self.hello(peer)
        if op == "announce":
            return self.announce(peer)
        if op == "receive":
            return self.receive(**kwargs)
        if op == "down":
            self.links.pop(peer)
            return None
        if op == "start":
            size = kwargs["size"]
            require(0 < size <= 1_000_000 and self.sender is None, "POLICY_DENIED")
            self.sender = self.new_sender(size)
            return self.sender.manifest[2].hex()
        if op == "poll":
            return dict(done=self.sender.complete, frames=[self.packet(m) for m in self.sender.poll(ms)])
        if op == "result":
            return self.result()
        if op == "probe":
            return self.packet(b"revocation check")
        raise ValueError("unknown control")


def main(actor_type=Peer):
    with tempfile.TemporaryDirectory() as folder:
        actor = actor_type(int(sys.argv[1]), folder)
        try:
            for line in sys.stdin.buffer:
                try:
                    value = dict(result=actor.run(**json.loads(line)))
                except (Reject, NameFailure) as err:
                    value = dict(reject=err.code)
                print(json.dumps(value, separators=(",", ":")), flush=True)
        finally:
            actor.close()


if __name__ == "__main__":
    main()
