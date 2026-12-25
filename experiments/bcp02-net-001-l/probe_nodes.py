"""Prepare the N07b, N07a and N06 probes with this run's real node keys.

Three AdapterCores inside the coordinator's process read the three state ports.
They build a session the registry still allows and one unsent frame that must be
refused after the change. Nothing here touches a socket: the refusal is the
decision of R's core on that frame, not an observation on the wire.
"""
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from bcp import build
from bcp.wire import ethernet, uint
from integration.bcp02.runtime import AdapterCore
from review import need
from runners.bcp02.common import MACS

LIFETIME, SESSION_LIFETIME = 60, 200
PORT = dict(A="a0", R="r0", B="b0")


class ProbeNodes:
    """journals are open BoundJournals per role; keys hold hex private keys per role."""

    def __init__(self, ports, selection, keys, journals, *, clock, random=os.urandom):
        self.selection, self.clock, self.random = selection, clock, random
        self.messages = self.relayed = 0
        self.cores, self.keys, self.links = {}, {}, {}
        for role, nft in zip("ARB", selection.nfts, strict=True):
            self.links[nft] = bytes.fromhex(MACS[PORT[role]].replace(":", ""))
            self.keys[nft] = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys[role]["signing"]))
            self.cores[nft] = AdapterCore(
                ports[role], journals[role], selection, nft, self.links[nft], decryption_key=None if role == "R" else
                X25519PrivateKey.from_private_bytes(bytes.fromhex(keys[role]["encryption"])))

    @property
    def relay(self):
        return self.cores[self.selection.nfts[1]]

    def _receive(self, src, dst, frame):
        self.relayed += src == self.selection.nfts[1]
        target = b"\xff"*6 if frame.kind == 1 else self.links[dst]
        return self.cores[dst].receive(ethernet(target, self.links[src], frame.encode()), **self.clock())

    def _session(self, state, src, dst):
        first, second = state.nodes[src], state.nodes[dst]
        cp, nonce = state.checkpoint, self.random(32)
        hello = build.hello(state.profile, src, first.epoch, nonce, cp, first.roles, self.links[src], self.keys[src])
        self.cores[src].sent_hello(hello, **self.clock())
        self._receive(src, dst, hello)
        transcript = (uint(src, 32) + uint(dst, 32) + uint(first.epoch, 8) + uint(second.epoch, 8)
                      + nonce + self.random(32) + self.links[src] + self.links[dst] + cp.encode()
                      + bytes((first.roles, second.roles, 0, 0)) + uint(self.clock()["now"]+SESSION_LIFETIME, 8))
        challenge = build.handshake(state.profile, 2, transcript, self.keys[dst])
        self.cores[dst].sent_challenge(challenge, **self.clock())
        self._receive(dst, src, challenge)
        confirm = build.handshake(state.profile, 3, transcript, self.keys[src])
        self.cores[src].sent_confirm(confirm, **self.clock())
        self._receive(src, dst, confirm)
        return confirm.fields["session"]

    def _packet(self, kind, state, path, edges, connection, message, plain, session, **options):
        source, target = state.nodes[path[0]], state.nodes[path[-1]]
        key, now = self.keys[path[0]], self.clock()["now"]
        return build.packet(state.profile, kind, state.checkpoint, source, target, state.connections[connection],
                            message, self.random(32), plain, path, edges, session, 1, 0, key, key,
                            X25519PublicKey.from_public_bytes(target.encryption_key),
                            issued=now, expires=now+LIFETIME, **options)

    def frame(self, stage, state):
        """One fresh Ethernet frame to R, allowed in this state."""
        need(stage in ("N07b", "N07a", "N06"), "unknown probe")
        a, r, b = self.selection.nfts
        ar, ra, rb, br = self.selection.edges
        ab, ba = self.selection.connections

        def hops(*edges):
            return tuple((e, state.edges[e].version) for e in edges)

        self.messages += 1
        message, plain = self.random(32), f"IPvX NET-001-L probe {stage}".encode()
        left = self._session(state, a, r)
        if stage == "N06":
            # The route is already closed. Build the packet without the sender's own policy check.
            data = self._packet(5, state, (a, r, b), hops(ar, rb), ab, message, plain, left)
            return ethernet(self.links[r], self.links[a], data.encode())
        data = self.cores[a].prepare_data(
            plaintext=plain, path=(a, r, b), edges=hops(ar, rb), connection=ab, session=left, sequence=1,
            message=message, packet_id=self.random(32), key=self.keys[a],
            expires=self.clock()["now"]+LIFETIME, **self.clock())
        if stage == "N07a":
            return ethernet(self.links[r], self.links[a], data.encode())
        # N07b refuses the receipt. B can only write one for a request it really got.
        right = self._session(state, r, b)
        onward = build.rewrap(self._receive(a, r, data).frame, right, 1, 1, self.keys[r])
        delivered = self._receive(r, b, onward)
        need(delivered.disposition == "NEW", "probe request was not delivered")
        digest = delivered.frame.fields["request_hash"]
        receipt = self._packet(6, state, (b, r, a), hops(br, ra), ba, message,
                               build.receipt_plaintext(a, message, digest, 1), right, request_hash=digest)
        return ethernet(self.links[r], self.links[b], receipt.encode())
