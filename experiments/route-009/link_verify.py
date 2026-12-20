"""Public frame evidence for one transit position in an audited ROUTE-008/009 trial.

Keep one observer across boots. The caller authenticates the capture, event
order, admission budgets and schedule. The device decides attempt freshness,
session installation, readiness and replay floors. No endpoint data is opened.
"""
from profile8 import NOW, PEER_LINKS, PROFILE, check, mac
from bcp.core import verify as verify_signature
from bcp.wire import decode_ethernet, digest, domain, signing_inputs


class FrameChecks:
    def __init__(self, state, node):
        check(type(node) is int and node in (7, 13), "transit position")
        self.state, self.node = state, node
        self.signatures = 0
        self._hellos = {}
        self._challenges = {}

    def _signature(self, signer, signature, data):
        verify_signature(self.state.key(signer), signature, data)
        self.signatures += 1

    def verify(self, at_us, op, peer, raw):
        """Check the original bytes at local presentation (resume for a delay)."""
        check(type(at_us) is int and at_us >= 0 and type(op) is int and op in (2, 3)
              and type(peer) is int and peer in PEER_LINKS[self.node], "local frame event")
        now = NOW + at_us // 1_000_000
        sender, receiver = (peer, self.node) if op == 2 else (self.node, peer)
        dst, src, frame = decode_ethernet(raw, PROFILE)
        k, f = frame.kind, frame.fields
        check(1 <= k <= 6 and src == mac(sender) and
              dst == (b"\xff" * 6 if k == 1 else mac(receiver)), "Ethernet direction")
        self.state.check(PROFILE, f["checkpoint"], now)
        self.state.neighbors(sender, receiver)
        self.state.node(sender, role=2)
        self.state.node(receiver, role=2)
        inputs = signing_inputs(frame)
        if k == 1:
            node = self.state.node(sender, f["epoch"])
            check((f["node"], f["mac"], f["roles"]) == (sender, src, node.roles)
                  and any(f["nonce"]), "HELLO identity")
            self._signature(sender, f["signature"], inputs["hello"])
            key = (sender, receiver, f["nonce"])
            check(key not in self._hellos, "repeated HELLO")
            self._hellos[key] = at_us
        elif k in (2, 3):
            self._handshake(at_us, now, frame, inputs, sender, receiver)
        else:
            # A signed CHALLENGE identifies the transcript even if the local
            # CONFIRM was omitted or the device has since forgotten the link.
            proof = self._challenges.get(f["session"])
            check(proof is not None, "no signed transcript for link")
            seen, _, a, b = proof
            check({sender, receiver} == {a, b} and seen <= at_us and now <= NOW + 200,
                  "transcript peer or expiry")
            check(f["issued"] <= now + 5 and now <= f["expires"], "frame clock")
            if k == 4:
                self._route(now, f, inputs, sender, receiver)
            else:
                self._packet(f, inputs, sender, receiver)
        return frame

    def _handshake(self, us, now, frame, inputs, sender, receiver):
        f = frame.fields
        challenge = frame.kind == 2
        a, b = (receiver, sender) if challenge else (sender, receiver)
        for label, nft in (("initiator", a), ("responder", b)):
            node = self.state.node(nft, f[label + "_epoch"])
            check((f[label], f[label + "_mac"], f[label + "_roles"]) ==
                  (nft, mac(nft), node.roles), "handshake identity")
        transcript, sid = frame.body[:248], f["session"]
        check(f["expires"] == NOW + 200 and 0 < f["expires"] - now <= 300
              and any(f["responder_nonce"]) and sid == digest(domain("session") + PROFILE + transcript),
              "handshake lifetime or session digest")
        start = self._hellos.get((a, b, f["initiator_nonce"]))
        check(start is not None and start <= us and (not challenge or us - start <= 5_000_000),
              "missing or expired HELLO")
        self._signature(sender, f["signature"], inputs["challenge" if challenge else "confirm"])
        if challenge:
            check(any(sid) and sid not in self._challenges, "empty or repeated challenged session")
            self._challenges[sid] = (us, transcript, a, b)
        else:
            prior = self._challenges.get(sid)
            check(prior is not None and prior[1:] == (transcript, a, b)
                  and 0 <= us - prior[0] <= 5_000_000, "missing or expired CHALLENGE")

    def _route(self, now, f, inputs, sender, receiver):
        path = f["path"]
        check(path[0] == sender and receiver not in path and any(f["nonce"]), "ROUTE binding")
        lifetime = f["expires"] - f["issued"]
        if len(path) == 1:
            check(lifetime == 2 and now - 1 <= f["issued"] <= now, "short return clock")
        else:
            check(lifetime == 30 and path[-1] in (1, 2), "ordinary ROUTE origin or lifetime")
            self.state.node(path[-1], role=1)
        self._signature(sender, f["signature"], inputs["route_link"])
        for nft, signature, data in zip(path, f["node_signatures"], inputs["route_nodes"], strict=True):
            self._signature(nft, signature, data)
        self.state.authorize_path(path, f["edges"], epochs=tuple(epoch for _, epoch in f["nodes"]))

    def _packet(self, f, inputs, sender, receiver):
        check((f["sender"], f["next"]) == (sender, receiver)
              and {f["source"], f["destination"]} == {1, 2}
              and f["expires"] == f["issued"] + 60, "packet binding or lifetime")
        self._signature(sender, f["signature"], inputs["hop"])
        check(digest(f["immutable"]) == f["immutable_hash"], "immutable hash")
        self._signature(f["source"], f["source_signature"], inputs["source"])
        check(digest(f["ciphertext"]) == f["payload_hash"], "ciphertext hash")
        self.state.node(f["source"], f["source_epoch"], f["source_owner"], role=1)
        self.state.node(f["destination"], f["destination_epoch"], f["destination_owner"], role=1)
        self.state.authorize_path(f["path"], f["edges"], connection=(f["rule"], f["version"]),
                                  traffic=f["traffic"], size=len(f["ciphertext"]), max_hops=f["max_hops"])
