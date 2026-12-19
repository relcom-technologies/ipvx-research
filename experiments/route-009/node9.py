"""Correlate authenticated handshake replies with the current attempt on their link."""
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "route-008"))
from attempts import Attempts, SupersededAttempt
from node8 import Router as ReturnRouter, fixture, main
from profile8 import check
from bcp.core import Core


def reply_binding(local, fields):
    if fields["initiator"] == local:
        return fields["responder"], "challenge", fields["initiator_nonce"]
    return fields["initiator"], "confirm", fields["session"]


class AttemptCore(Core):
    ingress = None

    def receive(self, raw, *, ingress_peer, **clock):
        if ingress_peer is None:
            raise ValueError("missing ingress peer")
        self.ingress = ingress_peer
        try:
            return super().receive(raw, **clock)
        finally:
            self.ingress = None

    def _match_hello(self, fields, monotonic):
        # Core calls this after verifying the incoming signature, or when
        # recording our own outgoing challenge outside receive().
        if self.ingress is not None:
            peer, reply, binding = reply_binding(self.local_nft, fields)
            if peer != self.ingress:
                raise SupersededAttempt
            self.attempts.require(peer, reply, binding)
        super()._match_hello(fields, monotonic)

    def sent_challenge(self, frame, monotonic):
        super().sent_challenge(frame, monotonic)
        self.attempts.start(frame.fields["initiator"], "confirm", frame.fields["session"])

    def _admit(self, fields, monotonic, now):
        match = reply_binding(self.local_nft, fields)
        self.attempts.require(*match)
        super()._admit(fields, monotonic, now)
        self.attempts.complete(*match)


class Router(ReturnRouter):
    core_type = AttemptCore
    schema = "ROUTE-009/node/1"
    domain = b"IPvX/ROUTE-009/report\0"

    def __init__(self, n, keys, ports, config, journal):
        super().__init__(n, keys, ports, config, journal)
        self.core.attempts = Attempts(ports)

    def tx(self, peer, frame):
        super().tx(peer, frame)
        if frame.kind == 1:
            self.core.attempts.start(peer, "challenge", frame.fields["nonce"])

    def receive_from(self, peer, raw, **clock):
        return self.core.receive(raw, ingress_peer=peer, **clock)

    def rx(self, peer):
        try:
            super().rx(peer)
        except SupersededAttempt:
            _, op, sender, frame_hash = self.log["events"][-1]
            check(op == "rx" and sender == peer, "unbound handshake reply")
            self.event(self.us(), "superseded", peer, frame_hash)


if __name__ == "__main__":
    main(fixture(os.environ.get("IPVX_LAB_OMIT"), Router))
