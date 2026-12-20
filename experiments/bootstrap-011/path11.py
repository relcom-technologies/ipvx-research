"""An H1 sender and receiver share one relay with a changing verified view."""
from contextlib import contextmanager
from pathlib import Path
from secrets import token_bytes
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-009")]
from relay9 import Lab, _raw, wire
from link11 import Reader
from bootstrap import require
from peer import Peer
from transfer import datagram, message_id
from bcp.wire import Reject, decode_ethernet
from network import EPOCH
from ticks11 import sample


class PathLab(Lab):
    def _install(self, actor, raw, expected):
        # All three test actors use the same local millisecond conversion.
        # Only the clock on the new instance changes, never the base class.
        actor.clock = lambda: sample(EPOCH, actor.ms)
        super()._install(actor, raw, expected)

    def __enter__(self):
        self.reader = None
        self.log.update(probes=[], renewals=[])
        super().__enter__()
        self.sessions = {n: dict(peer.links) for n, peer in self.peers.items()}
        return self

    @contextmanager
    def observation(self, send, now, *, trusted):
        # The first Gate.receive in Lab.__enter__ happens after H1 setup.
        if self.reader is None:
            self.reader = Reader(self.relay)
        yield self.reader.observe()

    def tick(self, ms):
        require(type(ms) is int and self.relay.ms <= ms <= 26000, "trial clock")
        for peer in self.peers.values():
            peer.ms = ms

    def _idle(self):
        require("release" in self.log and not self.relay.queue and not self.gate.tickets,
                "unexpected pending frame")
        for n, peer in self.peers.items():
            require(peer.links == self.sessions[n], "session replacement")
            if n != self.r:
                head = peer.port.current(now=peer.clock()["now"], trusted=True)
                require(head.identity.hex() == self.first
                        and peer.core.state.latest.checkpoint.block_hash == head.identity,
                        "endpoint advanced")

    def release(self):
        require("release" not in self.log and self.relay.ms == 3000 and not self.sent
                and self.relay.queue == {self.ticket: (self.b, self.pending)}
                and self.gate._pending(self.b, self.pending, self.relay.clock()) is None,
                "missing or expired first DATA")
        outcome = self.gate.transmit(None, self.ticket)
        retry = self.gate.transmit(None, self.ticket)
        require(outcome == "STALE" and retry == "NO_TICKET" and not self.sent
                and self.receiver.receiver is None and not self.sender.sender.complete,
                "unexpected first delivery")
        self.log.update(release_ms=self.relay.ms, release=outcome, retry_ticket=retry)
        self._idle()
        return outcome

    def renew(self):
        """Refresh both five-second caches with real signed ROUTE exchanges."""
        self._idle()
        for src, dst in ((self.a, self.b), (self.b, self.a)):
            sender, receiver = self.peers[src], self.peers[dst]
            # Control traffic has no DATA ticket. Check the same active head
            # through the synchronous send and keep the original sessions.
            with self.gate._checked(None) as (_, binding, _clock):
                require(binding is not None, "inactive relay during renewal")
                announcement = receiver.announce(self.r)
                ingress = _raw(dst, announcement)
                route = Peer.receive(self.relay, dst, announcement)
                require(route["action"] == "CACHE_ROUTE" and route["out"]["to"] == src,
                        "route not extended")
                count = len(self.sent)
                self.relay.send(route["out"])
                require(len(self.sent) == count+1, "missing route output")
                output = self.sent[-1]
                cached = sender.receive(self.r, wire(src, output))
                require(cached["action"] == "CACHE_ROUTE" and cached["out"] is None,
                        "renewal refused")
            self._idle()
            self.log["renewals"].append(dict(ms=self.relay.ms, src=src, before=len(self.log["probes"]),
                                             ingress=ingress.hex(), output=output.hex()))

    def probe(self, src):
        self._idle()
        require(type(src) is int and src in (self.a, self.b), "endpoint")
        dst = 3-src
        identity = token_bytes(16)
        clear = datagram(identity, b"probe")
        # A sender unable to select an admitted route is a test failure,
        # not evidence that the relay enforced the new permission.
        packet = self.peers[src].packet(clear)
        require(packet["to"] == self.r and packet["kind"] == 5, "unexpected route")
        raw = _raw(src, packet)
        count = len(self.sent)
        output = None
        try:
            outcome, key = self.gate.receive(None, raw)
        except Reject as err:
            require(err.code == "POLICY_DENIED", "unexpected BCP rejection")
            outcome = err.code
        else:
            if outcome == "QUEUED":
                peer, pending = self.relay.queue[key]
                require(peer == dst, "wrong egress")
                self._send(key, pending)
                output = self.sent[-1]
                target = self.peers[dst]
                decision = target.core.receive(output, **target.clock())
                before = decode_ethernet(raw, self.pins.profile)[2].fields
                after = decision.frame.fields
                require(decision.action == "DELIVER" and decision.disposition == "NEW"
                        and decision.plaintext == clear and decision.frame.kind == 5
                        and after["message"] == message_id(clear) and after["path"] == (src, self.r, dst)
                        and (before["hop_index"], after["hop_index"]) == (0, 1)
                        and before["immutable"] == after["immutable"], "delivery")
                outcome = "SENT"
            else:
                require(key is None and outcome in ("EXPIRED", "UNAVAILABLE"), "unexpected gate outcome")
        self._idle()
        require(len(self.sent) == count + int(output is not None), "unexpected egress")
        self.log["probes"].append(dict(ms=self.relay.ms, src=src, id=identity.hex(),
                                          ingress=raw.hex(), output=output.hex() if output else None,
                                          outcome=outcome))
        return outcome

    def result(self):
        self._idle()
        require(self.log["probes"] and len(self.sent) == len(self.log["renewals"])
                + sum(row["outcome"] == "SENT" for row in self.log["probes"]), "sink count")
        return dict(self.log)
