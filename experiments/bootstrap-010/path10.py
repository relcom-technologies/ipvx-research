"""One first DATA packet, one relay's signed updates and two local clocks.

The trial never receives a capture or a predicted outcome. It consumes
individual IXU2 frames and records the actual port and queue decisions.
"""
from contextlib import closing, contextmanager
from pathlib import Path
from secrets import token_bytes
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-009")]
from relay9 import Lab, _raw, wire
from fresh10 import Guard
from bootstrap import Port, require
from link_record import accept
from network import EPOCH
from transfer import datagram, message_id
from bcp.wire import Reject


class Trial(Lab):
    def __enter__(self):
        self.guard = Guard()
        self.log["updates"] = []
        return super().__enter__()

    @contextmanager
    def observation(self, send, now, *, trusted):
        installed = self.relay.core.state.latest.checkpoint.block_hash
        yield self.guard.observe(self.relay.port, now, self.relay.ms, trusted=trusted, installed=installed)

    def _time(self, ms):
        require("after_ms" not in self.log and type(ms) is int and self.relay.ms <= ms <= 4750,
                "trial clock")
        for peer in self.peers.values():
            peer.ms = ms

    def _held(self):
        require(not self.sent and self.receiver.receiver is None and not self.sender.sender.complete
                and self.relay.queue == {self.ticket: (self.b, self.pending)}
                and set(self.gate.tickets) == {self.ticket}, "expected one pending DATA")

    def update(self, raw, ms):
        self._time(ms)
        # A valid statement may advance the durable head before the support
        # can be checked. Never restore the old head on a decoding failure.
        try:
            bundle = accept(self.relay.port, self.r, raw, now=self.relay.clock()["now"],
                            trusted=True, namespace=self.relay.namespace)
            self.relay.install(bundle)
        except ValueError as err:
            outcome = str(err)
        else:
            outcome = "INSTALLED"
        if outcome == "support length":
            # Reopen the durable port independently of the relay's live view.
            with closing(Port(self.relay.path, self.relay.port.pins)) as reopened:
                saved = reopened.current(now=self.relay.clock()["now"], trusted=True)
            installed = self.relay.core.state.latest.checkpoint
            require(saved.height == 2 and saved.predecessor.hex() == self.first
                    and installed.number == 1 and installed.block_hash.hex() == self.first,
                    "expected a saved head ahead of installed support")
        if "release" not in self.log:
            self._held()
        self.log["updates"].append(dict(ms=ms, frame=raw.hex(), outcome=outcome))
        return outcome

    def release(self, ms):
        require("release" not in self.log and ms in (4499, 4500, 4501), "release point")
        self._time(ms)
        self._held()
        # Isolate permission age from packet expiry and session loss.
        require(self.gate._pending(self.b, self.pending, self.relay.clock()) is None,
                "DATA or session expired")
        outcome = self.gate.transmit(None, self.ticket)
        require(not self.relay.queue and not self.gate.tickets, "retained ticket")
        self.log.update(release_ms=ms, checked_at=EPOCH+ms//1000, release=outcome)
        if outcome == "SENT":
            require(self.sent == [self.pending], "unexpected DATA output")
            result = self.receiver.receive(self.r, wire(self.b, self.sent[0]))
            payload = self.receiver.receiver.result()
            require(result["disposition"] == "NEW" and payload == bytes(range(8)), "stream delivery")
            ack = _raw(self.b, result["out"])
            self._send(*self._queue(ack, self.b, 6))
            reply = self.sender.receive(self.r, wire(self.a, self.sent[-1]))
            require(reply["disposition"] == "RECEIPT" and self.sender.sender.complete, "receipt")
            self.log.update(receipt_ingress=ack.hex(), delivered_bytes=len(payload),
                            receipt=reply["disposition"])
        else:
            require(not self.sent and self.receiver.receiver is None and not self.sender.sender.complete,
                    "refusal leaked DATA")
            self.log.update(delivered_bytes=0, receipt=None)
        return outcome

    def after(self):
        require("release" in self.log, "missing release")
        self._time(4750)
        head = self.relay.current()
        require(head.height == 2 and head.predecessor.hex() == self.first, "missing successor")
        for peer in (self.sender, self.receiver):
            require(peer.port.current(now=peer.clock()["now"], trusted=True).identity.hex() == self.first
                    and peer.core.state.latest.checkpoint.block_hash.hex() == self.first, "endpoint advanced")

        # Gate checks freshness before ticket existence. Retry only after
        # the signed policy and support are available, even after expiry.
        prior = list(self.sent)
        retry = self.gate.transmit(None, self.ticket)
        require(retry == "NO_TICKET", "ticket reused after recovery")
        fresh_id, reverse_id = token_bytes(16), token_bytes(16)
        denied = _raw(self.a, self.sender.packet(datagram(fresh_id, b"after")))
        try:
            self.gate.receive(None, denied)
        except Reject as err:
            fresh = err.code
        else:
            raise ValueError("revoked direction admitted")
        require(fresh == "POLICY_DENIED" and self.sent == prior
                and not self.relay.queue and not self.gate.tickets, "fresh packet or ticket leaked")

        plain = datagram(reverse_id, b"reverse")
        reverse = _raw(self.b, self.receiver.packet(plain))
        self._send(*self._queue(reverse, self.b, 5))
        decision = self.sender.core.receive(self.sent[-1], **self.sender.clock())
        require(decision.action == "DELIVER" and decision.disposition == "NEW"
                and decision.plaintext == plain and decision.frame.fields["message"] == message_id(plain),
                "reverse delivery")
        self.log.update(after_ms=self.relay.ms, final=head.identity.hex(), retry_ticket=retry,
                        fresh_id=fresh_id.hex(), reverse_id=reverse_id.hex(),
                        fresh_ingress=denied.hex(), fresh=fresh, reverse_ingress=reverse.hex(),
                        reverse=decision.disposition, outputs=[x.hex() for x in self.sent])

    def result(self):
        require("after_ms" in self.log, "incomplete trial")
        return dict(self.log)
