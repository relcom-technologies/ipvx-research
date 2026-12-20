"""STACK-011. One device with a locally authorized, timed witness change."""
from pathlib import Path
import socket
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("stack-010", "bootstrap-004")]
from local_peer import LocalPeer, check, main
from boot_links import receive
from bootstrap import Pins, Port, validate
from link_record import accept, encode, unwrap
from live import signal
from network import EPOCH, R
from rotate import plan, initial_view, certificate, _Statement
from store import provision, observe, Decision


class ChangePeer(LocalPeer):
    policy = None
    changed = False
    conflict = False
    proof = None

    def install(self, bundle):
        if self.core is None:
            self.initial_wire = encode(self.n, bundle)
        return super().install(bundle)

    def arm(self, policy, size):
        check(self.policy is None and self.ms == 0 and self.core is not None, "handover order")
        check(type(policy) is str and len(policy) == 232, "policy size")
        raw = bytes.fromhex(policy)
        p = plan(self.local_bytes, raw, self.n)
        check(size in (8193, 1000000) and p.switch == EPOCH+(9 if size == 8193 else 25),
              "switch schedule")
        self.first_view = initial_view(p, self.initial_wire, EPOCH)
        check(self.first_view.head == self.port.current(now=EPOCH, trusted=True), "initial record")
        self.store = (self.path.with_name("rotation.db"), self.local_bytes, raw, self.n)
        provision(*self.store, self.initial_wire, now=EPOCH, trusted=True)
        self.policy = p
        self.stamps = {}

    def run(self, op, ms, **kwargs):
        if op == "provision":
            result = super().run(op, ms, **kwargs)
            self.local_bytes = bytes.fromhex(kwargs["local"])
            return result
        if op == "go":
            self.arm(kwargs.pop("policy"), kwargs["size"])
        return super().run(op, ms, **kwargs)

    def closed(self):
        if self.conflict:
            return True
        if self.policy is None or self.changed:
            return False
        if "closed" in self.stamps:
            return True
        us = self.elapsed()
        if us < (self.policy.switch-EPOCH)*1000000:
            return False
        check(not self.sender or self.sender.paused, "late recovery")
        self.stamps["closed"] = us
        self._clear_data()
        check(observe(*self.store, now=EPOCH+us//1000000, trusted=True) ==
              Decision("WAIT_CERTIFICATE"), "cutoff")
        if self.n != R:
            self.events["rotation"] = self.stamps
            signal("closed", at_us=us)
        return True

    def _clear_data(self):
        self.queue.clear()
        for table in (self.core._sessions, self.core._routes, self.core._floors,
                      self.core._hellos, self.core._confirms, self.core._challenges):
            table.clear()
        self.links.clear()
        self.sequences.clear()
        self.warm.clear()

    def current(self):
        # The base receive and send paths both require current permission.
        check(not self.closed(), "handover pending")
        return super().current()

    def handle(self, peer):
        if self.closed():
            self.incoming(peer)
            return False
        return super().handle(peer)

    def poll(self):
        if not self.closed():
            super().poll()

    def mark(self, stage):
        if stage not in self.stamps:
            self.stamps[stage] = self.elapsed()
            signal(stage)

    def _buffer(self, data, now):
        if len(data) != 766 or data[316] != 15 or data[573] != 14:
            return
        try:
            candidate = certificate(self.policy, self.first_view, data)
        except ValueError:
            return
        result = observe(*self.store, now=now, trusted=True, proof=data)
        if result.status == "CONFLICT":
            # The journal has durably recorded two authenticated targets.
            self.conflict = True
            self._clear_data()
            return
        if self.changed:
            check(result == Decision("ACTIVE", self.proof.final), "unexpected active state")
            return
        check(result.status == "WAIT_STATE", "unavailable handover")
        self.proof = candidate
        self.mark("buffered")

    def _signed_by(self, group, data):
        p = self.local
        try:
            return validate(Pins(p.profile, 0, p.start, group), data)
        except ValueError:
            return None

    def _retired(self, raw, head, now):
        # Verify negative controls with an isolated, stateless reader.
        # An outgoing signature never changes the operational checkpoint.
        prior = self.port.current(now=now, trusted=True)
        p = self.local
        if head.height != prior.height+1 or head.predecessor != prior.identity:
            return
        try:
            bundle = accept(_Statement(p, p.witnesses), self.n, raw, now=now,
                            trusted=True, namespace=p.namespace)
        except ValueError:
            return
        if self.changed:
            if bundle["registry"]["withdrawn"] == list(self.direction):
                self.mark("obsolete")
        elif (head.timestamp == self.policy.switch and head.state == prior.state and
              head.root == prior.root and raw[19] == 0):
            if self.proof is None:
                self.mark("unproved")
            elif head.identity == self.proof.final:
                self.mark("retired")

    def refresh(self):
        raw = receive(self.control, self.n)
        if self.conflict or (not self.changed and not self.closed()):
            return False
        now = self.clock()["now"]
        try:
            data = unwrap(self.n, raw)
        except ValueError:
            return False
        if data[:4] == b"IXR4":
            self._buffer(data, now)
            return False
        if (len(raw) != 939 or data[:5] != b"IXU2"+bytes([self.n])
                or int.from_bytes(data[6:8], "big") != 361 or data[176] != 7):
            return False
        statement = data[8:369]
        old = self._signed_by(self.local.witnesses, statement)
        new = self._signed_by(self.proof.witnesses, statement) if self.proof else None
        if old is not None and new is None:
            self._retired(raw, old, now)
            return False
        if old is not None or new is None:
            return False
        if self.changed and (new.height != 3 or new.predecessor != self.proof.final):
            return False
        if not self.changed:
            result = observe(*self.store, now=now, trusted=True, successor=raw)
            if result != Decision("ACTIVE", new.identity):
                return False
        self.received_update = raw
        return super().refresh()

    def apply_update(self):
        now = self.clock()["now"]
        previous = self.port.current(now=now, trusted=True)
        if not self.changed:
            self.stamps["activated"] = self.elapsed()
            pins = Pins(self.local.profile, 1, previous.identity, self.proof.witnesses)
            self.port.close()
            self.port = Port(self.path.with_name("incoming.db"), pins, provision=True)
        bundle = accept(self.port, self.n, self.received_update, now=now,
                        trusted=True, namespace=self.namespace)
        result = self.install(bundle)
        self.changed = True
        return previous, result


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: ChangePeer(n, root, ports, control))
