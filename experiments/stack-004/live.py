"""One bounded autonomous transfer. The controller closes stdin immediately after go."""
from collections import Counter
import json
from pathlib import Path
import select
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"bootstrap-002"))
from boot_actor import Native, main
from links import check, incoming, name
from network import R, S, LABELS, rule, view
from peer import Peer
from bcp.wire import Reject, decode, require
from transfer import message_id
from record import statement

PROBE = b"revocation check"


def signal(stage, **fields):
    print(json.dumps(dict(stage=stage, **fields), separators=(",", ":")), flush=True)


def promote(core, now):
    """Advance C only on an identical, freshly checked registry. Keep replay records."""
    state = core.state
    c, latest = state.packet, state.latest
    state.check(core.profile, c.checkpoint, now)
    require(latest.checkpoint.number == c.checkpoint.number+1 and
            (c.nodes, c.edges, c.connections) == (latest.nodes, latest.edges, latest.connections),
            "STATE_CONFLICT")
    updated = view(latest, latest)
    updated.check(core.profile, latest.checkpoint, now)
    # This fixture has a single event loop. Preserve the journal, monotonic
    # floor, HELLO rate limit and token bucket across the cutover.
    for table in (core._sessions, core._routes, core._floors, core._hellos,
                  core._confirms, core._challenges):
        table.clear()
    core.state = updated


class Live(Native):
    recovery_chunks = 1
    deadline_ms = 4000

    def control_allowed(self, frame):
        return self.core.state.packet.checkpoint.number == 2

    def elapsed(self):
        return (time.monotonic_ns()-self.origin)//1000

    def current(self):
        now = self.clock()["now"]
        head = self.port.current(now=now, trusted=True)
        require(head.identity == self.core.state.latest.checkpoint.block_hash, "STATE_CONFLICT")
        self.core.state.check(self.core.profile, self.core.state.packet.checkpoint, now)
        return head

    def send(self, ticket):
        self.current()
        peer, raw = self.queue.pop(ticket["ticket"])
        check(peer not in self.excluded and self.ports[peer].send(raw) == len(raw), "unexpected egress")

    def exclude(self, peer, reason):
        if peer not in self.excluded:
            self.excluded.add(peer)
            self.links.pop(peer, None)
            self.events["failure"] = dict(peer=peer, reason=reason, at_us=self.elapsed())

    def carrier(self):
        if self.n in LABELS:
            for peer in list(self.links):
                line = Path("/sys/class/net")/name(self.n, peer)/"carrier"
                value = line.read_bytes()
                check(value in (b"0\n", b"1\n"), "unknown carrier")
                if value == b"0\n":
                    self.exclude(peer, "carrier")

    def packet(self, plain, *, response=None):
        # The base class calls here only after authenticating the DATA,
        # checking its contents and committing the delivery.
        if response is not None and self.core.state.packet.checkpoint.number == 1:
            tag = (response["message"], response["request_hash"])
            if self.reply_path is not None:
                previous, peer = self.reply_path
                check(tag == previous and self.ingress != peer, "unexpected retry")
                self.exclude(peer, "alternate duplicate")
            wire = super().packet(plain, response=response)
            self.reply_path = (tag, wire["to"])
            return wire
        return super().packet(plain, response=response)

    def poll(self):
        if self.sender is None or self.sender.paused or self.sender.complete:
            return
        for plain in self.sender.poll(self.ms):
            if self.core.state.packet.checkpoint.number == 1:
                if self.first is not None:
                    check(message_id(plain) == self.first[0], "unexpected first message")
                    self.exclude(self.first[1], "receipt timeout")
                    self.events["retry_us"] = self.elapsed()
                else:
                    self.events["first_us"] = self.elapsed()
            wire = self.packet(plain)
            if self.first is None:
                self.first = (message_id(plain), wire["to"])
            self.send(wire)

    def apply_update(self):
        previous = self.current()
        result = super().run("update", self.ms)
        return previous, result

    def refresh(self):
        previous, result = self.apply_update()
        head = self.current()
        check(head.height == previous.height+1 and head.predecessor == previous.identity and
              result["digest"] == head.identity.hex() and not self.queue, "checkpoint transition")
        self.events["heads"].append(head.identity.hex())
        latest = self.core.state.latest
        revoked = [c for c in latest.connections.values() if c.status != 1]
        if revoked:
            return self.finish(head.height, revoked)
        check(head.height == 2 and self.held is None, "refresh order")
        if self.sender:
            check(self.sender.base == self.recovery_chunks*128 and self.sender.paused and not self.sender.flight,
                  "non-quiescent sender")
        elif self.receiver:
            check(len(self.receiver._data) == self.recovery_chunks*128, "different receive prefix")
        elif self.n != S:
            raise ValueError("unexpected participant")
        promote(self.core, self.clock()["now"])
        self.links.clear()
        self.sequences.clear()
        self.warm.clear()
        signal("advanced", digest=head.identity.hex())
        if self.n == S:
            for peer in self.ports:
                self.send(self.hello(peer))
        return False

    def finish(self, height, revoked):
        check(len(revoked) == 1 and height in (2, 3), "withdrawal")
        c, = revoked
        check((c.source, c.destination) == self.direction, "wrong withdrawal")
        complete = height == 3
        if self.n == S:
            check(complete == (self.held is not None), "held packet")
            try:
                if complete:
                    self.core.receive(self.held, **self.clock())
                else:
                    a, b = self.direction
                    self.core.state.authorize_path((a, S, b), ((rule(a,S),1),(rule(S,b),1)),
                                                   connection=(rule(a,b),1), traffic=0, size=216, max_hops=2)
            except Reject as err:
                check(err.code == "POLICY_DENIED", "wrong refusal")
                self.events["refusal"] = err.code
            else:
                raise ValueError("revoked traffic authorized")
        elif self.sender:
            check(self.sender.complete == complete, "sender completion")
            self.events["prefix"] = self.sender.base
            try:
                self.packet(PROBE if complete else self.sender._chunk(self.sender.base))
            except Reject as err:
                check(err.code == "NO_AUTHORIZED_ROUTE", "wrong source refusal")
                self.events["refusal"] = err.code
            else:
                raise ValueError("revoked source")
        else:
            check(self.receiver.complete == complete, "receiver completion")
            self.events["prefix"] = len(self.receiver._data)
            if complete:
                identity, size, checksum = self.receiver.manifest
                result = self.result()
                check(bytes.fromhex(result["digest"]) == checksum, "changed result")
                head = self.core.state.packet.checkpoint.block_hash
                proof = statement("result", head, self.n, identity, size, checksum)
                self.events["result"] = dict(result, signature=self.key.sign(proof).hex(), stream=identity.hex())
        return True

    def handle_control(self, peer, raw):
        decision = self.core.receive(raw, **self.clock())
        frame = decision.frame
        if frame.kind <= 3:
            response = self.handshake(peer, frame)
            if response is not None:
                self.send(response)
            if frame.kind == 3:
                self.send(self.announce(peer))
        elif self.n == S:
            check(peer not in self.origins and frame.fields["path"] == (peer,), "origin")
            self.origins[peer] = frame
            if len(self.origins) == 2:
                # The destination must have a return route before new DATA.
                a, b = self.direction
                self.send(self.announce(b, self.origins[a]))
                self.send(self.announce(a, self.origins[b]))
        else:
            check(decision.action == "CACHE_ROUTE" and frame.fields["path"] == (peer, self.target),
                  "replacement advertisement")
            if self.sender:
                self.sender.paused = False
                self.events["ready_us"] = self.elapsed()

    def interrupt(self, kind, status):
        if kind == 6 and self.counts["FORWARD"] == 2*self.recovery_chunks:
            self.queue.pop(status["out"]["ticket"])
            return True
        return False

    def acknowledged(self):
        pass

    def incoming(self, peer):
        return incoming(self.ports[peer], self.n, peer)

    def admitted(self, peer, frame):
        pass

    def handle(self, peer):
        self.current()
        raw = self.incoming(peer)
        if raw is None:
            return False
        frame = decode(raw[14:], self.core.profile)
        if frame.kind <= 4:
            check(self.control_allowed(frame), "unscheduled control")
            self.handle_control(peer, raw)
            return False
        if self.n == S and frame.kind == 5 and frame.fields["message"] == message_id(PROBE):
            # One bounded test packet waits across a withdrawal. No decision,
            # forwarding or delivery is made on unverified data.
            check(self.held is None, "probe overflow")
            self.held = raw
            signal("held")
            return False
        self.ingress = peer
        status = Peer.receive(self, peer, dict(to=self.n, destination=raw[:6].hex(),
                                                mode="full", body=raw[14:].hex()))
        self.admitted(peer, frame)
        f = frame.fields
        order = (f["source"], f["destination"])
        direction = order if frame.kind == 5 else order[::-1]
        if self.direction is None:
            self.direction = direction
        check(self.direction == direction, "wrong stream direction")
        self.counts[status["disposition"] or status["action"]] += 1
        if self.n == R and self.interrupt(frame.kind, status):
            self.events["stopped_us"] = self.elapsed()
            return True
        if status["out"]:
            self.send(status["out"])
        if self.sender:
            self.acknowledged()
            if self.sender.base == self.recovery_chunks*128 and self.core.state.packet.checkpoint.number == 1:
                self.sender.paused = True
                self.events["resumed_us"] = self.elapsed()
                signal("resumed")
            if self.sender.complete:
                self.events["complete_us"] = self.elapsed()
                self.send(self.packet(PROBE))
        return False

    def run(self, op, ms, **kwargs):
        if op != "go":
            return super().run(op, ms, **kwargs)
        check(ms == 0 and not self.queue and set(kwargs) == {"origin"}, "activation")
        self.origin = kwargs["origin"]
        self.first = self.direction = self.reply_path = self.held = None
        self.origins, self.excluded = {}, set()
        self.counts = Counter()
        self.events = dict(heads=[self.current().identity.hex()], counts=self.counts)
        while True:
            delay = 0.002 if self.sender and not self.sender.flight and not self.sender.paused else 0.008
            inputs = {sock: peer for peer, sock in self.ports.items() if peer not in self.excluded}
            ready = select.select([self.control, *inputs], [], [], delay)[0]
            self.ms = self.elapsed()//1000
            check(0 <= self.ms < self.deadline_ms, "test deadline")
            self.carrier()
            if self.control in ready:
                if self.refresh():
                    return self.events
                continue
            for sock in ready:
                peer = inputs[sock]
                if peer not in self.excluded and self.handle(peer):
                    return self.events
            self.poll()


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: Live(n, root, ports, control))
