"""Autonomous Python side of STACK-006. Test topology only."""
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-004"))
from live import Live, Peer, main, check, message_id
from network import R, S, LABELS

STRIDE = 512*128


class Endpoint(Live):
    stride = STRIDE
    retries = 1
    deadline_ms = 60000
    update_limit = deadline_ms-1

    def limit(self):
        return self.cut

    def send_limit(self):
        return self.end

    def run(self, op, ms, **kwargs):
        if op == "go":
            size = kwargs.pop("size")
            check(size in (8193, 1000000) and sys.stdin.buffer.read(1) == b"", "activation")
            self.total = size
            self.cut = ((size+127)//128//2)*128
            self.recovery_chunks = self.cut//128+self.retries
            self.end = min(self.limit(), self.stride)
            self.seen = set()
            self.rebinding = False
        return super().run(op, ms, **kwargs)

    def packet(self, plain, *, response=None):
        # Only the single retry at the checkpoint boundary can switch
        # the return path. Authentication and stream validation precede this.
        if response is not None and len(self.receiver._data) == self.cut+128:
            return super().packet(plain, response=response)
        return Peer.packet(self, plain, response=response)

    def poll(self):
        s = self.sender
        if not s or s.paused or s.complete:
            return
        if s.base == self.end:
            check(not s.flight and not s.acked, "undrained window")
            if s.base == self.cut:
                self.end += 128
            else:
                s.paused = True
                for peer in sorted(self.links):
                    self.send(self.announce(peer))
                return
        if s.base == self.cut and self.cut in s.flight and self.ms >= s.flight[self.cut][1]:
            self.exclude(R, "receipt timeout")
            self.events["retry_us"] = self.elapsed()
        for plain in s.poll(self.ms, before=self.send_limit()):
            if s.base == self.cut:
                if self.first is None:
                    self.first = message_id(plain)
                    self.events["first_us"] = self.elapsed()
                else:
                    check(message_id(plain) == self.first, "retry identity")
            self.send(self.packet(plain))

    def refresh(self):
        check(not self.seen, "partial advertisement round")
        done = super().refresh()
        if not done:
            self.rebinding = True
            self.end = min(self.total, self.recovery_chunks*128+self.stride)
        return done

    def control_allowed(self, frame):
        return frame.kind == 4 or self.rebinding

    def handle_control(self, peer, raw):
        if self.rebinding:
            super().handle_control(peer, raw)
            if (self.n == S and len(self.origins) == 2) or (self.n in LABELS and raw[20] == 4):
                self.rebinding = False
            return
        decision = self.core.receive(raw, **self.clock())
        frame = decision.frame
        check(frame.kind == 4 and decision.action == "CACHE_ROUTE", "route update")
        if self.n in (R,S):
            check(frame.fields["path"] == (peer,), "renewal origin")
            self.send(self.announce(3-peer, frame))
            return
        check(peer in self.links and peer not in self.seen and
              frame.fields["path"] == (peer, self.target), "renewal suffix")
        self.seen.add(peer)
        if self.seen != set(self.links):
            return
        self.seen.clear()
        self.renewed()

    def renewed(self):
        if self.sender:
            check(self.sender.paused and self.sender.base == self.end and not self.sender.flight,
                  "unscheduled announcement")
            self.end = min(self.limit() if self.end < self.limit() else self.total, self.end+self.stride)
            self.sender.paused = False
        else:
            check(self.receiver is not None and not self.receiver.pending and
                  len(self.receiver._data) == self.end, "renewal prefix")
            self.end = min(self.limit() if self.end < self.limit() else self.total, self.end+self.stride)
            for relay in sorted(self.links):
                self.send(self.announce(relay))


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: Endpoint(n, root, ports, control))
