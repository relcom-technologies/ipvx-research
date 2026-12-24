"""STACK-007. Bounded loss on R and real endpoint retry timers."""
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-006"))
from endpoint import Endpoint, R, S, Peer, check, main, message_id
from transfer import ACK, HEADER


class WindowPeer(Endpoint):
    retries = 8

    def run(self, op, ms, **kwargs):
        if op == "go":
            check(kwargs.pop("windowloss") is True, "activation profile")
            self.received = {5: 0, 6: 0}
            self.delivered = {}
        return super().run(op, ms, **kwargs)

    def limit(self):
        return self.cut+8*128

    def interrupt(self, kind, status):
        # Called at R only after normal authentication and authorization.
        self.received[kind] += 1
        passed = self.cut//128 + (4 if kind == 5 else 0)
        if self.received[kind] <= passed:
            return False
        self.queue.pop(status["out"]["ticket"])
        status["out"] = None
        name = "lost_data" if kind == 5 else "lost_receipts"
        self.events[name] = self.received[kind]-passed
        check(self.events[name] <= 4, "loss budget")
        return self.events.get("lost_data") == self.events.get("lost_receipts") == 4

    def packet(self, plain, *, response=None):
        if response is not None:
            pos = ACK.unpack(plain[-ACK.size:])[1]
            if self.cut <= pos < self.cut+4*128:
                tag = (response["message"], response["request_hash"])
                if self.ingress == R:
                    check(pos not in self.delivered, "repeat on R")
                    self.delivered[pos] = tag
                else:
                    check(self.ingress == S and self.delivered.pop(pos, None) == tag, "retry binding")
                    self.exclude(R, "alternate duplicate")
        return Peer.packet(self, plain, response=response)

    def acknowledged(self):
        if self.sender.base == self.cut+128:
            self.events["first_ack_us"] = self.elapsed()

    def poll(self):
        s = self.sender
        if not s or s.paused or s.complete:
            return
        if self.end != self.limit():
            return super().poll()
        first = s.flight.get(self.cut)
        if first and first[0] == 1 and self.ms >= first[1]:
            check(s.base == self.cut and set(s.flight) == set(range(self.cut, self.end, 128))
                  and all(t[0] == 1 for t in s.flight.values()) and not s.acked, "incomplete window")
            self.exclude(R, "receipt timeout")
            self.events["retry_us"] = self.elapsed()
        for plain in s.poll(self.ms, before=self.send_limit()):
            pos = HEADER.unpack_from(plain)[5]
            if pos >= self.cut:
                attempt, _ = s.flight[pos]
                check(attempt in (1, 2), "extra retry")
                key = "send_ms" if attempt == 1 else "retry_ms"
                stamps = self.events.setdefault(key, [])
                check(pos == self.cut+len(stamps)*128, "send order")
                if not stamps and attempt == 1:
                    check(s.base < self.cut, "drained window")
                    self.events.update(first_us=self.elapsed(), prior_base=s.base)
                stamps.append(self.ms)
                check(message_id(plain) == message_id(s._chunk(pos)), "retry identity")
            self.send(self.packet(plain))


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: WindowPeer(n, root, ports, control))
