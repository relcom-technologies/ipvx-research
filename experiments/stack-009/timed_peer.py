"""STACK-009. Autonomous Python endpoint, timed route renewal and paced input."""
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "stack-007"))
from window_peer import WindowPeer, check, main


class TimedPeer(WindowPeer):
    stride = 1000000

    def run(self, op, ms, **kwargs):
        if op == "go":
            check(kwargs.pop("timed") is True, "timer mode")
            self.rounds = []
            self.idle = []
            self.waiting = False
            self.due = 1500
        return super().run(op, ms, **kwargs)

    def poll(self):
        s = self.sender
        if not s or s.paused or s.complete:
            return
        if self.waiting:
            check(self.ms <= self.due+350, "renewal timeout")
            return
        if self.ms >= self.due and not s.flight:
            check(self.ms <= self.due+350 and len(self.rounds) < 40, "missed deadline")
            check(not self.seen and not s.acked, "incomplete window")
            self.waiting = True
            phase = self.core.state.packet.checkpoint.number
            self.rounds.append([phase, s.base//128, self.ms, 0])
            self.events["timed_rounds"] = self.rounds
            for relay in sorted(self.links):
                self.send(self.announce(relay))
            return
        super().poll()

    def send_limit(self):
        s = self.sender
        if self.ms >= self.due:
            # Leave retry handling in Sender.poll, stop only new data.
            return s.base
        phase = self.core.state.packet.checkpoint.number
        stop = self.cut-24*128 if phase == 1 else self.limit()+8*128
        if s.base < stop:
            return min(stop, self.end)
        if s.base == stop and (len(self.idle) < phase or not self.idle[phase-1][3]):
            check(not s.flight and not s.acked, "application pause")
            if len(self.idle) < phase:
                self.idle.append([phase, stop//128, self.ms, 0])
                self.events["idle"] = self.idle
            row = self.idle[phase-1]
            if self.ms < row[2]+5400:
                return s.base
            row[3] = self.ms
        return self.end

    def renewed(self):
        if self.sender:
            check(self.waiting and not self.sender.paused and not self.sender.flight
                  and self.ms <= self.due+350, "unexpected return")
            row = self.rounds[-1]
            check(row[0] == self.core.state.packet.checkpoint.number
                  and row[1]*128 == self.sender.base, "prefix changed")
            row[3] = self.ms
            self.due = self.ms+1500
            self.waiting = False
        else:
            check(not self.receiver or not self.receiver.pending, "buffered chunks")
            for relay in sorted(self.links):
                self.send(self.announce(relay))

    def handle_control(self, peer, raw):
        before = self.rebinding
        super().handle_control(peer, raw)
        if before and not self.rebinding and self.sender:
            check(not self.waiting, "partial round")
            self.events["timed_origin"] = self.ms
            self.due = self.ms+1500


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: TimedPeer(n, root, ports, control))
