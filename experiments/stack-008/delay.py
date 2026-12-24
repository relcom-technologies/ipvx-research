"""Hold a single admitted receipt on R until a second one is ready."""
from pathlib import Path
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "stack-007"))
from window_peer import WindowPeer, check, main, R


class DelayPeer(WindowPeer):
    def run(self, op, ms, **kwargs):
        if op == "go" and kwargs.pop("renew256", False):
            check(kwargs["size"] == 1000000, "renewal scope")
            self.stride = 256*128
        return super().run(op, ms, **kwargs)

    def interrupt(self, kind, status):
        # Called at R only after authentication. The first send window
        # has one slot. No unrelated request can be ahead of the retry.
        check(self.n == R and status["action"] == "FORWARD", "role")
        if "released_us" in self.events:
            return super().interrupt(kind, status)
        phase = self.counts["FORWARD"]
        check(1 <= phase <= 4 and kind == (5 if phase % 2 else 6), "delayed sequence")
        if phase == 1:
            self.initial = status["message"]
            self.packets = set()
        check(status["message"] == self.initial and status["packet"] not in self.packets,
              "request or packet identity")
        self.packets.add(status["packet"])
        if phase <= 2:
            check(not super().interrupt(kind, status), "early interruption")
        if phase == 2:
            self.retained = status["out"]
            status["out"] = None
            self.events["held_us"] = self.elapsed()
        elif phase == 3:
            at = self.elapsed()
            check(self.events["held_us"] <= at and 999000 <= at < 2000000, "retry timer")
            self.events["duplicate_us"] = at
        elif phase == 4:
            # Release in FIFO order. Live.handle sends the second ticket.
            self.events["released_us"] = self.elapsed()
            self.send(self.retained)
            self.retained = None
        return False


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: DelayPeer(n, root, ports, control))
