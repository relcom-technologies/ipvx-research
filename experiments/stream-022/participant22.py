"""Freeze a real prefix of node 7's control log before the lab cuts the pair."""
import os
from pathlib import Path
import signal
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stream-021"))
from participant21 import Participant, check, main


class Router(Participant):
    schema = "STREAM-022/node/1"
    domain = b"IPvX/STREAM-022/report\0"

    def status(self):
        if self.n != 7 or not self.ready or self.mode == "control":
            return super().status()
        child = self.proc
        check(child.stdout.readline(32) == b"held\n" and child.poll() is None, "hold barrier")
        self.event(self.us(), "held")
        self.save()
        # This is local instrumentation. The participant sends no network
        # message and never observes another route or grants another lease.
        check(os.getpgrp() == os.getpid() == os.getpgid(child.pid), "private process group")
        print(f"HELD {child.pid}", flush=True)
        signal.pause()
        raise RuntimeError("unexpected wakeup during cut")


if __name__ == "__main__":
    main(Router)
