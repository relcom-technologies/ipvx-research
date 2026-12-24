"""STACK-005. A Python supervisor, four separate actors and eight private veth pairs."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-002"))
from native_lab import NativeLab, boot_links, isolated_links
from links import check
from network import PROFILE, A, B, R, S

GO = Path("/usr/local/bin/stacklab")


class Mixed(NativeLab):
    def __init__(self, data, boot, stack, go_relay):
        super().__init__(data, boot, stack)
        self.roles = {str(n):"go" if n in (A, go_relay) else "python" for n in (A, B, R, S)}
        self.confirmed = {}
        self.wall = time.time_ns()
        self.origin = time.monotonic_ns()

    def capture_time(self):
        # One wall-clock anchor for both PCAP streams. Never reorder or
        # clamp records. A reversed timestamp still fails offline replay.
        elapsed = time.monotonic_ns()-self.origin
        check(elapsed >= 0, "capture clock")
        return divmod((self.wall+elapsed)//1000, 1_000_000)

    def command(self, n):
        if self.roles[str(n)] == "go":
            return [sys.executable, "-I", "-B", str(HERE/"launch.py"), str(n)]
        return super().command(n)

    def ask(self, n, op, **kwargs):
        result = super().ask(n, op, **kwargs)
        if op == "install":
            key = str(n)
            self.confirmed.setdefault(key, []).append(result)
        return result


def run(src, go_relay, size):
    check(src in (A, B) and go_relay in (R, S) and size in (8193, 1000000), "fixture limits")
    boot, data = Path("/tmp/boot.pcap"), Path("/tmp/transfer.pcap")
    with isolated_links(), boot_links(), ExitStack() as stack, Mixed(data, boot, stack, go_relay) as lab:
        lab.fault = True
        report = lab.exercise(src, size, False)
        report.update(lab.verify(data))
        report["bootstrap"] = lab.check_boot(boot)
        report.update(actors=lab.roles, installed=lab.confirmed, go_binary_sha256=sha256(GO.read_bytes()).hexdigest(),
                      pcap_clock="wall anchor plus monotonic elapsed", anchor_ns=lab.wall)
    report.update(scope="isolated Ethernet, one supervisor, synthetic time and witnesses",
                  profile=PROFILE.hex(), links_removed=True, independent_operators=False, live_finality=False)
    return report


if __name__ == "__main__":
    check(len(sys.argv) == 4 and sys.argv[1] in ("A","B") and sys.argv[2] in ("R","S")
          and sys.argv[3] in ("8193","1000000"), "choose A or B, Go relay R or S, and size")
    print(json.dumps(run(A if sys.argv[1] == "A" else B,
                         R if sys.argv[2] == "R" else S, int(sys.argv[3])), indent=2))
