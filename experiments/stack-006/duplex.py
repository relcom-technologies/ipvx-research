"""One local, isolated STACK-006 run. Nothing commands the actors after go."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/t) for t in ("stack-004", "stack-005")]
from autonomous import Fixture
from mixed import Mixed, GO, boot_links, isolated_links
from network import A, B, R, S
from links import check


class Duplex(Mixed, Fixture):
    program = HERE/"endpoint.py"
    deadline_us = 61000000

    def __init__(self, data, boot, stack, go_relay, size):
        super().__init__(data, boot, stack, go_relay)
        self.capture_origin = self.origin
        self.object_size = size
        chunks = (size+127)//128
        cut = chunks//2
        self.recovery_chunks = cut+1
        self.before_retry = 23+4*cut+8*((cut-1)//512)
        self.frame_limit = self.before_retry+4+10+4*(chunks-cut-1)+1+4*((chunks-cut-2)//512)

    def capture_time(self):
        # The controller sets a separate activation origin after enrollment.
        return divmod((self.wall+time.monotonic_ns()-self.capture_origin)//1000, 1000000)

    def activation(self):
        return dict(super().activation(), size=self.object_size)


def run(src, relay, fault, early, size, fixture=Duplex, schedule="STACK-006"):
    check(src in (A,B) and relay in (R,S) and size in (8193,1000000)
          and fault in ("carrier","silent") and type(early) is bool, "profile")
    boot, data = Path("/tmp/boot.pcap"), Path("/tmp/transfer.pcap")
    with isolated_links(), boot_links(), ExitStack() as stack, fixture(data, boot, stack, relay, size) as lab:
        report = lab.exercise_live(src, fault, early)
        report.update(lab.verify(data))
        report.update(bootstrap=lab.check_boot(boot, expected=15 if early else 18),
                      languages=lab.roles, go_binary_sha256=sha256(GO.read_bytes()).hexdigest(),
                      activation_ns=lab.wall+lab.origin-lab.capture_origin,
                      loss_chunk=lab.recovery_chunks-lab.retries+1, schedule=schedule)
    return dict(report, links_removed=True)


if __name__ == "__main__":
    check(len(sys.argv) == 6 and sys.argv[1] in ("A","B") and sys.argv[2] in ("R","S")
          and sys.argv[4] in ("refresh","withdraw") and sys.argv[5] in ("8193","1000000"), "parameters")
    print(json.dumps(run(A if sys.argv[1]=="A" else B, R if sys.argv[2]=="R" else S,
                         sys.argv[3], sys.argv[4]=="withdraw", int(sys.argv[5])), indent=2))
