"""Full transit outage inside the STREAM-021 disposable Linux lab."""
import ctypes
import os
from pathlib import Path
import re
import signal
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-021"))
from run21 import check, clock, supervise, timeout


class Outage:
    script = HERE/"participant22.py"

    def __init__(self, mode):
        self.mode = mode
        # PR_SET_CHILD_SUBREAPER makes the orphaned worker waitable here.
        check(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0, "subreaper registration")

    def cut(self, children, line, origin):
        armed = clock()-origin
        match = re.fullmatch(rb"HELD ([1-9][0-9]{0,6})\n", line)
        check(self.mode in ("prefix7", "ackgroup") and match, "hold record")
        router = children[7]
        leader, worker = router.pid, int(match[1])
        check(leader > 1 and leader != os.getpgrp() and router.poll() is None and
              worker > 1 and worker not in {p.pid for p in children.values()} and
              os.getpgid(leader) == leader == os.getpgid(worker), "outage group")
        # No PID supplied by a participant is itself a signal target. Use
        # only our live private group, after checking its exact membership.
        members = set()
        for item in Path("/proc").iterdir():
            if item.name.isdecimal():
                pid = int(item.name)
                try:
                    if os.getpgid(pid) == leader:
                        members.add(pid)
                except ProcessLookupError:
                    continue
        check(members == {leader, worker}, "unexpected group member")
        result = dict(leader=leader, worker=worker, armed_us=armed, signal_us=clock()-origin)
        os.killpg(leader, signal.SIGKILL)
        result["leader_exit"] = router.wait(timeout=2)
        result["leader_us"] = clock()-origin
        pid, status = os.waitpid(worker, 0)
        result["worker_us"] = clock()-origin
        result["worker_exit"] = os.waitstatus_to_exitcode(status)
        check(pid == worker and result["worker_exit"] == result["leader_exit"] == -signal.SIGKILL,
              "incomplete process outage")
        return result


if __name__ == "__main__":
    check(len(sys.argv) == 4 and sys.argv[1] in ("1", "2") and
          sys.argv[2] in ("706561", "1000000000") and
          sys.argv[3] in ("control", "prefix7", "ackgroup"), "case")
    signal.signal(signal.SIGTERM, timeout)
    supervise(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], outage=Outage(sys.argv[3]))
