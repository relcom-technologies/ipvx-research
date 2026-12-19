"""Time one local withdrawal across four concurrent delivery choices."""
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-012"), str(HERE.parent/"bootstrap-011")]
from issuer12 import Issuer
from relay9 import devices
from run11 import write
from notice14 import pack_notice, require
from worker14 import read_exact


class Link:
    def __init__(self):
        self.p = subprocess.Popen([sys.executable, "-I", "-B", HERE/"worker14.py"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={})
        self.dispatch = []

    def close(self):
        try:
            if self.p.poll() is None:
                self.p.kill()
            self.p.wait(timeout=10)
        finally:
            self.p.stdin.close()
            self.p.stdout.close()

    def send(self, raw):
        self.p.stdin.write(len(raw).to_bytes(2, "big")+raw)
        self.p.stdin.flush()

    def ready(self):
        require(read_exact(self.p.stdout.fileno(), 6, time.monotonic()+15) == b"READY\n",
                "worker readiness")

    def control(self, frame, origin):
        start = time.monotonic_ns()-origin
        self.send(frame)
        self.dispatch.append(dict(start_ns=start, end_ns=time.monotonic_ns()-origin,
                                  frame=frame.hex()))

    def finish(self):
        fd = self.p.stdout.fileno()
        deadline = time.monotonic()+12
        size = int.from_bytes(read_exact(fd, 4, deadline), "big")
        require(0 < size <= 512*1024, "path report size")
        result = json.loads(read_exact(fd, size, deadline))
        require(self.p.wait(timeout=10) == 0 and not self.p.stdout.read(1), "worker exit")
        require(result.keys() == {"path", "controls", "samples"}, "path fields")
        return result


def wait_until(target):
    while (delay := target-time.monotonic_ns()) > 0:
        time.sleep(delay/1_000_000_000)


def deployment(root, source, home, stack):
    relay = source+2
    actors, _ = devices()
    issuer = Issuer(home, actors)
    first, second = issuer.issue(0, 0), issuer.issue(3, 0)
    links = {}
    config = json.dumps(dict(
        actors=[[k.private_bytes_raw().hex() for k in actors[n]] for n in range(1, 5)],
        source=source, relay=relay, local=issuer.local.hex(), second=second[relay].hex(),
        enrollment=issuer.enrollment.hex(), votes=issuer.first_votes.hex())).encode()
    for mode in ("full", "wait", "push", "retry"):
        link = links[mode] = Link()
        stack.callback(link.close)
        link.send(config)
    del config
    for link in links.values():
        link.ready()
    origin = time.monotonic_ns()+250_000_000
    for link in links.values():
        link.send(origin.to_bytes(8, "big"))
    require(time.monotonic_ns() < origin, "missed origin")

    wait_until(origin+1_000_000_000)
    requested = time.monotonic_ns()
    third = issuer.issue(4, source)
    certified = time.monotonic_ns()
    update = third[relay]
    notice = pack_notice(relay, update)
    # Both frames are available. Rotate the first sender on the second deployment.
    for mode in (("full", "push") if source == 1 else ("push", "full")):
        links[mode].control(update if mode == "full" else notice, origin)
    wait_until(certified+200_000_000)
    for mode in (("push", "retry") if source == 1 else ("retry", "push")):
        links[mode].control(notice, origin)
    wait_until(certified+700_000_000)
    for mode in (("wait", "push", "retry") if source == 1 else ("retry", "push", "wait")):
        links[mode].control(update, origin)

    write(root/f"chain-{source}.json", dict(local=issuer.local.hex(),
          enrollment=issuer.enrollment.hex(),
          updates=[[u[r].hex() for r in (3, 4)] for u in (first, second, third)]))
    for mode, link in links.items():
        doc = link.finish()
        doc.update(request_ns=requested-origin, certified_ns=certified-origin, dispatch=link.dispatch)
        write(root/f"{source}-{mode}.json", doc)


def run(root):
    require(root.is_absolute(), "absolute path")
    root.mkdir(mode=0o700)
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as home, ExitStack() as stack:
            deployment(root, source, Path(home), stack)
        require(not Path(home).exists(), "temporary storage remains")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: run14.py NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    run(Path(sys.argv[1]))
    print("Both local withdrawals finished. Verify the public directory before use.")
