"""Separate, disposable eligibility workers and signed BCP on local memory links."""
from contextlib import contextmanager, closing
import json
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-012"), str(HERE.parent/"bootstrap-011")]
from issuer12 import Issuer
from chain12 import chain
from steps13 import ISSUES, REFRESH, STEPS, observations
from timesource13 import Sources
from path11 import PathLab
from relay9 import devices
from run11 import write
from bootstrap import require


class Client:
    """A closed pipe or storage error stops this path. Never silently provision again."""
    def __init__(self, path, local, relay, keys):
        self.argv = [sys.executable, "-I", "-B", HERE/"worker13.py", path, local.hex(),
                     str(relay), keys.hex()]
        self.process = None
        self.boot(0)

    def boot(self, ms):
        if self.process is not None:
            p = self.process
            require(p.poll() is None, "unexpected worker exit")
            p.kill()
            require(p.wait(timeout=10) == -signal.SIGKILL, "forced stop")
            p.stdin.close()
            require(p.stdout.read(1) == b"", "outstanding answer")
            p.stdout.close()
        self.start = ms
        self.process = subprocess.Popen(self.argv+["open" if ms else "new"], env={},
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def call(self, ms, op, **args):
        p = self.process
        cmd = json.dumps(dict(tick=ms-self.start, op=op, **args)).encode()+b"\n"
        p.stdin.write(cmd)
        p.stdin.flush()
        require(select.select([p.stdout], [], [], 15)[0], "worker timeout")
        line = p.stdout.readline(4097)
        require(len(line) <= 4096 and line.endswith(b"\n"), "worker stopped")
        return json.loads(line)

    def close(self):
        p = self.process
        try:
            p.stdin.close()
            require(p.wait(timeout=10) == 0, "worker exit")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            p.stdout.close()


class Trial(PathLab):
    @contextmanager
    def observation(self, send, now, *, trusted):
        # Re-enter the actual worker at every admission AND transmission.
        # The comparison is an experiment invariant, not a cached decision.
        current = self.client.call(self.relay.ms, "check")
        require(current == self.sample["check"], "change inside a tick")
        self.sample["checks"] += 1
        with super().observation(send, now, trusted=trusted) as (row, binding):
            if current["guard"] != "ACTIVE":
                yield dict(code=current["guard"]), None
            else:
                require(binding and binding.hex() == current["ledger"]["identity"], "head mismatch")
                yield row, binding

    def event(self, step, frames, heads, clocks):
        ms, action, h, rtt = step
        if ms:
            self.tick(ms)
        if action == "restart":
            self.client.boot(ms)
        arrival = ISSUES.index(ms)+1 if ms in ISSUES else None
        if self.r == 4:
            arrival = {9000: None, 13003: 5, 13004: 6}.get(ms, arrival)
        if arrival:
            frame = frames[arrival, self.r]
            self.client.call(ms, "put", frame=frame.hex())
            if ms:
                try:
                    self.reader.update(frame)
                except ValueError as exc:
                    if (self.r, ms, str(exc)) != (4, 13000, "gap"):
                        raise
        exchange = None
        if h:
            q = self.client.call(ms-rtt, "begin")
            if action == "old":
                replies = self.previous
            else:
                replies = [clocks.answer(slot, bytes.fromhex(q), *row).hex()
                           for slot, *row in observations(step, heads)]
            if ms == 3000:
                self.previous = replies
            result = self.client.call(ms, "finish", replies=replies)
            exchange = dict(request=q, replies=replies, result=result)
        self.sample = dict(ms=ms, action=action, tick=ms-self.client.start, arrival=arrival,
                           exchange=exchange, check=self.client.call(ms, "check"), checks=0)
        if ms:
            if ms == 3000:
                self.release()
            if ms in REFRESH:
                self.renew()
            for src in (1, 2):
                self.probe(src)
        return self.sample


def deployment(root, home, source):
    actors, _ = devices()
    issuer = Issuer(home, actors)
    updates = [issuer.issue(ms//1000, source if ms >= 9000 else 0) for ms in ISSUES]
    doc = dict(local=issuer.local.hex(), enrollment=issuer.enrollment.hex(),
               updates=[[u[r].hex() for r in (3, 4)] for u in updates])
    heads, frames, _, _ = chain(doc, source, set())
    with Sources(heads[1].profile) as clocks:
        write(root/f"chain-{source}.json", dict(doc, clock_keys=clocks.keys.hex()))
        for relay in (3, 4):
            path = Trial(source, relay, issuer.local, actors, issuer.enrollment, issuer.first_votes)
            client = Client(home/f"clock-{relay}.sqlite", issuer.local, relay, clocks.keys)
            with closing(client):
                path.client = client
                initial = path.event(STEPS[0], frames, heads, clocks)
                with path:
                    require(path.log["initial_update"] == frames[1, relay].hex(), "initial grant")
                    events = [initial]+[path.event(s, frames, heads, clocks) for s in STEPS[1:]]
                    write(root/f"{source}-{relay}.json", dict(events=events, path=path.result()))


def run(root):
    require(root.is_absolute(), "absolute path")
    root.mkdir(mode=0o700)
    for source in (1, 2):
        with tempfile.TemporaryDirectory() as home:
            deployment(root, Path(home), source)
        require(not Path(home).exists(), "temporary storage remains")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: run13.py NEW_ABSOLUTE_PUBLIC_DIRECTORY")
    run(Path(sys.argv[1]))
    print("Both deployments finished. Verify the public directory before use.")
