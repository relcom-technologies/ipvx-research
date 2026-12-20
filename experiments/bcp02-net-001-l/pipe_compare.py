"""One Python publisher and three independent process lifetimes on local pipes."""
from collections import Counter
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys

from cadence import check
from freshness import SECOND
from state_pipe import SIZE, publication_fds
from test_cycle_l import Registry, CumulativeCases, drive, fixture_process

HERE = Path(__file__).resolve().parent
UNAVAILABLE = "STATE_UNAVAILABLE"
STALE = "STATE_STALE"
BAD_TIME = "TIME_UNTRUSTED"
OK = ("OK/2", "OK/2")
HALF = ("OK/2", "POLICY_DENIED")
DENIED = ("POLICY_DENIED",)*2
REVOKED = ("KEY_REVOKED",)*2
ORDERS = ("GPP", "PGP", "PPG", "GGG")
CASES = ("cycle", "interleave", "queue", "lease", "expiry", "clock",
         "eof", "late", "stop1", "stop2", "stop3", "burst8", "burst9")


def build(target):
    system = sys.platform
    check(system in ("linux", "darwin"), "POSIX comparison requires Linux or Darwin")
    sources = ["publication.go", "publication_pipe.go", f"publication_pipe_{system}.go",
               "publication_pipe_test.go"]
    subprocess.run(["go", "test", "-c", "-o", str(target.resolve()), *sources],
                   cwd=HERE, check=True, timeout=120)


def capacity():
    """Probe only the nine-record prefix used in this experiment."""
    r, w = os.pipe()
    try:
        os.set_blocking(w, False)
        for i in range(9):
            try:
                if os.write(w, bytes(SIZE)) != SIZE:
                    return i
            except BlockingIOError:
                return i
        return 9
    finally:
        os.close(w)
        os.close(r)


def ask(proc, command):
    proc.stdin.write(command.encode("ascii")+b"\n")
    proc.stdin.flush()
    if not select.select([proc.stdout], [], [], 10)[0]:
        raise TimeoutError("no response from local reader")
    answer = proc.stdout.readline(256)
    check(answer.endswith(b"\n"), f"short reader response, status {proc.poll()}")
    return answer[:-1].decode("ascii")


def close_process(proc):
    proc.stdin.close()
    check(proc.wait(timeout=10) == 0, "unclean process exit")


@contextmanager
def subscriber(exe, language, fd, marker, setup):
    cmd = [str(exe), "--pipe"] if language == "G" else [sys.executable, "-B", str(HERE/"pipe_companion.py")]
    proc = subprocess.Popen([*cmd, str(fd), str(marker)], pass_fds=(fd, marker),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            cwd=HERE.parents[1], env={**os.environ, "PYTHONPATH": str(HERE.parents[1])})
    try:
        check(ask(proc, setup) == "ready", "reader not ready")
        yield proc
        close_process(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10)
        proc.stdin.close()
        proc.stdout.close()


class Trial:
    def __init__(self, children, data, order, exe, age):
        self.events = []
        self.peers = []
        self.stage = self.serial = 0
        self.chain = Registry(data)
        self.epoch = self.chain.points[1].timestamp+age
        with ExitStack() as parent:
            read_ends, write_ends = [], []
            for _ in order:
                r, w = os.pipe()
                parent.callback(os.close, r)
                parent.callback(os.close, w)
                os.set_blocking(r, False)
                read_ends.append(r)
                write_ends.append(w)
            writer, markers = parent.enter_context(publication_fds())
            handles = [writer, *write_ends]
            self.source = children.enter_context(fixture_process(["--staged", *handles], handles))
            self.public = drive(self.source, data)
            check(len(bytes.fromhex(self.public)) == 32, "invalid publisher key")
            scope = self.chain.selection
            setup = " ".join(["T", self.public, self.chain.binding.fingerprint.hex(),
                              *(f"{n:064x}" for n in scope.nfts), *(r.hex() for r in scope.edges+scope.connections)])
            for language, r, marker in zip(order, read_ends, markers, strict=True):
                self.peers.append(children.enter_context(subscriber(exe, language, r, marker, setup)))
        # Every parent copy of the marker and all state-pipe ends has now closed.

    def height(self, stage):
        return str(self.chain.points[stage].number) if stage else "-"

    def publish(self, at, stage, *, inspect=False, stop=0, outage=False):
        self.events.append(["publish", at, stage, outage])
        required = bool(self.stage and (self.stage != stage or outage))
        response = drive(self.source, [self.epoch+at, at, stage, outage, required])
        if self.serial:
            for i in (1, 2, 3):
                check(response == f"written {(self.serial-1)*3+i}", "missing write barrier: "+response)
                if inspect:
                    self.read(at*SECOND, UNAVAILABLE, label=f"pending{i}")
                if stop == i:
                    self.source.kill()
                    check(self.source.wait(timeout=10) == -signal.SIGKILL, "publisher still running")
                    self.events.append(["stopped", i])
                    return
                response = drive(self.source, "continue")
        if outage:
            check(response == "failed", "mandatory read did not fail")
            check(drive(self.source, "continue") == UNAVAILABLE, "wrong source refusal")
            check(self.source.wait(timeout=10) == 0, "source failed to exit")
            self.events.append(["outage"])
            return
        check(response == self.chain.points[stage].encode().hex(), "publication checkpoint")
        self.serial += 1
        self.stage = stage
        self.events.append(["commit", self.serial, stage])

    def read(self, start, expect, *, end=None, shift=0, wanted=None, saved=None,
             decoded=None, label="read", interleave=False):
        def word(index):
            return "-" if index is None else self.chain.points[index].encode().hex()

        finish = start if end is None else end
        w0 = (self.epoch+start//SECOND)*SECOND
        w1 = (self.epoch+finish//SECOND+shift)*SECOND
        cmd = f"Q {start} {w0} {finish} {w1} {word(wanted)} {word(saved)} {int(interleave)}"
        seq, stage = (self.serial, self.stage) if decoded is None else decoded
        fields = ("ACCEPT", *expect) if isinstance(expect, tuple) else (expect, "-", "-")
        expected = " ".join([fields[0], str(seq), self.height(stage), *fields[1:]])
        self.events.append([label, start, finish, shift, wanted, saved])
        replies = [ask(p, cmd) for p in self.peers]
        if interleave:
            check(replies == ["drained"]*3, f"missing read barrier: {replies}")
            self.events.append(["drained"])
            self.publish(5, 2)
            replies = [ask(p, "resume") for p in self.peers]
        check(replies == [expected]*3, f"{label} wanted {expected}, got {replies}")
        self.events.append(["reply", replies[0]])

    def finish(self):
        if self.source.poll() is None:
            close_process(self.source)
            self.events.append(["closed"])

def exercise(t, name):
    s = SECOND
    if name == "cycle":
        t.read(0, UNAVAILABLE, label="startup")
    t.publish(0, 1)
    if name == "cycle":
        t.read(0, OK)
        for stage, paths in enumerate((HALF, DENIED, REVOKED), 2):
            at = 5*(stage-1)
            t.publish(at, stage, inspect=True)
            t.read(at*s, paths, wanted=1, saved=stage-1, label="retained")
            t.read(at*s, DENIED if stage == 4 else paths, saved=stage, label="latest")
        t.publish(20, 4, outage=True, inspect=True)
        t.read(20*s, UNAVAILABLE, label="outage")
        expiry = t.chain.points[4].timestamp+1801-t.epoch
        t.read(expiry*s-1, UNAVAILABLE, label="before-expiry")
        t.read(expiry*s, STALE, label="after-expiry")
    elif name == "interleave":
        # All three readers have verified record 1 when the publisher advances.
        t.read(5*s, UNAVAILABLE, label="changed", interleave=True)
        t.read(5*s, HALF, wanted=1, saved=1, label="resumed")
    elif name == "queue":
        t.publish(5, 2)
        t.read(5*s, HALF, wanted=1, saved=1, label="queued")
        t.read(5*s, "FINALITY_REQUIRED", wanted=0)
        t.read(5*s, UNAVAILABLE, saved=0)
        t.read(5*s, HALF)
    elif name == "lease":
        t.read(5*s, OK, end=6*s, label="lease-limit")
        t.read(6*s, UNAVAILABLE, end=6*s+1, label="lease-elapsed")
        t.publish(7, 1)
        t.read(7*s, OK, label="fresh")
    elif name == "expiry":
        t.read(5*s, OK, end=6*s-1, label="header-limit")
        t.read(6*s-1, STALE, end=6*s, label="header-elapsed")
    elif name == "clock":
        t.read(0, BAD_TIME, shift=6)
        t.read(s, BAD_TIME)
    elif name == "eof":
        t.read(0, OK)
        t.finish()
        t.read(0, UNAVAILABLE, label="eof")
    elif name == "late":
        t.read(6*s+1, UNAVAILABLE, decoded=(0, 0), label="late")
        t.publish(7, 1)
        t.read(7*s, UNAVAILABLE, decoded=(0, 0), label="closed-admission")
    elif name.startswith("stop"):
        t.read(0, OK)
        t.publish(5, 2, inspect=True, stop=int(name[-1]))
        t.read(5*s, UNAVAILABLE, label="after-stop")
        t.read(6*s, UNAVAILABLE, label="after-stop")
    elif name.startswith("burst"):
        for _ in range(1, int(name[-1])):
            t.publish(0, 1)
        if name == "burst8":
            t.read(0, OK)
            t.read(6*s+1, UNAVAILABLE, label="same-probe")
        else:
            t.read(0, UNAVAILABLE, decoded=(0, 0), label="overrun")
    else:
        raise ValueError("unknown case")
    t.finish()


def run(exe):
    CumulativeCases.setUpClass()
    data = CumulativeCases.data
    slots = capacity()
    check(slots >= 2, "cannot test the two-record queue")
    skipped = [c for c in CASES if c.startswith("burst") and int(c[-1]) > slots]
    events, sources = {}, {}
    public = set()
    for order in ORDERS:
        sources[order] = {}
        for case in CASES:
            if case in skipped:
                continue
            with ExitStack() as children:
                t = Trial(children, data, order, exe, 1795 if case == "expiry" else 1200)
                check(t.public not in public, "publisher key repeated")
                public.add(t.public)
                sources[order][case] = t.public
                try:
                    exercise(t, case)
                except Exception as err:
                    raise RuntimeError(f"{order}/{case}, last actions {t.events[-3:]}") from err
            check(t.events == events.setdefault(case, t.events), "placement disagreement")
    counts = Counter(row[1].split()[0] for steps in events.values() for row in steps if row[0] == "reply")
    digest = lambda data: sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return dict(scope="Local pipes, synthetic clocks and contract states, one operator. NET-001-L NOT_RUN.",
                fifo_prefix=slots, skipped_for_capacity=skipped, public_keys=sources,
                fixture_sha256=digest(data), steps_sha256=digest(events), cases_per_order=len(events),
                decisions_per_reader_per_order=dict(counts), replies=len(ORDERS)*3*sum(counts.values()),
                publishers=len(public), events=events)


if __name__ == "__main__":
    check(len(sys.argv) == 3, "usage: pipe_compare.py NEW_BINARY NEW_REPORT")
    exe = Path(sys.argv[1]).resolve()
    check(not exe.exists(), "target already exists")
    build(exe)
    result = run(exe)
    with Path(sys.argv[2]).open("x") as f:
        f.write(json.dumps(result, indent=2, sort_keys=True)+"\n")
    print(json.dumps({k: v for k, v in result.items() if k not in ("events", "public_keys")}, sort_keys=True))
