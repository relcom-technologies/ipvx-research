"""Exercise BOOTSTRAP-006 across real local process exits. No network access."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
from time import monotonic

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-005")]
from exercise import PORT, TIMEOUT, encode, grade, load, need, seed, unique, worker
from outbox import Source, advance, command, response

T = 2000000009
WAIT = response("WAIT_SYNC")
DENY = response("REJECT")
PENDING = response("WAIT_STATE")
NACK = response("NACK")


def equal(got, expected):
    need(got == expected, f"{got} != {expected}")
    return got


class Interrupted(Exception):
    pass


@contextmanager
def channel(program, directory):
    with worker(program, directory) as child:
        p = child.p

        usable = True

        def exchange(request):
            payload = encode(request)
            need(len(payload) <= 8192, "large request")
            p.stdin.write(payload)
            p.stdin.flush()
            if request["stop"]:
                expected = {"before": 73, "after": 74}[request["stop"]]
                equal(p.wait(timeout=TIMEOUT), expected)
                equal(p.stdout.read(4096), b"")
                raise Interrupted(expected)
            raw = bytearray()
            deadline = monotonic()+TIMEOUT
            with selectors.DefaultSelector() as selector:
                selector.register(p.stdout, selectors.EVENT_READ)
                while b"\n" not in raw:
                    remaining = deadline-monotonic()
                    need(remaining > 0 and selector.select(remaining), "missing reply")
                    part = os.read(p.stdout.fileno(), 1025-len(raw))
                    need(part and len(raw)+len(part) <= 1024, "incomplete reply")
                    raw.extend(part)
            need(raw.endswith(b"\n") and raw.count(b"\n") == 1, "extra reply")
            return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)

        def send(request):
            nonlocal usable
            need(usable, "discarded channel")
            # There is no request identifier on this private synchronous
            # pipe. A late reply must never be read by the next probe.
            usable = False
            try:
                reply = exchange(request)
                usable = True
                return reply
            finally:
                if not usable and p.poll() is None:
                    p.kill()
                    p.wait(timeout=TIMEOUT)

        yield send


def interrupt(source, send, checked, stage):
    try:
        source.deliver(send, checked, stop=stage)
    except Interrupted as error:
        return error.args[0]
    raise ValueError("unexpected live receiver")


class Trial:
    def __init__(self, path, program, cases):
        self.home, self.program = path, program
        path.mkdir()
        self.row = cases[1]
        self.device = path/"device"
        self.origin = path/"source"
        self.origin.mkdir()
        initial = seed(self.device, self.row)
        self.cert = self.row["events"][1]["proof"]
        self.state = self.row["events"][0]["successor"]
        self.fork = cases[5]["events"][1]["proof"]
        self.invalid = cases[3]["events"][1]["proof"]
        self.active = response("ACTIVE", self.cert[568:632])
        self.jobs = dict(target=(T, self.cert, ""), install=(T+1, "", self.state),
                         conflict=(T+2, self.fork, ""), clock=(T+5, self.invalid, ""))
        self.codes = dict(target="WAIT_STATE", install="ACTIVE", conflict="CONFLICT", clock="REJECT")
        with self.open() as send:
            source = self.reopen()
            source.commission(send)
            equal(source.probe(send, T-1), response(initial["code"], initial["head"]))

    def open(self):
        return channel(self.program, self.device)

    def reopen(self):
        return Source(self.origin, self.row)

    def prepare(self, source, send, action):
        prior = {"target": (), "install": ("target",), "clock": ("target",),
                 "conflict": ("target", "install")}
        for name in prior[action]:
            when, proof, state = self.jobs[name]
            source.enqueue(when, proof, state)
            equal(source.deliver(send, when)["decision"], self.codes[name])
            equal(source.probe(send, when), PENDING if name == "target" else self.active)

    def crash(self, action, stage):
        when, proof, state = self.jobs[action]
        with self.open() as send:
            source = self.reopen()
            self.prepare(source, send, action)
            seq, tail = source.enqueue(when, proof, state)
            status = interrupt(source, send, when, stage)
        lost = []

        def discard(request):
            lost.append(send(request))
            raise Interrupted()

        with self.open() as send:
            source = self.reopen()
            blocked = equal(source.probe(send, when), WAIT)
            if stage == "before":
                equal(send(command("probe", seq, tail, when)), WAIT)
            try:
                source.deliver(discard, when)
            except Interrupted:
                pass
            equal(len(lost), 1)
            equal(source.probe(send, when), WAIT)
        with self.open() as send:
            source = self.reopen()
            ack = source.deliver(send, when)
            equal(ack, lost[0])
            equal(ack, response("ACK", "", seq, tail, self.codes[action]))
            if action == "clock":
                equal(source.probe(send, when-1), DENY)
                equal(send(command("probe", seq, tail, when-1)), DENY)
            allowed = dict(target=PENDING, install=self.active, conflict=DENY, clock=PENDING)
            actual = equal(source.probe(send, when), allowed[action])
            # Check the receiver too. A separate source refusal could mask a stale port.
            equal(send(command("probe", seq, tail, when)), actual)
        with self.open() as send:
            equal(self.reopen().probe(send, when), actual)
            equal(send(command("probe", seq, tail, when)), actual)
        return dict(slot=self.row["slot"], action=action, stage=stage, exit=status,
                    blocked=blocked, dropped=lost[0], saved=ack, probe=actual)

    def deadline(self, stage):
        source = self.reopen()
        with self.open() as send:
            self.prepare(source, send, "install")
            source.enqueue(T+120, successor=self.state)
            interrupt(source, send, T+120, stage)
        with self.open() as send:
            source = self.reopen()
            equal(source.probe(send, T+121), WAIT)
            ack = source.deliver(send, T+121)
            expected = response("EXPIRED") if stage == "before" else self.active
            equal(ack["decision"], expected["code"])
            actual = equal(source.probe(send, T+121), expected)
            if stage == "after":
                equal(source.probe(send, T+1801), DENY)
            return dict(stage=stage, ack=ack, probe=actual)

    def source_loss(self, stage):
        source = self.reopen()
        with self.open() as send:
            self.prepare(source, send, "conflict")
            if stage == "receipt":
                source.enqueue(*self.jobs["conflict"])
            child = [sys.executable, "-I", "-B", HERE/"source_exit.py", self.home, stage]
            with subprocess.Popen(child, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
                try:
                    if stage == "queued":
                        p.stdin.write(encode(dict(proof=self.fork, now=T+2)))
                    else:
                        with selectors.DefaultSelector() as selector:
                            selector.register(p.stdout, selectors.EVENT_READ)
                            need(selector.select(TIMEOUT), "source delivery timeout")
                        request = json.loads(p.stdout.readline(8193), object_pairs_hook=unique)
                        reply = send(request)
                        equal(reply["decision"], "CONFLICT")
                        p.stdin.write(encode(reply))
                    p.stdin.flush()
                    status = equal(p.wait(timeout=TIMEOUT), 75 if stage == "queued" else 76)
                    equal(p.stdout.read(4096), b"")
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.wait(timeout=TIMEOUT)
        with self.open() as send:
            source = self.reopen()
            equal(source.probe(send, T+3), WAIT)
            ack = source.deliver(send, T+3)
            equal(ack["decision"], "CONFLICT")
            actual = equal(source.probe(send, T+3), DENY)
            equal(send(command("probe", ack["seq"], ack["tail"], T+3)), DENY)
            return dict(stage=stage, exit=status, ack=ack, probe=actual)

    def partition(self):
        source = self.reopen()
        with self.open() as send:
            targets = [source.enqueue(*self.jobs[k]) for k in ("target", "install", "conflict")]
            equal(source.probe(send, T+3), WAIT)
            req = command("apply", 1, source.initial, T, self.cert, checked=T+3)
            for change in (dict(seq=2), dict(tail=targets[0][1]), dict(trusted=False),
                           dict(now=T+4), dict(seq=33), dict(tail="00"), dict(extra=True)):
                equal(send(dict(req, **change)), NACK)
            equal(send(command("probe", 0, source.initial, T-1)), response("INITIAL", source.first))
            # The receiver has no idea a queue exists until shown its latest pair.
            equal(send(command("probe", *targets[-1], T+3)), WAIT)

            def corrupt(request):
                return dict(send(request), tail=targets[-1][1])

            try:
                source.deliver(corrupt, T+3)
            except ValueError as exc:
                equal(str(exc), "receipt mismatch")
            else:
                raise ValueError("wrong receipt retired an entry")
            equal(source.probe(send, T+3), WAIT)
            a = source.deliver(send, T+3)
            equal(a["decision"], "WAIT_STATE")
            equal(send(dict(req, proof=self.fork)), NACK)
            equal(source.probe(send, T+3), WAIT)
            b = source.deliver(send, T+3)
            equal(b["decision"], "ACTIVE")
            equal(source.probe(send, T+3), WAIT)
            equal(send(command("probe", *targets[-1], T+3)), WAIT)
            c = source.deliver(send, T+3)
            equal(c["decision"], "CONFLICT")
            equal(source.probe(send, T+3), DENY)
            equal(send(command("probe", *targets[-1], T+3)), DENY)
            source.enqueue(T+4, self.cert)
            equal(source.deliver(send, T+4)["decision"], "REJECT")
            equal(source.probe(send, T+4), DENY)
            return [a, b, c]

    def offline(self):
        source = self.reopen()
        with self.open() as send:
            self.prepare(source, send, "conflict")
            equal(source.probe(send, T+2, trusted=False), DENY)
            equal(source.probe(send, T+10), self.active)
            equal(source.probe(lambda _: self.active, T+3), DENY)
            _, tail = self.reopen().enqueue(T+11, self.cert)
            ack = source.deliver(send, T+11)
            equal(source.probe(send, T+20), self.active)
            # Later trusted time changes no receipt. The previous prefix
            # is reproduced using only public commissioning inputs.
            previous = source.initial
            for i, name in enumerate(("target", "install"), 1):
                previous = advance(previous, i, *self.jobs[name])
            equal(send(command("apply", 3, previous, T+11, self.cert)), ack)
            equal(send(command("probe", 3, tail, T+11)), DENY)
            source.path.rename(self.origin/"unavailable")
            equal(source.probe(send, T+20), WAIT)
            need(not source.path.exists(), "missing queue recreated")
            return ack


def exercise(out):
    data = load(PORT/"cases.json")
    equal(grade(load(PORT/"oracle.json"))["matched"], 40)
    cases = data["cases"]
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        base = Path(work).resolve()
        target = base/"portlab"
        subprocess.run(["go", "test", "-c", "-trimpath", "-buildvcs=false", "-tags", "portlab",
                        "-o", target, "."], cwd=HERE.parent/"name-001", timeout=120, check=True,
                       env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0"))
        for name, program in (
                ("python", [sys.executable, "-I", "-B", HERE/"recovery_worker.py"]),
                ("go", [target, "-test.run=^TestRecoveryWorker$"])):
            root = base/name
            root.mkdir()
            rows = []
            for slot in range(1, 5):
                for action in ("target", "install", "conflict", "clock"):
                    for stage in ("before", "after"):
                        label = f"{slot}-{action}-{stage}"
                        print(name, label, flush=True)
                        trial = Trial(root/label, program, cases[10*(slot-1):10*slot])
                        rows.append(trial.crash(action, stage))
            results = {"receivers": rows}
            for test, args in (("source_loss", ["queued", "receipt"]), ("deadline", ["before", "after"]),
                               ("partition", []), ("offline", [])):
                results[test] = []
                for i, arg in enumerate(args or [None]):
                    print(name, test, i+1, flush=True)
                    trial = Trial(root/f"{test}-{i}", program, cases[:10])
                    method = getattr(trial, test)
                    results[test].append(method() if arg is None else method(arg))
            raw = (json.dumps(results, indent=2, sort_keys=True)+"\n").encode()
            (out/(name+".json")).write_bytes(raw)
            print(name, "verified", len(rows), flush=True)
        equal((out/"python.json").read_bytes(), (out/"go.json").read_bytes())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: recover.py NEW_DIRECTORY")
    exercise(Path(sys.argv[1]))
