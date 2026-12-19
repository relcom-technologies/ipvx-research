"""Exercise the admission and Ethernet send boundaries without opening sockets."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-006")]
from gate import Gate
from relay_fixture import B, RelayFixture
from recover import PORT, T, Trial, equal, interrupt, load, need

CASES = ("install-before", "install-after", "conflict-before", "conflict-after",
         "same-head", "missing", "expired")


class Check:
    """Count application effects separately from replies on the local pipe."""

    def __init__(self, trial, fixture):
        self.trial = trial
        self.f = fixture
        self.source = trial.reopen()
        self.rows = []
        self.admissions = self.sends = 0
        self.gate = Gate(self.source, fixture.relay, self.admit)
        sink = fixture.relay.ports[B]
        self.write = sink.send
        sink.send = self.transmit

    def excluded(self):
        # Contend from a separate file description in the same process.
        try:
            self.trial.reopen().enqueue(self.f.relay.clock()["now"], self.trial.cert)
        except BlockingIOError:
            return
        raise ValueError("append entered the active observation")

    def admit(self, raw):
        self.excluded()
        self.admissions += 1
        return self.f.admit(raw)

    def transmit(self, raw):
        self.excluded()
        self.sends += 1
        return self.write(raw)

    def effects(self):
        return self.admissions, self.sends, len(self.f.sent), sum(map(len, self.f.sent))

    def empty(self):
        need(not self.gate.tickets and not self.f.relay.queue, "undiscarded ticket")

    def prepare(self, send):
        raw = self.f.ingress()
        before = self.effects()
        code, key = self.gate.receive(send, raw)
        equal(code, "QUEUED")
        equal(self.effects(), (before[0]+1, *before[1:]))
        return raw, key

    def positive(self, send):
        raw, key = self.prepare(send)
        count = self.sends
        equal(self.gate.transmit(send, key), "SENT")
        equal((self.sends, len(self.f.sent)), (count+1, count+1))
        sent = self.f.sent[-1]
        need(self.f.check(raw, sent), "failed destination check")
        self.empty()
        self.rows.append(dict(action="forward", ingress=len(raw), egress=len(sent), delivered=True))

    def refuse(self, send, code, phase, key=None, raw=None):
        before = self.effects()
        if key is not None:
            equal(self.gate.transmit(send, key), code)
            self.empty()
        if code != "STALE":
            raw = self.f.ingress() if raw is None else raw
            equal(self.gate.receive(send, raw), (code, None))
        self.empty()
        equal(self.effects(), before)
        self.rows.append(dict(action="block", phase=phase, egress=0,
                              ticket=key is not None, ingress=code != "STALE", code=code))

    def fail(self, send, name, key=None):
        action, stage = name.split("-")
        now, proof, state = self.trial.jobs[action]
        self.f.set_time(now)
        self.source.enqueue(now, proof, state)
        status = interrupt(self.source, send, now, stage)
        equal(status, 73 if stage == "before" else 74)
        self.rows.append(dict(action="exit", status=status))
        self.key = key

    def recover(self, install):
        trial = self.trial
        with trial.open() as send:
            self.refuse(send, "WAIT_SYNC", "unacknowledged", self.key)
            ack = trial.reopen().deliver(send, self.f.relay.clock()["now"])
            equal(ack["decision"], "ACTIVE" if install else "CONFLICT")
            self.rows.append(dict(action="retry", decision=ack["decision"]))
            if install:
                self.positive(send)
            else:
                self.refuse(send, "REJECT", "reconciled", self.key)
        if not install:
            with trial.open() as send:
                self.refuse(send, "REJECT", "reopened", self.key)

    def control(self, send, name, key):
        trial, source = self.trial, self.source
        if name == "same-head":
            self.f.set_time(T+2)
            source.enqueue(T+2, proof=trial.cert)
            equal(source.deliver(send, T+2)["decision"], "ACTIVE")
            equal(source.probe(send, T+2), trial.active)
            self.refuse(send, "STALE", name, key)
            self.positive(send)
        elif name == "missing":
            source.path.rename(trial.origin/"removed")
            self.refuse(send, "WAIT_SYNC", name, key)
            need(not source.path.exists(), "recreated missing source")
        else:
            equal(name, "expired")
            # Produce a valid, unprocessed input before the route also ages out.
            raw = self.f.ingress()
            self.f.set_time(T+1801)
            self.refuse(send, "REJECT", name, key, raw)

    def run(self, name):
        trial = self.trial
        with trial.open() as send:
            if name.startswith("install-"):
                trial.prepare(self.source, send, "install")
                self.fail(send, name)
            else:
                trial.prepare(self.source, send, "conflict")
                if name.startswith("conflict-"):
                    self.positive(send)
                _, key = self.prepare(send)
                if name.startswith("conflict-"):
                    self.fail(send, name, key)
                else:
                    self.control(send, name, key)
        if name.startswith(("install-", "conflict-")):
            self.recover(name.startswith("install-"))
        self.empty()
        return dict(case=name, observations=self.rows, checked_admissions=self.admissions,
                    checked_sends=self.sends, sent_bytes=sum(map(len, self.f.sent)))


def exercise(out):
    rows = load(PORT/"cases.json")["cases"][30:40]
    equal([rows[k]["id"] for k in (1, 5)], [32, 36])
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        target = root/"portlab"
        subprocess.run(["go", "test", "-c", "-trimpath", "-buildvcs=false", "-tags", "portlab",
                        "-o", target, "."], cwd=HERE.parent/"name-001", timeout=120, check=True,
                       env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0"))
        for worker, program in (
                ("python", [sys.executable, "-I", "-B", HERE.parent/"bootstrap-006"/"recovery_worker.py"]),
                ("go", [target, "-test.run=^TestRecoveryWorker$"])):
            results = []
            for name in CASES:
                print(worker, name, flush=True)
                trial = Trial(root/(worker+"-"+name), program, rows)
                with RelayFixture(trial.home/"relay", trial.row) as fixture:
                    results.append(Check(trial, fixture).run(name))
            raw = (json.dumps(results, indent=2, sort_keys=True)+"\n").encode()
            (out/(worker+".json")).write_bytes(raw)
            print(worker, "verified", len(results), flush=True)
        equal((out/"python.json").read_bytes(), (out/"go.json").read_bytes())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: exercise_relay.py NEW_DIRECTORY")
    exercise(Path(sys.argv[1]))
