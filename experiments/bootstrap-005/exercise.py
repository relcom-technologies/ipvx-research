"""Run disposable local workers against INTEROP-004 without network services."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PORT = HERE.parent/"interop-004"
sys.path.insert(0, str(PORT))
from check_port import DIGEST, ANSWERS, grade, load
from kit import encode, unique

TIMEOUT = 15


def need(ok, message):
    if not ok:
        raise ValueError(message)


def event(delta, proof="", successor=""):
    return dict(now=2000000009+delta, proof=proof, successor=successor,
                trusted=True, restart=False)


def expect(code, head=""):
    return dict(code=code, head=head)


class Worker:
    def __init__(self, process):
        self.p = process

    def exchange(self, obs=None, *, stop="", expected=None):
        op = "commission" if obs is None else "observe"
        payload = encode(dict(op=op, stop=stop, event=obs or {}))
        need(len(payload) <= 4096, "oversized event")
        self.p.stdin.write(payload)
        self.p.stdin.flush()
        if stop:
            rc = self.p.wait(timeout=TIMEOUT)
            need(rc == {"before": 73, "after": 74}[stop], f"unexpected exit {rc}")
            need(not self.p.stdout.read(4096), "reply before simulated crash")
            return rc
        with selectors.DefaultSelector() as selector:
            selector.register(self.p.stdout, selectors.EVENT_READ)
            need(selector.select(TIMEOUT), "missing reply")
        response = self.p.stdout.readline(1025)
        need(response.endswith(b"\n") and len(response) <= 1024, "incomplete reply")
        row = json.loads(response, object_pairs_hook=unique)
        if expected is not None:
            need(row == expected, f"expected {expected}, received {row}")
        return row

    def kill(self):
        need(self.p.poll() is None, "lost the active worker")
        self.p.kill()
        need(self.p.wait(timeout=TIMEOUT) == -signal.SIGKILL, "unexpected restart status")
        need(not self.p.stdout.read(4096), "unread worker output")


@contextmanager
def worker(command, directory):
    p = subprocess.Popen(command, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         env=dict(os.environ, IPVX_PORT_HOME=str(directory)))
    try:
        yield Worker(p)
        p.stdin.close()
        if p.returncode is None:
            need(p.wait(timeout=TIMEOUT) == 0, "worker failure")
            need(p.stdout.read(4096) in (b"", b"PASS\n"), "extra worker output")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=TIMEOUT)
        p.stdin.close()
        p.stdout.close()


def seed(directory, row):
    directory.mkdir(mode=0o700)
    (directory/"seed.json").write_bytes(encode({k: v for k, v in row.items() if k != "events"}))
    return expect("INITIAL", row["policy"][88:152])


def history(command, directory, row, answers):
    initial = seed(directory, row)
    events = row["events"]
    ends = [i for i, e in enumerate(events) if e["restart"]]+[len(events)]
    steps = []
    for index, end in enumerate(ends):
        with worker(command, directory) as child:
            if index == 0:
                child.exchange(expected=initial)
            while len(steps) < end:
                i = len(steps)
                steps.append(child.exchange(events[i], expected=answers["steps"][i]))
            if end < len(events):
                child.kill()
    need(len(steps) == len(events), "incomplete history")
    return dict(id=row["id"], steps=steps)


def interrupt(command, root, row, conflict, failed):
    proof = row["events"][1]["proof"]
    state = row["events"][0]["successor"]
    active = expect("ACTIVE", proof[568:632])
    pending = expect("WAIT_STATE")
    rejected = expect("REJECT")
    saved = [(event(0, proof), pending)]
    installed = saved+[(event(1, successor=state), active)]
    records = []
    for name, setup, operation, when, before, after in (
            ("target", [], event(0, proof), 0, expect("WAIT_CERTIFICATE"), pending),
            ("install", saved, event(1, successor=state), 1, pending, active),
            ("conflict", installed, event(2, conflict), 2, active, rejected),
            ("clock", saved, event(5, failed), 4, pending, rejected)):
        for phase, answer in (("before", before), ("after", after)):
            directory = root/(name+"-"+phase)
            initial = seed(directory, row)
            print("interrupt", name, phase, flush=True)
            with worker(command, directory) as child:
                child.exchange(expected=initial)
                for obs, target in setup:
                    child.exchange(obs, expected=target)
                status = child.exchange(operation, stop=phase)
            with worker(command, directory) as child:
                result = child.exchange(event(when), expected=answer)
            records.append(dict(action=name, interrupted=phase, status=status, reopened=result))
    return records

def controls(command, root, row, journal):
    records = {}
    storage = expect("STORAGE")
    for test in ("missing", "empty", "wrong-slot", "recommission", "busy"):
        directory = root/test
        initial = seed(directory, row)
        path = directory/journal
        print("control", test, flush=True)
        with worker(command, directory) as child:
            child.exchange(expected=initial)
            if test == "busy":
                with worker(command, directory) as second:
                    records[test] = second.exchange(event(-1), expected=storage)
                child.exchange(event(-1), expected=initial)
                continue
        need(path.exists(), "missing journal before control")
        if test == "missing":
            path.rename(directory/"saved")
        elif test == "empty":
            path.write_bytes(b"")
        elif test == "wrong-slot":
            cfg = directory/"seed.json"
            cfg.write_bytes(encode(dict(load(cfg), slot=2)))
        with worker(command, directory) as child:
            obs = None if test == "recommission" else event(-1)
            records[test] = child.exchange(obs, expected=storage)
        if test == "missing":
            need(not path.exists(), "missing journal recreated")
    return records


def exercise(out):
    data = load(PORT/"cases.json")
    oracle = load(PORT/"oracle.json")
    need(sha256(encode(data)).hexdigest() == DIGEST and sha256(encode(oracle)).hexdigest() == ANSWERS,
         "unexpected inputs")
    need(grade(oracle)["matched"] == 40, "invalid comparator")
    cases = data["cases"]
    restarts = sum(e["restart"] for row in cases for e in row["events"])
    need(restarts == 92, "restart count")
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        base = Path(work).resolve()
        target = base/"portlab"
        subprocess.run(["go", "test", "-c", "-trimpath", "-buildvcs=false", "-tags", "portlab",
                        "-o", target, "."], cwd=HERE.parent/"name-001", timeout=120, check=True,
                       env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0"))
        for name, command, journal in (
                ("python", [sys.executable, "-I", "-B", HERE/"port_worker.py"], "state.db"),
                ("go", [target, "-test.run=^TestPortWorker$"], "state.bin")):
            root = base/name
            root.mkdir()
            rows = []
            for row, expected in zip(cases, oracle["answers"], strict=True):
                print(name, "history", row["id"], flush=True)
                rows.append(history(command, root/str(row["id"]), row, expected))
            response = dict(request_sha256=DIGEST, answers=rows)
            need(grade(response)["matched"] == 40, "answer mismatch")
            raw = encode(response)
            (out/(name+"-answer.json")).write_bytes(raw)
            checks = interrupt(command, root, cases[1], cases[5]["events"][1]["proof"],
                               cases[3]["events"][1]["proof"])
            refused = controls(command, root, cases[0], journal)
            result = dict(worker=name, histories=len(rows), observations=sum(len(r["steps"]) for r in rows),
                          sigkill_restarts=restarts, answer_sha256=sha256(raw).hexdigest(),
                          interruptions=checks, controls=refused, independent_operators=False,
                          power_loss_tested=False)
            (out/(name+".json")).write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
            print(name, "verified", result["answer_sha256"], flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: exercise.py NEW_DIRECTORY")
    exercise(Path(sys.argv[1]))
