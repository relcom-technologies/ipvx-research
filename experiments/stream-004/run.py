"""Scheduled STREAM-004 measurements on private Ethernet."""
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import select
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-002")]
from schedule import BATCH, CASES, NODES, TOTAL, steps, expected
from drive import Circuit, Control, cleanup, drop, store, supervise, write
from layout import assigned, checksum_for, configuration
from policy import PUBLIC, Gate, issue, rights
from topology import check, state
from capture_reader import document


def play(args, lab, ports, log, stack):
    source, active, hold, mode = args
    checksum = checksum_for(TOTAL)
    lanes = lab.prepare(TOTAL, checksum)
    contexts = tuple(l["context"] for l in lanes)
    origin = lab.start//1000

    def now():
        return time.monotonic_ns()//1000-origin

    base = state().packet.checkpoint.encode()
    initial = issue(source, contexts, "base")
    guard = Gate(source, contexts, base, PUBLIC)
    check(guard.install(initial) == "base" and all(rights(source, "base")), "opening state")
    log["initial"] = initial.hex()
    tasks = {}
    for n in NODES:
        cfg, fds = configuration(n, source, lanes, ports, TOTAL, checksum, origin)
        cfg.update(Profile="STREAM-004", Base=base.hex(), Pair=[c.hex() for c in contexts],
                   Public=PUBLIC.hex(), Initial=initial.hex())
        cmd = ([sys.executable, "-I", "-B", str(HERE/"peer.py")] if n == 2
               else ["/opt/stream/worker"])
        worker = subprocess.Popen(cmd, pass_fds=fds, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  env={"GOMAXPROCS": "1", "GOMEMLIMIT": "16MiB"})
        stack.callback(cleanup, worker)
        tasks[n] = worker
        write(worker, cfg)
    for fd in ports.values():
        os.close(fd)
    for n, worker in tasks.items():
        check(select.select([worker.stdout], [], [], 5)[0] and
              worker.stdout.readline(32) == b"READY\n", f"worker {n} startup")

    deadline = min(lab.renew(0), lab.renew(1))+4_500_000
    check(now() < deadline-4_000_000, "late grant")
    log.update(deadline=deadline, calls=[])
    updated = set()
    for n, step in steps(*args):
        op = step["Op"]
        cmd = dict(step)
        if op == "start":
            cmd["Until"] = deadline
        if op == "install":
            log["issued_us"] = now()
            revision = issue(source, contexts, mode)
            check(guard.install(revision) == mode and guard.allowed == all(rights(source, mode)),
                  "projection mismatch")
            log.update(ready_us=now(), revision=revision.hex())
            cmd["Raw"] = revision.hex()
        worker = tasks[n]
        before = now()
        check(before < deadline, "expired before step")
        write(worker, cmd)
        check(select.select([worker.stdout], [], [], 2)[0], f"worker {n} timeout at {step}")
        raw = worker.stdout.readline(512)
        after = now()
        check(raw.endswith(b"\n"), f"worker {n} stopped at {step}")
        answer = document(raw)
        log["calls"].append([n, step, before, answer, after])
        check(answer["status"] == expected(step, mode, n in updated),
              f"worker {n} at {step} unexpected reply {answer}")
        if op in ("update", "install"):
            updated.add(n)
        check(answer["revision"] == 1+(n in updated) and before <= answer["us"] <= after < deadline,
              "revision or clock")
        if op in ("probe", "release") or (op == "send" and mode != "keep" and updated):
            check(after-log["issued_us"] <= 500000, "withdrawal bound")
    for n, worker in tasks.items():
        check(worker.wait(timeout=2) == 0 and not worker.stdout.read(1), f"worker {n} shutdown")
    obj = Path("received.bin").read_bytes()
    size = TOTAL if mode == "keep" else (2 if hold == "data" else 3)*BATCH
    check(obj == bytes(i % 251 for i in range(size)), "reopened file")
    log.update(size=size, reopened=sha256(obj).hexdigest(), done_us=now())


def drive(args, fds):
    drop()
    source, active, hold, mode = args
    check(len(fds) == 236, "lab descriptors")
    log = dict(schema="STREAM-004/run/1", source=source, active=active, hold=hold, mode=mode)
    with ExitStack() as stack:
        lab = Control(source, Circuit(fds[:208], stack), stack)
        try:
            ports = dict(zip(assigned(source), fds[208:], strict=True))
            play(args, lab, ports, log, stack)
            log["complete"] = True
        finally:
            store("control.json", lab.report)
            store("run.json", log)


if __name__ == "__main__":
    check(len(sys.argv) in (5, 241), "arguments")
    args = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
    check(args in CASES, "not a planned case")
    if len(sys.argv) == 5:
        supervise(args[0], TOTAL, withdrawal=args)
    else:
        drive(args, list(map(int, sys.argv[5:])))
