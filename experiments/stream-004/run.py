"""Scheduled STREAM-004 and STREAM-005 measurements on private Ethernet."""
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


def play(args, lab, ports, log, stack, repair=None):
    source, active, hold, mode = args[:4]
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
        cfg.update(Profile="STREAM-005" if repair else "STREAM-004",
                   Base=base.hex(), Pair=[c.hex() for c in contexts],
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
    for n, step in (repair.steps if repair else steps)(*args):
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
        if op == "collect":
            # The holding relay must decide without another command.
            check(select.select([worker.stdout], [], [], 1)[0] and
                  worker.stdout.readline(32) == b"SETTLED\n", "no autonomous decision")
            log["settled_us"] = now()
        before = now()
        check(before < deadline, "expired before step")
        write(worker, cmd)
        check(select.select([worker.stdout], [], [], 2)[0], f"worker {n} timeout at {step}")
        raw = worker.stdout.readline(512)
        after = now()
        check(raw.endswith(b"\n"), f"worker {n} stopped at {step}")
        answer = document(raw)
        log["calls"].append([n, step, before, answer, after])
        status = repair.expected(args, n, step, n in updated) if repair else expected(step, mode, n in updated)
        check(answer["status"] == status,
              f"worker {n} at {step} unexpected reply {answer}")
        if op in ("update", "install", "back", "omit") or (op == "collect" and status != "expired"):
            updated.add(n)
        check(answer["revision"] == 1+(n in updated) and before <= answer["us"] <= after < deadline,
              "revision or clock")
        if op in ("probe", "release", "collect") or (op == "send" and mode != "keep" and updated):
            check(after-log["issued_us"] <= 500000, "withdrawal bound")
    for n, worker in tasks.items():
        check(worker.wait(timeout=2) == 0 and not worker.stdout.read(1), f"worker {n} shutdown")
    obj = Path("received.bin").read_bytes()
    size = TOTAL if mode == "keep" and args[4:] != ("both",) else (2 if hold == "data" else 3)*BATCH
    check(obj == bytes(i % 251 for i in range(size)), "reopened file")
    log.update(size=size, reopened=sha256(obj).hexdigest(), done_us=now())


def drive(args, fds, repair=None):
    drop()
    source, active, hold, mode = args[:4]
    check(len(fds) == 236, "lab descriptors")
    log = dict(schema="STREAM-004/run/1", source=source, active=active, hold=hold, mode=mode)
    if repair:
        log.update(schema="STREAM-005/run/1", loss=args[4])
    with ExitStack() as stack:
        lab = Control(source, Circuit(fds[:208], stack), stack)
        try:
            ports = dict(zip(assigned(source), fds[208:], strict=True))
            play(args, lab, ports, log, stack, repair)
            log["complete"] = True
        finally:
            store("control.json", lab.report)
            store("run.json", log)


if __name__ == "__main__":
    check(len(sys.argv) in (5, 6, 241, 242), "arguments")
    args = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
    repair = None
    if len(sys.argv) in (6, 242):
        sys.path.insert(0, str(HERE.parent/"stream-005"))
        import sequence as repair
        args += (sys.argv[5],)
    check(args in (repair.CASES if repair else CASES), "not a planned case")
    if len(sys.argv) == len(args)+1:
        supervise(args[0], TOTAL, withdrawal=args)
    else:
        drive(args, list(map(int, sys.argv[len(args)+1:])), repair)
