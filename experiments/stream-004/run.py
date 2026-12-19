"""Scheduled STREAM-004, STREAM-005 and opt-in STREAM-010 on private Ethernet."""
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


def play(args, lab, ports, log, stack, repair=None, *, native=None):
    source, active, hold, mode = args[:4]
    if native:
        lanes, total, checksum = native.prepare(lab)
    else:
        total, checksum = TOTAL, checksum_for(TOTAL)
        lanes = lab.prepare(total, checksum)
    contexts = tuple(l["context"] for l in lanes)
    origin = lab.start//1000

    def now():
        return time.monotonic_ns()//1000-origin

    base = state().packet.checkpoint.encode()
    if native:
        initial = lab.initial
    else:
        initial = issue(source, contexts, "base")
        guard = Gate(source, contexts, base, PUBLIC)
        check(guard.install(initial) == "base" and all(rights(source, "base")), "opening state")
    log["initial"] = initial.hex()
    tasks = {}
    for n in NODES:
        cfg, fds = configuration(n, source, lanes, ports, total, checksum, origin)
        cfg.update(Profile="STREAM-005" if repair else "STREAM-004",
                   Base=base.hex(), Pair=[c.hex() for c in contexts],
                   Public=PUBLIC.hex(), Initial=initial.hex())
        if native:
            native.configure(cfg)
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

    if native:
        old = native.grants(lab, 1)
        deadline = min(old)
    else:
        deadline = min(lab.renew(0), lab.renew(1))+4_500_000
    check(now() < deadline-4_000_000, "late grant")
    log.update(deadline=deadline, calls=[])
    updated = set()
    schedule = native.matrix if native else repair
    for n, step in (schedule.steps if schedule else steps)(*args):
        op = step["Op"]
        cmd = dict(step)
        if op == "start":
            cmd["Until"] = deadline
        if op == "regrant":
            cmd["Until"] = log["new_deadline"]
        if op == "install":
            log["issued_us"] = now()
            revision = issue(source, contexts, mode)
            if native:
                native.install(lab, revision, mode, old)
            else:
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
        if repair:
            status = repair.expected(args, n, step, n in updated)
        else:
            status = (native.matrix.expected if native else expected)(step, mode, n in updated)
        check(answer["status"] == status,
              f"worker {n} at {step} unexpected reply {answer}")
        if op in ("update", "install", "back", "omit") or (op == "collect" and status != "expired"):
            updated.add(n)
        check(answer["revision"] == 1+(n in updated) and before <= answer["us"] <= after < deadline,
              "revision or clock")
        if op == "stale" and n == NODES[-1]:
            native.decide(lab, mode, log, now)
        if op in ("stale", "regrant", "probe", "release", "collect") or (
                op == "send" and mode != "keep" and updated):
            check(after-log["issued_us"] <= 500000, "withdrawal bound")
    for n, worker in tasks.items():
        check(worker.wait(timeout=2) == 0 and not worker.stdout.read(1), f"worker {n} shutdown")
    obj = Path("received.bin").read_bytes()
    size = TOTAL if mode == "keep" and args[4:] != ("both",) else (2 if hold == "data" else 3)*BATCH
    expected_file = native.prefix(size) if native else bytes(i % 251 for i in range(size))
    check(obj == expected_file, "reopened file")
    log.update(size=size, reopened=sha256(obj).hexdigest(), done_us=now())


def drive(args, fds, repair=None, *, native=None):
    drop()
    source, active, hold, mode = args[:4]
    check(len(fds) == 236, "lab descriptors")
    log = dict(schema="STREAM-004/run/1", source=source, active=active, hold=hold, mode=mode)
    if repair:
        log.update(schema="STREAM-005/run/1", loss=args[4])
    if native:
        check(not repair and args in native.matrix.CASES, "IXO3 policy case")
        log["schema"] = "STREAM-010/run/1"
    with ExitStack() as stack:
        controller = native.EthernetControl if native else Control
        lab = controller(source, Circuit(fds[:208], stack), stack)
        try:
            ports = dict(zip(assigned(source), fds[208:], strict=True))
            play(args, lab, ports, log, stack, repair, native=native)
            log["complete"] = True
        finally:
            store("control.json", lab.report)
            store("run.json", log)


def main(argv):
    native = repair = None
    if argv[-1:] == ["--ixo3"]:
        argv = argv[:-1]
        check(len(argv) in (4, 240), "IXO3 arguments")
        sys.path.insert(0, str(HERE.parent/"stream-010"))
        import controller as native
    check(len(argv) in (4, 5, 240, 241), "arguments")
    args = int(argv[0]), int(argv[1]), argv[2], argv[3]
    if len(argv) in (5, 241):
        sys.path.insert(0, str(HERE.parent/"stream-005"))
        import sequence as repair
        args += (argv[4],)
    schedule = native.matrix if native else repair
    check(args in (schedule.CASES if schedule else CASES), "not a planned case")
    if len(argv) == len(args):
        supervise(args[0], TOTAL, withdrawal=args, ixo3=native is not None)
    else:
        drive(args, list(map(int, argv[len(args):])), repair, native=native)


if __name__ == "__main__":
    main(sys.argv[1:])
