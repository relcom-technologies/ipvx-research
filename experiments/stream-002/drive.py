"""Private stream trial driver and veth supervisor."""
from contextlib import ExitStack
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from control import Control
import fabric
from mesh import Circuit, drop
from topology import PAIRS, check
from layout import assigned, checksum_for, configuration


def store(name, obj):
    with Path(name).open("x") as stream:
        print(json.dumps(obj, sort_keys=True, indent=2), file=stream)


def write(p, data):
    raw = json.dumps(data).encode()+b"\n"
    check(p.stdin.write(raw) == len(raw), "short control write")
    p.stdin.flush()


def cleanup(p):
    if p.poll() is None:
        p.kill()
    p.wait(timeout=5)
    p.stdin.close()
    p.stdout.close()


def worker(n, config, mode, transit=False):
    if transit and n in (4, 27):
        return [sys.executable, "-I", "-B", str(HERE.parent/"interop-007"/"host.py")]
    if mode:
        if n == 7:
            config["Fault"] = mode
        elif n == 1:
            config["Profile"] = "STREAM-003"
        elif n == 2:
            return [sys.executable, "-I", "-B", str(HERE.parent/"stream-003"/"endpoint.py")]
    return ["/opt/stream/worker"]


def workers(lab, lanes, ports, total, checksum, stack, log, *, configure=None, grouped_worker=None):
    baseline = grouped_worker is not None and log.get("mode") == "control"
    tasks = {}
    for n in sorted(set().union(*(lane["nodes"] for lane in lanes))):
        config, fds = configuration(n, lab.source, lanes, ports, total, checksum, lab.start//1000)
        command = (worker(n, config, log.get("mode"), "transit" in log)
                   if grouped_worker is None else grouped_worker(n, config, log["mode"]))
        if configure is not None:
            configure(config)
        p = subprocess.Popen(command, pass_fds=fds, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env={"GOMAXPROCS": "1", "GOMEMLIMIT": "32MiB"})
        stack.callback(cleanup, p)
        tasks[n] = p
        write(p, config)
    for fd in ports.values():
        os.close(fd)
    for p in tasks.values():
        check(select.select([p.stdout], [], [], 10)[0] and p.stdout.readline() == b"READY\n",
              "worker not ready")

    # Use a fresh set of signed advertisements after local source hashing.
    # Start every transit task before releasing the sender.
    def refresh():
        for i in range(2):
            if i == 0 and log.get("killed_us"):
                continue
            start = lab.renew(i)
            until = start+4_500_000
            check(until <= 190_000_000 and lab.us() < start+500_000, "late grant")
            for n in sorted(lanes[i]["nodes"], key=lambda n: n == lab.source):
                write(tasks[n], dict(ID=i, Until=until))
        return lab.us()+1_500_000

    due = refresh()
    outputs = {p.stdout: n for n, p in tasks.items()}
    finished = set()
    while finished != {1, 2}:
        now = lab.us()
        check(now < 178_000_000, "trial expired")
        ready = select.select(list(outputs), [], [], max(0, due-now)/1e6)[0]
        if not ready:
            check(not finished, "missing final completion")
            due = refresh()
            continue
        for f in ready:
            n = outputs.pop(f)
            p = tasks[n]
            status = f.readline(64)
            if n == 7:
                check(not baseline and status == b"held\n", "fault trigger")
                p.kill()
                check(p.wait(timeout=2) == -signal.SIGKILL, "unexpected exit")
                log.update(killed_us=lab.us(), killed=7, signal="SIGKILL")
                continue
            check(n in (1, 2) and status == (b"sent\n" if n == lab.source else b"received\n"),
                  f"unexpected worker status at {n}")
            check(p.wait(timeout=2) == 0, "endpoint exit")
            finished.add(n)
        if finished:
            # Final ACK has already left the receiver. No new permission
            # can be issued to a process that has completed.
            due = lab.us()+2_000_000
    check(("killed_us" in log) != baseline, "unexpected relay outcome")
    for f, n in outputs.items():
        write(tasks[n], dict(ID=-1))
    for f, n in outputs.items():
        check(tasks[n].wait(timeout=2) == 0 and f.readline() == b"stopped\n", "relay shutdown")
    with Path("received.bin").open("rb") as obj:
        digest = file_digest(obj, "sha256").digest()
        check(obj.tell() == total and digest == checksum, "file digest")
    log.update(reopened=digest.hex(), size=total, done_us=lab.us())


def drive(source, total, fds, mode="", *, transit=False, ixo3=False):
    drop()
    check(len(fds) == 2*len(PAIRS)+28, "socket descriptors")
    log = dict(schema="STREAM-002/run/1", source=source, total=total)
    if mode:
        log.update(schema="STREAM-003/run/1", mode=mode, python=2, go=1)
    if transit:
        log.update(schema="INTEROP-007/run/1", transit=[4, 27],
                   library=sha256(Path("/opt/stream/relay.so").read_bytes()).hexdigest())
    controller, expected, configure = Control, checksum_for, None
    if ixo3:
        import shutil
        sys.path.insert(0, str(HERE.parent/"stream-007"))
        from native import NativeControl
        import objects
        check(not transit and (mode == "prefix7" or (mode == "final" and total == 40961)), "IXO3 mode")
        check(shutil.disk_usage("/tmp").free > total+128*1024**2, "insufficient private storage")
        controller, expected, configure = NativeControl, objects.checksum_for, objects.configure
        log["schema"] = "STREAM-007/run/1"
    with ExitStack() as stack:
        circuit = Circuit(fds[:208], stack)
        lab = controller(source, circuit, stack)
        try:
            checksum = expected(total)
            prepared = lab.prepare(total, checksum)
            if ixo3:
                # Only a successfully authenticated pair can initialize these workers.
                lanes, size, digest = prepared
                check((size, digest) == (total, checksum), "different IXO3 object")
            else:
                lanes, size, digest = prepared, total, checksum
            ports = dict(zip(assigned(source), fds[208:], strict=True))
            workers(lab, lanes, ports, size, digest, stack, log, configure=configure)
            log["complete"] = True
        finally:
            store("control.json", lab.report)
            store("run.json", log)


def supervise(source, total, mode="", *, withdrawal=None, transit=False, ixo3=False):
    check(Path.cwd() == Path("/tmp") and total in (40961, 1000000000), "lab scope")
    start = time.monotonic_ns()
    report = dict(schema="STREAM-002/supervisor/1", source=source, total=total)
    if mode:
        report["schema"] = "STREAM-003/supervisor/1"
    if transit:
        check(mode and not withdrawal, "replacement relay test needs an explicit fault")
        report["schema"] = "INTEROP-007/supervisor/1"
    if withdrawal:
        report["schema"] = ("STREAM-005" if len(withdrawal) == 5 else "STREAM-004")+"/supervisor/1"
    if ixo3 and withdrawal:
        check(not transit and not mode and total == 40961 and len(withdrawal) == 4 and
              source == withdrawal[0] and withdrawal[1] in (0, 1) and
              withdrawal[2] in ("data", "ack") and withdrawal[3] in ("keep", "data", "ack"),
              "IXO3 withdrawal scope")
        report["schema"] = "STREAM-010/supervisor/1"
    elif ixo3:
        check(not transit and (mode == "prefix7" or (mode == "final" and total == 40961)), "IXO3 scope")
        report["schema"] = "STREAM-007/supervisor/1"
    with fabric.fabric(), ExitStack() as stack:
        fds = []
        for proto, ports in [(0x88b5, PAIRS), (0x88b5, PAIRS), (0x88b6, assigned(source))]:
            for a, b in ports:
                sock = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                        socket.htons(proto)))
                sock.bind((fabric.name(a, b), proto))
                sock.setblocking(proto != 0x88b6)
                fds.append(sock.fileno())
        before = fabric.counters()
        cmd = [sys.executable, "-I", "-B", str(HERE/"drive.py"), str(source), str(total), mode, *map(str, fds)]
        if transit:
            cmd.append("--transit")
        if withdrawal:
            cmd = [sys.executable, "-I", "-B", str(HERE.parent/"stream-004"/"run.py"),
                   *map(str, withdrawal), *map(str, fds)]
        if ixo3:
            cmd.append("--ixo3")
        with subprocess.Popen(cmd, pass_fds=fds, env={}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL) as runner:
            try:
                # The supervisor keeps no transport or tap descriptor.
                stack.close()
                check(runner.wait(timeout=65 if withdrawal else 205) == 0, "stream driver stopped")
            except BaseException:
                runner.kill()
                raise
        fabric.verify_links()
        after = fabric.counters()
        report["links"] = {k: [y-x for x, y in zip(v, after[k], strict=True)] for k, v in before.items()}
        check(all(min(v)>=0 and v[-2:] == [0, 0] for v in report["links"].values()), "kernel loss")
        Path("transfer.pcap").rename("control.pcap")
        expected_size = total
        if withdrawal and (withdrawal[3] != "keep" or withdrawal[4:] == ("both",)):
            expected_size = 20480 if withdrawal[2] == "data" else 30720
        check(Path("received.bin").stat().st_size == expected_size, "object missing")
        report.update(no_ip=True, all_carrier=True)
    stats = resource.getrusage(resource.RUSAGE_CHILDREN)
    report.update(links_removed=True, elapsed_us=(time.monotonic_ns()-start)//1000,
                  user_us=round(stats.ru_utime*1e6), system_us=round(stats.ru_stime*1e6),
                  peak_child_kib=stats.ru_maxrss)
    report["files"] = {f.name: sha256(f.read_bytes()).hexdigest() for f in
                       [Path("control.json"), Path("control.pcap"), Path("run.json"), *Path().glob("node-*.json")]}
    store("report.json", report)


if __name__ == "__main__":
    transit = sys.argv[-1] == "--transit"
    ixo3 = sys.argv[-1] == "--ixo3"
    if transit or ixo3:
        sys.argv.pop()
    check(len(sys.argv) in (3, 4, 240) and sys.argv[1] in ("1", "2") and
          sys.argv[2] in ("40961", "1000000000"), "lab arguments")
    args = int(sys.argv[1]), int(sys.argv[2])
    mode = sys.argv[3] if len(sys.argv) > 3 else ""
    check(mode in ("", "prefix1", "prefix4", "prefix7", "ack", "final"), "unknown loss mode")
    if len(sys.argv) <= 4:
        supervise(*args, mode, transit=transit, ixo3=ixo3)
    else:
        drive(*args, list(map(int, sys.argv[4:])), mode, transit=transit, ixo3=ixo3)
