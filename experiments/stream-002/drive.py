"""Private STREAM-002 lab driver and privileged veth supervisor."""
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


def workers(lab, lanes, ports, total, checksum, stack, log):
    tasks = {}
    for n in sorted(set().union(*(lane["nodes"] for lane in lanes))):
        config, fds = configuration(n, lab.source, lanes, ports, total, checksum, lab.start//1000)
        p = subprocess.Popen(["/opt/stream/worker"], pass_fds=fds, stdin=subprocess.PIPE,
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
                check(status == b"held\n", "fault trigger")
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
    check("killed_us" in log, "no fault")
    for f, n in outputs.items():
        write(tasks[n], dict(ID=-1))
    for f, n in outputs.items():
        check(tasks[n].wait(timeout=2) == 0 and f.readline() == b"stopped\n", "relay shutdown")
    with Path("received.bin").open("rb") as obj:
        digest = file_digest(obj, "sha256").digest()
        check(obj.tell() == total and digest == checksum, "file digest")
    log.update(reopened=digest.hex(), size=total, done_us=lab.us())


def drive(source, total, fds):
    drop()
    check(len(fds) == 2*len(PAIRS)+28, "socket descriptors")
    log = dict(schema="STREAM-002/run/1", source=source, total=total)
    with ExitStack() as stack:
        circuit = Circuit(fds[:208], stack)
        lab = Control(source, circuit, stack)
        try:
            checksum = checksum_for(total)
            lanes = lab.prepare(total, checksum)
            ports = dict(zip(assigned(source), fds[208:], strict=True))
            workers(lab, lanes, ports, total, checksum, stack, log)
            log["complete"] = True
        finally:
            store("control.json", lab.report)
            store("run.json", log)


def supervise(source, total):
    check(Path.cwd() == Path("/tmp") and total in (40961, 1000000000), "lab scope")
    start = time.monotonic_ns()
    report = dict(schema="STREAM-002/supervisor/1", source=source, total=total)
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
        cmd = [sys.executable, "-I", "-B", str(HERE/"drive.py"), str(source), str(total), *map(str, fds)]
        with subprocess.Popen(cmd, pass_fds=fds, env={}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL) as runner:
            try:
                # The supervisor keeps no transport or tap descriptor.
                stack.close()
                check(runner.wait(timeout=205) == 0, "stream driver stopped")
            except BaseException:
                runner.kill()
                raise
        fabric.verify_links()
        after = fabric.counters()
        report["links"] = {k: [y-x for x, y in zip(v, after[k], strict=True)] for k, v in before.items()}
        check(all(min(v)>=0 and v[-2:] == [0, 0] for v in report["links"].values()), "kernel loss")
        Path("transfer.pcap").rename("control.pcap")
        check(Path("received.bin").stat().st_size == total, "object missing")
        report.update(no_ip=True, all_carrier=True)
    stats = resource.getrusage(resource.RUSAGE_CHILDREN)
    report.update(links_removed=True, elapsed_us=(time.monotonic_ns()-start)//1000,
                  user_us=round(stats.ru_utime*1e6), system_us=round(stats.ru_stime*1e6),
                  peak_child_kib=stats.ru_maxrss)
    report["files"] = {f.name: sha256(f.read_bytes()).hexdigest() for f in
                       [Path("control.json"), Path("control.pcap"), Path("run.json"), *Path().glob("node-*.json")]}
    store("report.json", report)


if __name__ == "__main__":
    check(len(sys.argv) in (3, 239) and sys.argv[1] in ("1", "2") and
          sys.argv[2] in ("40961", "1000000000"), "lab arguments")
    args = int(sys.argv[1]), int(sys.argv[2])
    if len(sys.argv) == 3:
        supervise(*args)
    else:
        drive(*args, list(map(int, sys.argv[3:])))
