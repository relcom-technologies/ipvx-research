"""One isolated supervisor. No path, signing, grant or forwarding interface."""
from contextlib import ExitStack
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import resource
import select
import shutil
import signal
import socket
from struct import pack, unpack
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-002"), str(HERE.parent/"route-005")]
from profile5 import NOW, PAIRS, PEER_LINKS, PEERS, check, mac
from layout import assigned
from drive import cleanup, fabric, store
from participant21 import DIGEST
from refresh21 import FIRST, STEP


def clock():
    return time.monotonic_ns()//1000


def loopback():
    return tuple(int((fabric.NET/"lo"/"statistics"/k).read_text())
                 for k in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes"))


def line(p, deadline):
    remaining = deadline-clock()
    check(remaining > 0 and select.select([p.stdout], [], [], remaining/1e6)[0], "worker timeout")
    return os.read(p.stdout.fileno(), 64)


def launch(source, total, mode, controls, receivers, stack, experiment, outage):
    children = {}
    deadline = clock()+20_000_000
    for n in PEERS:
        selected = [controls[n, b] for b in PEER_LINKS[n]]
        fds = [s.fileno() for s in selected] + [s.fileno() for (a, b), s in receivers.items() if a == n]
        script = HERE/"participant21.py" if outage is None else outage.script
        cmd = [sys.executable, "-I", "-B", str(script), str(n), *map(str, fds)]
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env={}, pass_fds=fds,
                             process_group=0 if outage is not None and n == 7 else None)
        children[n] = p
        stack.callback(cleanup, p)
        for s in selected:
            s.close()
    check(all(line(p, deadline) == b"BOUND\n" for p in children.values()), "socket assignment")
    count = len(set(p.pid for p in children.values()))
    check(count == 42 and all(s.fileno() == -1 for s in controls.values()), "control workers")
    origin = clock()+2_000_000
    for n, p in children.items():
        data = dict(origin=origin, source=source, total=total)
        if n == 7:
            data["mode"] = mode
        wire = json.dumps(data).encode()+b"\n"
        check(p.stdin.write(wire) == len(wire), "short setup")
        p.stdin.flush()
    ready = []
    for p in children.values():
        check(line(p, origin) == b"READY\n", "participant not ready")
        ready.append(clock()-origin)
    check(max(ready) < 0 and all(p.poll() is None for p in children.values()), "startup")
    return origin, children, dict(schema=experiment+"/setup/1", distinct_pids=count, ready_us=ready)


def collect(origin, children, taps, setup, source, outage):
    pending = {p.stdout: n for n, p in children.items()}
    finished = set()
    stop_at = None
    count = 0
    stopped = None
    if outage is not None:
        setup["outage"] = None
    with Path("control.pcap").open("xb", buffering=0) as capture:
        capture.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        while True:
            now = clock()-origin
            check(now < 175_000_000, "collection timeout")
            if stop_at is not None and now >= stop_at:
                check(now < stop_at+200_000, "missed quiet interval")
                setup["stop_us"] = now
                for n, p in children.items():
                    if n == stopped:
                        continue
                    check(p.stdin.write(b"STOP\n") == 5, "stop command")
                    p.stdin.close()
                break
            for fd in select.select([*taps, *pending], [], [], 0.02)[0]:
                if fd in pending:
                    n = pending.pop(fd)
                    line = os.read(fd.fileno(), 64)
                    if n == 7 and outage is not None:
                        setup["outage"] = outage.cut(children, line, origin)
                        stopped = n
                        continue
                    check(n <= 2 and line == (b"sent\n" if n == source else b"received\n"),
                          f"unexpected participant exit {n}")
                    finished.add(n)
                    if finished == {1, 2}:
                        # Keep at least one full refresh after both transfers.
                        k = (clock()-origin-FIRST)//STEP
                        stop_at = FIRST+(k+1)*STEP+1_100_000
                    continue
                a, b = taps[fd]
                raw, addr = fd.recvfrom(1515)
                at = clock()-origin
                count += 1
                check(count <= 4096 and 0 <= at and 21 <= len(raw) <= 1514 and
                      addr[:2] == (fabric.name(b, a), 0x88b5) and addr[2] in (0, 1) and
                      raw[6:14] == mac(a)+b"\x88\xb5" and
                      raw[:6] == (b"\xff"*6 if raw[20] == 1 else mac(b)), "tap direction")
                capture.write(pack("<IIII", NOW+at//1_000_000, at%1_000_000, len(raw), len(raw))+raw)
    for n, p in children.items():
        if n == stopped:
            check(p.returncode == -signal.SIGKILL and not p.stdout.read(1), "router exit")
            continue
        check(p.wait(timeout=2) == 0 and not p.stdout.read(1), f"participant exit {n}")
    fabric.quiet(list(taps))
    setup["frames"] = count


def readback(origin, source, total, mode, experiment, setup):
    with Path("received.bin").open("rb") as f:
        checksum = file_digest(f, "sha256").hexdigest()
        check(checksum == DIGEST[total] and f.tell() == total, "file readback")
    run = dict(schema=experiment+"/run/1", mode=mode, source=source, total=total, go=1, python=2,
               reopened=checksum, size=total, complete=True, done_us=clock()-origin)
    check(run["done_us"] < 178_000_000, "driver limit")
    if mode != "control":
        if "outage" in setup:
            death = setup["outage"]["worker_us"]
        else:
            data = json.loads(Path("bcp-7.json").read_bytes())
            death, = [e[0] for e in data["events"] if e[1] == "killed"]
        run.update(killed=7, killed_us=death, signal="SIGKILL")
    store("run.json", run)


def socket_counts(receivers):
    result = {}
    for pair, s in receivers.items():
        count, drops = unpack("=II", s.getsockopt(263, 6, 8))
        result[fabric.name(*pair)] = [
            s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF), count, drops]
    return result


def supervise(source, total, mode, *, outage=None):
    check(shutil.disk_usage("/tmp").free > total+128*1024**2, "scratch capacity")
    start = clock()
    experiment = "STREAM-021" if outage is None else "STREAM-022"
    report = dict(schema=experiment+"/supervisor/1", source=source, total=total, exit_code=1)
    with fabric.fabric(), ExitStack() as stack:
        controls, taps, receivers = {}, {}, {}
        for role, edges in [(controls, PAIRS), (taps, PAIRS), (receivers, assigned(source))]:
            proto = 0x88b6 if role is receivers else 0x88b5
            for a, b in edges:
                s = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                       socket.htons(proto)))
                s.bind((fabric.name(a, b), proto))
                if role is taps:
                    role[s] = b, a
                else:
                    role[a, b] = s
                if role is receivers:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2*1024**2)
                    s.setblocking(False)
        fabric.quiet([*controls.values(), *taps, *receivers.values()])
        before, lo = fabric.counters(), loopback()
        children, setup = {}, {}
        try:
            origin, children, setup = launch(source, total, mode, controls, receivers, stack,
                                             experiment, outage)
            collect(origin, children, taps, setup, source, outage)
            readback(origin, source, total, mode, experiment, setup)
            report["exit_code"] = 0
        except BaseException:
            for child in children.values():
                if child.poll() is None:
                    child.terminate()
            for child in children.values():
                try:
                    child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    child.kill()
            # This partial record intentionally cannot pass the full audit.
            report.update(elapsed_us=clock()-start, sockets=socket_counts(receivers),
                          loopback=[y-x for x, y in zip(lo, loopback(), strict=True)])
            store("report.json", report)
            raise
        finally:
            store("control.json", setup)
        report["sockets"] = socket_counts(receivers)
        fabric.verify_links()
        after = fabric.counters()
        report["links"] = {k: [y-x for x, y in zip(v, after[k], strict=True)]
                           for k, v in before.items()}
        report["loopback"] = [y-x for x, y in zip(lo, loopback(), strict=True)]
        report.update(all_carrier=True, no_ip=True)
    stats = resource.getrusage(resource.RUSAGE_CHILDREN)
    report.update(links_removed=True, elapsed_us=clock()-start, user_us=round(stats.ru_utime*1e6),
                  system_us=round(stats.ru_stime*1e6), peak_child_kib=stats.ru_maxrss)
    report["files"] = {f.name: sha256(f.read_bytes()).hexdigest() for f in
                       [Path("control.json"), Path("control.pcap"), Path("run.json"),
                        *Path().glob("node-*.json"), *Path().glob("bcp-*.json")]}
    store("report.json", report)
    check(len(report["files"]) == 59 and report["loopback"] == [0]*4, "incomplete trial")
    check(all(min(v) >= 0 and v[-2:] == [0, 0] for v in report["links"].values()), "link loss")
    check(all(row[2] == 0 for row in report["sockets"].values()), "socket loss")


def timeout(*_):
    raise TimeoutError("supervisor budget")


if __name__ == "__main__":
    check(len(sys.argv) == 4 and sys.argv[1] in ("1", "2") and
          sys.argv[2] in ("706561", "1000000000") and
          sys.argv[3] in ("control", "prefix7", "ackgroup"), "case")
    signal.signal(signal.SIGTERM, timeout)
    supervise(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3])
