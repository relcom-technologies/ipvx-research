"""STREAM-020 supervisor and driver. Runs only in the isolated Linux fixture."""
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/x) for x in ("stream-007", "stream-002")]
from native import NativeControl
from objects import SEED
from drive import Circuit, PAIRS, assigned, check, drop, fabric, store, workers

DIGEST = {706561: "92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a",
          1000000000: "1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f"}


def launch(node, config, mode):
    config["Profile"] = "STREAM-020"
    if node == 7:
        config["Fault"] = mode
    if node > 2:
        del config["Hash"]
    if node == config["Source"]:
        config["Seed"] = SEED.hex()
    if node == 2:
        return [sys.executable, "-I", "-B", str(HERE/"peer20.py")]
    return ["/opt/stream/worker"]


def transfer(source, total, mode, fds):
    drop()
    check(len(fds) == len(set(fds)) == 236 and min(fds) >= 3, "descriptor layout")
    check(shutil.disk_usage("/tmp").free > total + 128*1024**2, "scratch capacity")
    digest = bytes.fromhex(DIGEST[total])
    log = dict(schema="STREAM-020/run/1", mode=mode, source=source, total=total,
               python=2, go=1)
    with ExitStack() as stack:
        lab = NativeControl(source, Circuit(fds[:208], stack), stack)
        try:
            lanes, length, checksum = lab.prepare(total, digest)
            check((length, checksum) == (total, digest), "IXO3 object binding")
            ports = dict(zip(assigned(source), fds[208:], strict=True))
            workers(lab, lanes, ports, length, checksum, stack, log, grouped_worker=launch)
            check(lab.us() < 178_000_000, "file readback exceeded driver limit")
            log["complete"] = True
        finally:
            store("control.json", lab.report)
            store("run.json", log)


def loopback():
    return tuple(int((fabric.NET/"lo"/"statistics"/k).read_text())
                 for k in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes"))


def supervise(source, total, mode):
    start = time.monotonic_ns()
    report = dict(schema="STREAM-020/supervisor/1", source=source, total=total)
    with fabric.fabric(), ExitStack() as ports, ExitStack() as controls:
        fds, receivers = [], {}
        for proto, edges in [(0x88b5, PAIRS), (0x88b5, PAIRS), (0x88b6, assigned(source))]:
            for a, b in edges:
                stack = ports if proto == 0x88b6 else controls
                s = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                       socket.htons(proto)))
                name = fabric.name(a, b)
                s.bind((name, proto))
                s.setblocking(proto != 0x88b6)
                fds.append(s.fileno())
                if proto == 0x88b6:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2*1024**2)
                    receivers[name] = s

        # Retain only the bulk socket references needed to read the Linux
        # packet statistics once at the end. Never read or transmit data here.
        before, lo = fabric.counters(), loopback()
        cmd = [sys.executable, "-I", "-B", str(HERE/"run20.py"),
               str(source), str(total), mode, *map(str, fds)]
        with subprocess.Popen(cmd, pass_fds=fds, stdin=subprocess.DEVNULL, start_new_session=True,
                              stdout=subprocess.DEVNULL, env={}) as child:
            controls.close()
            try:
                status = child.wait(timeout=190)
            except subprocess.TimeoutExpired:
                # The driver and its workers are the only members of this group.
                # Preserve a failed report with counter snapshots for diagnosis.
                os.killpg(child.pid, signal.SIGKILL)
                status = child.wait(timeout=2)
        report["sockets"] = {}
        for name, s in receivers.items():
            # Linux SOL_PACKET / PACKET_STATISTICS for the default TPACKET_V1.
            count, drops = struct.unpack("=II", s.getsockopt(263, 6, 8))
            report["sockets"][name] = [s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                                       count, drops]
        ports.close()
        fabric.verify_links()
        after = fabric.counters()
        report["links"] = {k: [y-x for x, y in zip(v, after[k], strict=True)]
                           for k, v in before.items()}
        report["loopback"] = [y-x for x, y in zip(lo, loopback(), strict=True)]
        if Path("transfer.pcap").is_file():
            Path("transfer.pcap").rename("control.pcap")
        report.update(no_ip=True, all_carrier=True, exit_code=status)
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    report.update(links_removed=True, elapsed_us=(time.monotonic_ns()-start)//1000,
                  user_us=round(usage.ru_utime*1e6), system_us=round(usage.ru_stime*1e6),
                  peak_child_kib=usage.ru_maxrss)
    report["files"] = {f.name: sha256(f.read_bytes()).hexdigest() for f in
                       [Path("control.json"), Path("control.pcap"), Path("run.json"),
                        *Path().glob("node-*.json")] if f.is_file()}
    store("report.json", report)
    check(status == 0 and Path("received.bin").stat().st_size == total, "driver stopped")
    check(report["loopback"] == [0]*4, "loopback traffic")
    check(all(min(v) >= 0 and v[-2:] == [0, 0] for v in report["links"].values()), "link loss")
    check(all(row[2] == 0 for row in report["sockets"].values()), "socket loss")


if __name__ == "__main__":
    check(len(sys.argv) in (4, 240) and sys.argv[1] in ("1", "2") and
          sys.argv[2] in ("706561", "1000000000") and
          sys.argv[3] in ("control", "prefix7", "ackgroup"), "case")
    check(Path.cwd() == Path("/tmp") and Path("/.dockerenv").is_file() and
          os.statvfs("/").f_flag & os.ST_RDONLY, "lab only")
    args = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    if len(sys.argv) == 4:
        supervise(*args)
    else:
        transfer(*args, list(map(int, sys.argv[4:])))
