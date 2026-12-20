"""ROUTE-004 supervisor for a silent relay with every carrier kept up."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "route-003"))
import fabric
from topology import PAIRS, check


def exercise(source, mode, sockets):
    # The first block contains transports. The second contains every tap.
    check(len(sockets) == 2 * len(PAIRS), "descriptor count")
    relay = [sockets[i] for i, (n, _) in enumerate(PAIRS) if n == 7]
    check(len(relay) == 2, "node 7 ports")
    fds = tuple(sock.fileno() for sock in sockets)
    cmd = [sys.executable, "-I", "-B", str(HERE / "silent.py"), str(source), mode, *map(str, fds)]
    with subprocess.Popen(cmd, pass_fds=fds, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          env={}) as child:
        try:
            # Leave ownership of the relay's application ports to the child.
            for sock in relay:
                sock.close()
            output, _ = child.communicate(timeout=120)
            check(child.returncode == 0 and output == b"DONE\n", "silent trial failed")
        except BaseException:
            child.kill()
            raise


def run(source, mode):
    check(not any(p.exists() for p in (fabric.PCAP, fabric.DECISIONS, fabric.REPORT)),
          "existing output")
    with fabric.fabric(), ExitStack() as ports:
        sockets = []
        for _ in range(2):
            for pair in PAIRS:
                sock = ports.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                         socket.htons(fabric.TYPE)))
                sock.bind((fabric.name(*pair), fabric.TYPE))
                sockets.append(sock)
        fabric.quiet(sockets)
        before = fabric.counters()
        exercise(source, mode, sockets)
        retained = [sock for sock in sockets if sock.fileno() >= 0]
        check(len(retained) == len(sockets) - 2, "retained socket count")
        fabric.quiet(retained)
        fabric.verify_links()
        report = fabric.audit(source, before, fabric.counters())
    # The shared audit labels ROUTE-003's scheduled cut by default.
    report.update(cut=[], links_removed=True, no_ip=True)
    with fabric.REPORT.open("x") as out:
        print(json.dumps(report, indent=2, sort_keys=True), file=out)


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[1] in ("1", "2") and sys.argv[2] in ("data", "receipt"),
          "expected source 1 or 2 and mode data or receipt")
    run(int(sys.argv[1]), sys.argv[2])
