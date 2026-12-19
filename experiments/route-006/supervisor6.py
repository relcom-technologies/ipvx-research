"""One isolated ROUTE-006 run. Provision local wrappers once and observe only."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import signal
import socket
from struct import pack
import subprocess
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from profile6 import (END, FAIL, MODES, NOW, PAIRS, PEER_LINKS, PEERS, canonical,
                      check, mac, view)
sys.path.insert(0, str(HERE.parent/"route-005"))
from run import (LOGS, PARTIAL, PCAP, REPORT, SETUP, audit, cleanup, line, loopback,
                 store, timeout, us)
import fabric


def stop(wrapper):
    # Each wrapper leads a separate process group inside the disposable lab.
    # End its router too if the supervisor must abort before orderly shutdown.
    if wrapper.poll() != 0:
        try:
            os.killpg(wrapper.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    cleanup(wrapper)


class Exercise(NamedTuple):
    schema: str
    program: Path
    failures: dict
    ingress: object = None


DEFAULT = Exercise("ROUTE-006", HERE/"node6.py", FAIL)


def launch(mode, sockets, stack, report, exercise=DEFAULT):
    wrappers = {}
    deadline = us() + 20_000_000
    for n in PEERS:
        selected = [sockets[n, peer] for peer in PEER_LINKS[n]]
        fds = tuple(sock.fileno() for sock in selected)
        cmd = [sys.executable, "-I", "-B", str(exercise.program), str(n), *map(str, fds)]
        env = exercise.ingress(mode, n) if exercise.ingress is not None else {}
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env=env, pass_fds=fds, start_new_session=True)
        stack.callback(stop, p)
        wrappers[n] = p
        for sock in selected:
            sock.close()
    count = len({p.pid for p in wrappers.values()})
    check(count == 42 and all(s.fileno() == -1 for s in sockets.values()), "wrapper isolation")
    roster = [json.loads(line(p.stdout, deadline)) for p in wrappers.values()]
    checkpoint = view(roster).packet.checkpoint.encode().hex()
    store(SETUP, dict(schema=exercise.schema+"/setup/1", mode=mode, roster=roster))

    origin = us() + 3_000_000
    for n, p in wrappers.items():
        restart = n in exercise.failures[mode]
        data = canonical(dict(roster=roster, origin=origin, restart=restart)) + b"\n"
        check(p.stdin.write(data) == len(data), "short bootstrap write")
        p.stdin.close()
    ready = []
    for p in wrappers.values():
        check(line(p.stdout, origin) == b"READY\n", "expected READY")
        ready.append(us() - origin)
        p.stdout.close()
    check(max(ready) < 0 and all(p.poll() is None for p in wrappers.values()), "late or dead wrapper")
    # These are wrapper PIDs and wrapper readiness times. Router lifetimes
    # and boot attempts are reported by the corresponding local wrapper.
    report.update(distinct_pids=count, ready_us=ready)
    return wrappers, origin, checkpoint


def collect(wrappers, origin, taps, report):
    wires = {pair: [] for pair in PAIRS}
    exits = {}
    count = 0
    with PARTIAL.open("xb", buffering=0) as backup:
        while True:
            check(us() < origin + END + 10_000_000, "wrapper timeout")
            for n, p in wrappers.items():
                if n not in exits and p.poll() is not None:
                    exits[n] = us() - origin
                    check(p.returncode == 0 and exits[n] >= END, f"wrapper {n} failed or stopped early")
            ready = select.select(list(taps), [], [], 0.02)[0]
            if len(exits) == len(PEERS) and not ready:
                break
            for tap in ready:
                a, b = taps[tap]
                raw, address = tap.recvfrom(1515)
                observed = us() - origin
                count += 1
                check(count <= 10_000 and 0 <= observed and 21 <= len(raw) <= 1514,
                      "tap bounds")
                # The recovery clock is distinct from signed PCAP reception times.
                entry = pack(">QBBH", observed, a, b, len(raw)) + raw
                check(backup.write(entry) == len(entry), "short recovery write")
                target = b"\xff"*6 if raw[20] == 1 else mac(b)
                check(address[:2] == (fabric.name(b, a), fabric.TYPE) and address[2] in (0, 1)
                      and raw[:14] == target + mac(a) + b"\x88\xb5", "tap direction")
                wires[a, b].append(raw)
    report["exit_us"] = [exits[n] for n in PEERS]
    return wires


def reconstruct(mode, checkpoint, wires, exercise=DEFAULT):
    tx, rx = ({pair: [] for pair in PAIRS} for _ in range(2))
    for n, path in LOGS.items():
        check(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 1 << 20,
              "wrapper file")
        row = json.loads(path.read_bytes())
        check(row["schema"] == exercise.schema+"/node/1" and row["node"] == n
              and row["restart"] is (n in exercise.failures[mode]) and row["checkpoint"] == checkpoint,
              "wrapper binding")
        last = 0
        # Include every ingress, even frames discarded during boot or a restart.
        for index, event in enumerate(row["events"]):
            if event[1] not in ("tx", "rx"):
                continue
            t, kind, peer, digest = event
            check(type(t) is int and last <= t < END and type(peer) is int
                  and peer in PEER_LINKS[n], "wrapper frame event")
            last = t
            ledger = tx[n, peer] if kind == "tx" else rx[peer, n]
            ledger.append((t, index, digest))

    rows = []
    for (a, b), packets in wires.items():
        for out, arrived, raw in zip(tx[a, b], rx[a, b], packets, strict=True):
            check(out[0] <= arrived[0] and out[2] == arrived[2] == sha256(raw).hexdigest(),
                  f"wrapper/tap mismatch {a} -> {b}")
            rows.append((arrived[0], b, arrived[1], raw))
    rows.sort(key=lambda row: row[:3])
    check(rows, "empty capture")
    with PCAP.open("xb") as f:
        f.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, _, _, raw in rows:
            f.write(pack("<IIII", NOW+t//1_000_000, t%1_000_000, len(raw), len(raw)) + raw)
    return rows


def run(mode, exercise=DEFAULT):
    check(not any(p.exists() or p.is_symlink() for p in (SETUP, PCAP, PARTIAL, REPORT, *LOGS.values())),
          "existing trial output")
    report = dict(schema=exercise.schema+"/supervisor/1", mode=mode)
    with fabric.fabric(), ExitStack() as stack:
        ports, taps = {}, {}
        for passive in (False, True):
            for a, b in PAIRS:
                sock = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                         socket.htons(fabric.TYPE)))
                sock.bind((fabric.name(a, b), fabric.TYPE))
                if passive:
                    taps[sock] = (b, a)
                else:
                    ports[a, b] = sock
        check(len(ports) == len(taps) == 104, "interface count")
        fabric.quiet([*ports.values(), *taps])
        before, local = fabric.counters(), loopback()
        wrappers, origin, checkpoint = launch(mode, ports, stack, report, exercise)
        wires = collect(wrappers, origin, taps, report)
        fabric.quiet(list(taps))
        fabric.verify_links()
        after = fabric.counters()
        delta = [y-x for x, y in zip(local, loopback(), strict=True)]
        check(delta == [0]*6, "loopback activity")
        report["loopback_delta"] = delta
    rows = reconstruct(mode, checkpoint, wires, exercise)
    report.update(audit(rows, wires, before, after))
    report.update(no_ip=True, all_carrier=True, links_removed=True,
                  files={p.name: sha256(p.read_bytes()).hexdigest() for p in (SETUP, PCAP, *LOGS.values())})
    store(REPORT, report)
    PARTIAL.unlink()


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in MODES, "expected trial mode")
    signal.signal(signal.SIGTERM, timeout)
    run(sys.argv[1])
