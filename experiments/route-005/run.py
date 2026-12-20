"""Run one ROUTE-005 trial. All decisions after startup belong to the workers."""
from collections import Counter
from contextlib import ExitStack
import csv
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
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from profile5 import (END, MODES, NOW, PAIRS, PEER_LINKS, PEERS, PROFILE, canonical, check,
                      mac, view)
import fabric

SETUP = Path("bootstrap.json")
PCAP = Path("frames.pcap")
PARTIAL = Path("partial.bin")
REPORT = Path("report.json")
LOGS = {n: Path(f"node-{n}.json") for n in PEERS}


def us():
    return time.monotonic_ns() // 1000


def store(path, obj):
    with path.open("xb") as f:
        f.write(canonical(obj) + b"\n")


def quiet_node(n, mode):
    return (n == 3 and mode in ("primary", "both")) or (n == 23 and mode == "both")


def cleanup(p):
    if p.poll() is None:
        p.kill()
    p.wait(timeout=2)
    p.stdout.close()
    p.stdin.close()


def line(pipe, deadline):
    data = b""
    while b"\n" not in data:
        remaining = deadline - us()
        check(remaining > 0 and select.select([pipe], [], [], remaining/1e6)[0], "startup timeout")
        chunk = os.read(pipe.fileno(), 256)
        check(chunk and len(data) + len(chunk) <= 256, "startup response")
        data += chunk
    check(data.index(b"\n") == len(data)-1, "extra startup output")
    return data


def launch(mode, sockets, stack, report):
    children = {}
    deadline = us() + 20_000_000
    for n in PEERS:
        selected = [sockets[n, peer] for peer in PEER_LINKS[n]]
        fds = tuple(sock.fileno() for sock in selected)
        cmd = [sys.executable, "-I", "-B", str(HERE/"worker.py"), str(n), *map(str, fds)]
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env={}, pass_fds=fds)
        stack.callback(cleanup, p)
        children[n] = p
        for sock in selected:
            sock.close()
    count = len({p.pid for p in children.values()})
    check(count == 42 and all(s.fileno() == -1 for s in sockets.values()), "worker isolation")
    roster = [json.loads(line(p.stdout, deadline)) for p in children.values()]
    checkpoint = view(roster).packet.checkpoint.encode().hex()
    store(SETUP, dict(schema="ROUTE-005/setup/1", mode=mode, roster=roster))

    origin = us() + 3_000_000
    for n, p in children.items():
        data = canonical(dict(roster=roster, origin=origin, quiet=quiet_node(n, mode))) + b"\n"
        check(p.stdin.write(data) == len(data), "short bootstrap write")
        p.stdin.close()
    ready = []
    for p in children.values():
        check(line(p.stdout, origin) == b"READY\n", "expected READY")
        ready.append(us() - origin)
        p.stdout.close()
    check(max(ready) < 0 and all(p.poll() is None for p in children.values()), "late or dead worker")
    report.update(distinct_pids=count, ready_us=ready)
    return children, origin, checkpoint


def collect(children, origin, taps, report):
    # A tap on rBpA observes A -> B. Preserve each link's order independently.
    wires = {pair: [] for pair in PAIRS}
    exits = {}
    count = 0
    with PARTIAL.open("xb", buffering=0) as backup:
        while True:
            check(us() < origin + END + 10_000_000, "worker timeout")
            for n, p in children.items():
                if n not in exits and p.poll() is not None:
                    exits[n] = us() - origin
            finished = len(exits) == len(PEERS)
            ready = select.select(list(taps), [], [], 0.02)[0]
            if finished and not ready:
                break
            for tap in ready:
                a, b = taps[tap]
                raw, address = tap.recvfrom(1515)
                observed = us() - origin
                count += 1
                check(count <= 10_000 and 0 <= observed and 21 <= len(raw) <= 1514,
                      "tap bounds")
                # Failure recovery only. This observation clock never supplies PCAP times.
                entry = pack(">QBBH", observed, a, b, len(raw)) + raw
                check(backup.write(entry) == len(entry), "short recovery write")
                target = b"\xff"*6 if raw[20] == 1 else mac(b)
                check(address[:2] == (fabric.name(b, a), fabric.TYPE) and address[2] in (0, 1)
                      and raw[:14] == target + mac(a) + b"\x88\xb5", "tap direction")
                wires[a, b].append(raw)
    for n, p in children.items():
        check(p.returncode == 0 and exits[n] >= END, f"worker {n} failed or stopped early")
    report["exit_us"] = [exits[n] for n in PEERS]
    return wires


def reconstruct(mode, checkpoint, wires):
    tx, rx = ({pair: [] for pair in PAIRS} for _ in range(2))
    for n, path in LOGS.items():
        check(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 1 << 20,
              "worker file")
        row = json.loads(path.read_bytes())
        check(row["schema"] == "ROUTE-005/node/1" and row["node"] == n
              and row["quiet"] is quiet_node(n, mode) and row["checkpoint"] == checkpoint,
              "worker binding")
        last = 0
        for index, event in enumerate(row["events"]):
            if event[1] not in ("tx", "rx"):
                continue
            t, kind, peer, digest = event
            check(type(t) is int and last <= t < END and type(peer) is int
                  and peer in PEER_LINKS[n], "worker frame event")
            last = t
            ledger = tx[n, peer] if kind == "tx" else rx[peer, n]
            ledger.append((t, index, digest))

    rows = []
    for (a, b), packets in wires.items():
        for out, arrived, raw in zip(tx[a, b], rx[a, b], packets, strict=True):
            check(out[0] <= arrived[0] and out[2] == arrived[2] == sha256(raw).hexdigest(),
                  f"worker/tap mismatch {a} -> {b}")
            rows.append((arrived[0], b, arrived[1], raw))
    rows.sort(key=lambda row: row[:3])
    check(rows, "empty capture")
    with PCAP.open("xb") as f:
        f.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, _, _, raw in rows:
            f.write(pack("<IIII", NOW+t//1_000_000, t%1_000_000, len(raw), len(raw)) + raw)
    return rows


def audit(rows, wires, before, after):
    result = subprocess.check_output(["/usr/local/bin/capture", PROFILE.hex(), str(PCAP)],
                                     timeout=10, text=True)
    parsed = csv.DictReader(result.splitlines())
    kinds = Counter()
    for i, ((t, _, _, raw), record) in enumerate(zip(rows, parsed, strict=True), 1):
        values = tuple(int(record[key]) for key in ("index", "seconds", "micros", "bytes",
                                                    "parse_status", "kind"))
        check(values == (i, NOW+t//1_000_000, t%1_000_000, len(raw), 0, raw[20]), "C99 frame")
        kinds[str(raw[20])] += 1
    deltas = {}
    for a, b in PAIRS:
        dev = fabric.name(a, b)
        delta = [y-x for x, y in zip(before[dev], after[dev], strict=True)]
        sent, received = wires[a, b], wires[b, a]
        check(delta == [len(sent), sum(map(len, sent)), len(received), sum(map(len, received)), 0, 0],
              f"kernel counters {dev}")
        deltas[dev] = delta
    return dict(frames=len(rows), octets=sum(len(row[-1]) for row in rows),
                c99_kinds=dict(kinds), link_deltas=deltas)


def loopback():
    keys = ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes", "tx_dropped", "rx_dropped")
    root = fabric.NET / "lo" / "statistics"
    return [int((root / k).read_text()) for k in keys]


def run(mode):
    check(not any(p.exists() or p.is_symlink() for p in (SETUP, PCAP, PARTIAL, REPORT, *LOGS.values())),
          "existing trial output")
    report = dict(schema="ROUTE-005/supervisor/1", mode=mode)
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
        children, origin, checkpoint = launch(mode, ports, stack, report)
        wires = collect(children, origin, taps, report)
        fabric.quiet(list(taps))
        fabric.verify_links()
        after = fabric.counters()
        delta = [y-x for x, y in zip(local, loopback(), strict=True)]
        check(delta == [0]*6, "loopback activity")
        report["loopback_delta"] = delta
    # The fabric context has removed every test link and checked isolation again.
    rows = reconstruct(mode, checkpoint, wires)
    report.update(audit(rows, wires, before, after))
    report.update(no_ip=True, all_carrier=True, links_removed=True,
                  files={p.name: sha256(p.read_bytes()).hexdigest() for p in (SETUP, PCAP, *LOGS.values())})
    store(REPORT, report)
    PARTIAL.unlink()


def timeout(*_):
    raise TimeoutError("supervisor budget")


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in MODES, "expected trial mode")
    signal.signal(signal.SIGTERM, timeout)
    run(sys.argv[1])
