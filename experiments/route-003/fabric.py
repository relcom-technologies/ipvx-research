"""ROUTE-003 supervisor for one disposable, isolated Linux container."""
from collections import Counter
from contextlib import ExitStack, contextmanager
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from topology import LINKS, PAIRS, PROFILE, check, mac

TYPE = 0x88B5
CUT = ((3, 1), (22, 2))
NET = Path("/sys/class/net")
PCAP = Path("/tmp/transfer.pcap")
DECISIONS = Path("/tmp/decisions.json")
REPORT = Path("/tmp/report.json")


def name(a, b):
    return f"r{a}p{b}"


def ip(*args):
    return subprocess.check_output(["/sbin/ip", *args], timeout=3)


def interfaces():
    check(all(not json.loads(ip(version, "-j", "route", "list")) for version in ("-4", "-6")),
          "external route")
    return {r["ifname"]: r for r in json.loads(ip("-j", "addr", "show")) if r["ifname"] != "lo"}


def guard():
    check(Path.cwd() == Path("/tmp") and Path("/.dockerenv").is_file() and
          os.statvfs("/").f_flag & os.ST_RDONLY, "disposable read-only container required")
    flags = dict(s.split(":", 1) for s in Path("/proc/self/status").read_text().splitlines())
    check(int(flags["NoNewPrivs"]) == 1 and int(flags["Seccomp"]) == 2 and
          all(int(flags[k], 16) == 0x3000 for k in ("CapEff", "CapBnd")), "capability scope")
    rows = interfaces()
    check(all("UP" not in r["flags"] and not r.get("addr_info") for r in rows.values()),
          "external address or active link")
    check(not rows.keys().intersection(name(*p) for p in PAIRS), "existing fixture link")


def verify_links(down=()):
    rows = interfaces()
    deadline = time.monotonic() + 2
    for a, b in PAIRS:
        dev = name(a, b)
        row = rows.pop(dev)
        check(row["addr_info"] == [] and row["mtu"] == 1500 and row["address"] == mac(a).hex(":")
              and ("UP" in row["flags"]) == ((a, b) not in down), f"link configuration {dev}")
        # Linux does not expose carrier for an administratively down interface.
        if (a, b) not in down:
            path = NET / dev / "carrier"
            while int(path.read_text()) != int((b, a) not in down):
                check(time.monotonic() < deadline, f"carrier timeout {dev}")
                time.sleep(0.01)
    check(all("UP" not in r["flags"] and not r.get("addr_info") for r in rows.values()),
          "unexpected network interface")


@contextmanager
def fabric():
    check(len(LINKS) == 52 and len(set(PAIRS)) == 104 and set(CUT) <= set(PAIRS) and
          tuple(PAIRS) == tuple(p for a, b in LINKS for p in ((a, b), (b, a))), "topology")
    guard()
    with ExitStack() as cleanup:
        cleanup.callback(guard)
        for a, b in LINKS:
            ip("link", "add", name(a, b), "type", "veth", "peer", "name", name(b, a))
            cleanup.callback(ip, "link", "del", name(a, b))
        for a, b in PAIRS:
            dev = name(a, b)
            ip("link", "set", "dev", dev, "addrgenmode", "none")
            ip("link", "set", "dev", dev, "mtu", "1500", "address", mac(a).hex(":"), "up")
        verify_links()
        yield


def counters():
    keys = ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes", "tx_dropped", "rx_dropped")
    return {name(*p): [int((NET / name(*p) / "statistics" / k).read_text()) for k in keys]
            for p in PAIRS}


def quiet(sockets, timeout=0.02):
    check(not select.select(sockets, [], [], timeout)[0], "extra Ethernet data")


def exercise(source, sockets):
    fds = tuple(sock.fileno() for sock in sockets)
    cmd = [sys.executable, "-I", "-B", str(HERE/"mesh.py"), str(source), *map(str, fds)]
    end = time.monotonic() + 120
    with subprocess.Popen(cmd, pass_fds=fds, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, env={}) as child:
        try:
            check(select.select([child.stdout], [], [], 120)[0] and
                  os.read(child.stdout.fileno(), 64) == b"CUT\n", "expected CUT")
            quiet(sockets, 0)  # Do not add a sleeping interval to the measured cut.
            for pair in CUT:
                ip("link", "set", "dev", name(*pair), "down")
            verify_links(CUT)
            output, _ = child.communicate("DOWN\n", timeout=end-time.monotonic())
            check(child.returncode == 0 and output == "DONE\n", "mesh failed")
        except BaseException:
            child.kill()
            raise


def audit(source, before, after):
    decisions = DECISIONS.read_bytes()
    frames = json.loads(decisions)["frames"]
    check(type(frames) is list and frames, "missing frame ledger")
    data = PCAP.read_bytes()
    result = subprocess.check_output(["/usr/local/bin/capture", PROFILE.hex(), str(PCAP)],
                                     timeout=20, text=True)
    # The C99 reader checks the PCAP header, record boundaries and BCP syntax.
    # Match each record with its tap direction, including broadcast HELLOs.
    offset = 24
    kinds, packets, octets = Counter(), Counter(), Counter()
    for i, (frame, row) in enumerate(zip(frames, csv.DictReader(result.splitlines()), strict=True), 1):
        check(type(frame) is list and len(frame) == 3 and all(type(n) is int for n in frame),
              "invalid frame ledger")
        a, b, size = frame
        check((a, b) in PAIRS and int(row["index"]) == i and int(row["parse_status"]) == 0 and
              int(row["bytes"]) == size, "C99 frame mismatch")
        offset += 16
        raw = data[offset:offset+size]
        offset += size
        kind = int(row["kind"])
        target = b"\xff"*6 if kind == 1 else mac(b)
        check(len(raw) == size and raw[20] == kind and raw[:12] == target + mac(a), "tap direction")
        kinds[str(kind)] += 1
        packets[a, b] += 1
        octets[a, b] += size
    check(offset == len(data), "capture length")
    deltas = {}
    for a, b in PAIRS:
        dev = name(a, b)
        delta = [v-u for u, v in zip(before[dev], after[dev], strict=True)]
        check(delta == [packets[a, b], octets[a, b], packets[b, a], octets[b, a], 0, 0],
              f"kernel counters {dev} {delta}")
        deltas[dev] = delta
    return dict(source=source, sha256=sha256(data).hexdigest(),
                decisions_sha256=sha256(decisions).hexdigest(), link_deltas=deltas,
                frames=len(frames), octets=sum(octets.values()), c99_kinds=dict(kinds),
                cut=[name(*p) for p in CUT])


def run(source):
    check(not any(p.exists() for p in (PCAP, DECISIONS, REPORT)), "existing output")
    with fabric(), ExitStack() as ports:
        sockets = []
        # All transports, then all taps, each in directed link order.
        for _ in range(2):
            for pair in PAIRS:
                sock = ports.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                         socket.htons(TYPE)))
                sock.bind((name(*pair), TYPE))
                sockets.append(sock)
        quiet(sockets)
        before = counters()
        exercise(source, sockets)
        # Down sockets may report ENETDOWN even with empty receive queues.
        quiet([s for p, s in zip(tuple(PAIRS)*2, sockets, strict=True) if p not in CUT])
        verify_links(CUT)
        report = audit(source, before, counters())
    report.update(links_removed=True, no_ip=True)
    with REPORT.open("x") as out:
        print(json.dumps(report, indent=2, sort_keys=True), file=out)


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in ("1", "2"), "source 1 or 2 required")
    run(int(sys.argv[1]))
