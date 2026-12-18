"""Private veth links for a bounded, single-container, local Ethernet test."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stack-001"))
from network import LINKS, PEERS, mac


PAIRS = tuple(pair for a, b in LINKS for pair in ((a, b), (b, a)))
TYPE = 0x88B5


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def name(n, peer):
    check((n, peer) in PAIRS, "unexpected link")
    return f"ix{n}{peer}"


def ip(*args):
    return subprocess.check_output(["/sbin/ip", *args], timeout=3)


def status():
    return dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())


def guard():
    flags = status()
    check(Path("/.dockerenv").is_file() and os.statvfs("/").f_flag & os.ST_RDONLY,
          "disposable read-only container required")
    check(int(flags["NoNewPrivs"]) == 1 and int(flags["Seccomp"]) == 2 and
          all(int(flags[k], 16) == 0x3000 for k in ("CapEff", "CapBnd")), "capability scope")
    check(all(not json.loads(ip(version, "-j", "route", "list")) for version in ("-4", "-6")),
          "external route")
    rows = json.loads(ip("-j", "addr", "show"))
    check(all(row["ifname"] == "lo" or ("UP" not in row["flags"] and not row.get("addr_info"))
              for row in rows), "external address or active link")
    check(not {r["ifname"] for r in rows}.intersection(name(*pair) for pair in PAIRS), "existing fixture link")


def carrier(n, peer, expected):
    end = time.monotonic() + 2
    path = Path("/sys/class/net") / name(n, peer) / "carrier"
    while int(path.read_text()) != expected:
        check(time.monotonic() < end, "link state timeout")
        time.sleep(0.01)


def check_no_ip():
    rows = json.loads(ip("-j", "addr", "show"))
    for n, peer in PAIRS:
        row, = [r for r in rows if r["ifname"] == name(n, peer)]
        check(row["addr_info"] == [] and row["mtu"] == 1500 and row["address"] == mac(n).hex(":"),
              "unexpected link configuration")
    check(all(not json.loads(ip(version, "-j", "route", "list")) for version in ("-4", "-6")),
          "unexpected route")


@contextmanager
def isolated_links():
    guard()
    created = []
    try:
        for a, b in LINKS:
            ip("link", "add", name(a, b), "type", "veth", "peer", "name", name(b, a))
            created.append(name(a, b))
        for n, peer in PAIRS:
            dev = name(n, peer)
            ip("link", "set", "dev", dev, "addrgenmode", "none")
            ip("link", "set", "dev", dev, "address", mac(n).hex(":"))
            ip("link", "set", "dev", dev, "up")
        for pair in PAIRS:
            carrier(*pair, 1)
        check_no_ip()
        yield
    finally:
        for dev in reversed(created):
            ip("link", "del", dev)
        guard()


def channel(n, peer):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(TYPE))
    try:
        sock.bind((name(n, peer), TYPE))
        sock.settimeout(3)
        return sock
    except BaseException:
        sock.close()
        raise


def incoming(sock, n, peer):
    raw, where = sock.recvfrom(1515)
    check(where[0:2] == (name(n, peer), TYPE) and where[2] in (0, 1), "unexpected ingress")
    check(14 <= len(raw) <= 1514 and raw[6:12] == mac(peer) and raw[12:14] == b"\x88\xb5",
          "wrong Ethernet envelope")
    return raw
