"""Private Linux Ethernet pairs between each fixture slot and the test issuer."""
from contextlib import contextmanager
import json
from pathlib import Path
import socket
import time

from link_record import AUTHORITY, PEERS, mac
from links import TYPE, check, check_no_ip, ip


def device(n, issuer=False):
    check(n in PEERS, "slot")
    return ("iba" if issuer else "ibc")+str(n)


def devices():
    for n in PEERS:
        for issuer in (False, True):
            yield device(n, issuer), mac(AUTHORITY if issuer else n)


def audit_links():
    check_no_ip()
    rows = {r["ifname"]:r for r in json.loads(ip("-j", "addr", "show"))}
    for dev, address in devices():
        row = rows[dev]
        check(not row["addr_info"] and row["mtu"] == 1500 and row["address"] == address.hex(":"),
              "bootstrap link")


@contextmanager
def boot_links():
    created = []
    try:
        for n in PEERS:
            ip("link", "add", device(n), "type", "veth", "peer", "name", device(n, True))
            created.append(device(n))
        for dev, address in devices():
            ip("link", "set", "dev", dev, "addrgenmode", "none")
            ip("link", "set", "dev", dev, "address", address.hex(":"))
            ip("link", "set", "dev", dev, "up")
        for dev, _ in devices():
            end = time.monotonic()+2
            while (Path("/sys/class/net")/dev/"carrier").read_text().strip() != "1":
                check(time.monotonic() < end, "no bootstrap carrier")
                time.sleep(0.01)
        audit_links()
        yield
    finally:
        for dev in reversed(created):
            ip("link", "del", dev)


def channel(n, issuer=False):
    handle = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(TYPE))
    try:
        handle.bind((device(n, issuer), TYPE))
        handle.settimeout(3)
        return handle
    except BaseException:
        handle.close()
        raise


def receive(sock, n, issuer=False):
    raw, sender = sock.recvfrom(1515)
    check(sender[:3] == (device(n, issuer), TYPE, 0) and 60 <= len(raw) <= 1514, "unexpected link")
    return raw


def counters():
    fields = ("tx_packets", "tx_bytes", "rx_packets", "rx_bytes", "tx_dropped", "rx_dropped")
    return {dev: [int((Path("/sys/class/net")/dev/"statistics"/key).read_text()) for key in fields]
            for dev, _ in devices()}
