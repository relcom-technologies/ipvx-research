"""CONTENT-003 issuer. Only inherited BOOTSTRAP-002 ports and a fixed stdin fixture."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/name) for name in ("bootstrap-002", "bootstrap-003", "interop-004")]
from boot_links import TYPE, check, device, receive
from actor import audit, drop_privileges
from check_port import DIGEST
from link_record import Invitation, question, wrap
from local_pins import parse

SLOTS = ((1, 2), (2, 12), (4, 32))


def restrict(event, args):
    audit(event, args)
    if event in ("os.posix_spawn", "os.forkpty", "os.spawn"):
        raise RuntimeError("no issuer children")


def issue(case, marker, ports, rows):
    count = 0

    def send(n, raw):
        nonlocal count
        check(ports[n].send(raw) == len(raw), "short issuer frame")
        count += 1

    nonces = set()
    for n, index in SLOTS:
        row = rows[index-1]
        check((row["slot"], row["id"]) == (n, index), "issuer slot")
        pins = parse(bytes.fromhex(row["local"]))
        invitation = Invitation(n, pins.devices[n-1], profile=pins.profile)
        nonce = question(n, invitation.request, expected_profile=pins.profile)[-32:]
        check(nonce not in nonces, "repeated challenge")
        nonces.add(nonce)
        send(n, invitation.request)
        invitation.consume(receive(ports[n], n, True))

        send(n, bytes.fromhex(row["old"]))
        send(n, wrap(n, bytes.fromhex(row["events"][1]["proof"])))
        successor = bytes.fromhex(row["events"][0]["successor"])
        if case == "bad" and n == 2:
            send(n, successor[:-1]+bytes([successor[-1] ^ 1]))
            return count
        send(n, successor)

    if case == "cut":
        fork = rows[35]
        check((fork["slot"], fork["id"]) == (4, 36), "conflict slot")
        check(os.read(marker, 1) == b"!", "missing cut marker")
        send(4, wrap(4, bytes.fromhex(fork["events"][1]["proof"])))
    return count


def run(case, marker, *descriptors):
    drop_privileges()
    check(case in ("page", "cut", "bad") and len(descriptors) == len(SLOTS), "issuer arguments")
    marker = int(marker)
    fds = tuple(map(int, descriptors))
    check(len(set(fds)) == len(fds) and min(fds) > 2, "issuer descriptors")
    if case == "cut":
        check(marker > 2 and marker not in fds, "issuer marker")
    with ExitStack() as stack:
        ports = {}
        for (n, _), fd in zip(SLOTS, fds, strict=True):
            sock = stack.enter_context(socket.socket(fileno=fd))
            sock.set_inheritable(False)
            check(sock.family == socket.AF_PACKET and sock.type == socket.SOCK_RAW and
                  sock.getsockname()[:2] == (device(n, True), TYPE), "unexpected issuer link")
            sock.settimeout(3)
            ports[n] = sock
        sys.addaudithook(restrict)
        data = sys.stdin.buffer.read(1_000_001)
        check(len(data) <= 1_000_000 and sha256(data).hexdigest() == DIGEST, "issuer fixture")
        return issue(case, marker, ports, json.loads(data)["cases"])


if __name__ == "__main__":
    print(run(*sys.argv[1:]))
