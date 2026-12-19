"""Start with local pins only. Read signed state on private Ethernet links."""
from contextlib import ExitStack
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import socket
from struct import pack
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"content-001"))
from page_peer import A, B, S, T, Circuit, Linked, check, drop_privileges, equal, fetch
from recover import channel, seed as write_seed, PENDING, response, Source
from boot_links import device, receive
from links import TYPE
from network import EPOCH, NameFailure
from link_record import respond, unwrap
from generate import DEVICES, signing
from rotate import plan, initial_view, certificate, successor_view

SLOTS = (A, B, S)


@dataclass
class State:
    policy: object
    old: bytes
    proof: bytes
    update: bytes
    first: object
    change: object


class Bootstrap:
    def __init__(self, stack, descriptors, marker):
        self.marker = marker
        self.stamp = 0
        self.sockets = {}
        self.file = stack.enter_context(Path("boot.pcap").open("xb"))
        self.file.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        order = [(n, False, False) for n in SLOTS]
        order += [(n, issuer, True) for n in range(1, 5) for issuer in (False, True)]
        for (n, issuer, tap), fd in zip(order, descriptors, strict=True):
            sock = stack.enter_context(socket.socket(fileno=int(fd)))
            sock.set_inheritable(False)
            check(sock.family == socket.AF_PACKET and sock.type == socket.SOCK_RAW and
                  sock.getsockname()[:2] == (device(n, issuer), TYPE), "bootstrap descriptor")
            sock.settimeout(4)
            self.sockets[n, issuer, tap] = sock

    def capture(self, n, issuer=False):
        frame = receive(self.sockets[n, issuer, True], n, issuer)
        stamp = time.time_ns()//1000
        check(stamp > self.stamp, "capture time")
        self.stamp = stamp
        self.file.write(pack("<IIII", *divmod(stamp, 1000000), len(frame), len(frame))+frame)
        self.file.flush()
        return frame

    def read(self, n):
        actual = receive(self.sockets[n, False, False], n)
        equal(actual, self.capture(n))
        return actual

    def arrive(self, n, p):
        challenge = self.read(n)
        pair = [k.hex() for k in DEVICES[n-1]]
        reply = respond(n, challenge, pair, signing(b"device")[n-1], expected_profile=p.local.profile)
        equal(self.sockets[n, False, False].send(reply), len(reply))
        equal(self.capture(n, True), reply)
        old = self.read(n)
        first = initial_view(p, old, EPOCH)
        proof = unwrap(n, self.read(n))
        change = certificate(p, first, proof)
        return State(p, old, proof, self.read(n), first, change)


def acquire(bootstrap, config, case):
    staged = {}
    local, policy = (bytes.fromhex(config[k]) for k in ("local", "policy"))
    for n in SLOTS:
        p = plan(local, policy, n)
        equal(p.switch, T)
        v = bootstrap.arrive(n, p)
        try:
            successor_view(p, v.first, v.change, v.update, T+1)
        except NameFailure as exc:
            if case == "bad" and n == B and exc.code == "ROOT_MISMATCH":
                return p.local.profile, None
            raise
        check(case != "bad" or n != B, "damaged proof accepted")
        staged[n] = v
    equal(len({v.change.final for v in staged.values()}), 1)
    equal(len({v.change.witnesses for v in staged.values()}), 1)
    return p.local.profile, staged


class Online(Linked):
    def __init__(self, directory, row, circuit, staged):
        super().__init__(directory, row, circuit)
        self.staged = staged

    def checkpoint(self):
        equal(tuple(self.staged), SLOTS)
        v = self.staged[S]
        return v.policy, v.old, v.change, {n: x.update for n, x in self.staged.items()}


class Conflict:
    """Only provide the conflicting certificate after the second ingress."""
    def __init__(self, bootstrap, relay):
        self.boot, self.relay = bootstrap, relay

    @property
    def fork(self):
        check(self.boot.marker >= 0, "unexpected interruption")
        equal(os.write(self.boot.marker, b"!"), 1)
        proof = unwrap(S, self.boot.read(S))
        other = certificate(self.relay.policy, self.relay.first, proof)
        check(other.final != self.relay.change.final, "not a conflict")
        return proof.hex()


def activate(home, program, config, staged, stack):
    v = staged[S]
    row = dict(config, id=32, slot=S, old=v.old.hex(), commissioned=EPOCH)
    device, origin = home/"device", home/"source"
    origin.mkdir()
    write_seed(device, row)
    source = Source(origin, row)
    send = stack.enter_context(channel(program, device))
    source.commission(send)
    equal(source.probe(send, T-1), response("INITIAL", v.policy.initial.hex()))
    source.enqueue(T, proof=v.proof.hex())
    equal(source.deliver(send, T)["decision"], "WAIT_STATE")
    equal(source.probe(send, T), PENDING)
    source.enqueue(T+1, successor=v.update.hex())
    equal(source.deliver(send, T+1)["decision"], "ACTIVE")
    equal(source.probe(send, T+1), response("ACTIVE", v.change.final.hex()))
    return row, source, send


def run(worker, case, request, resource, marker, *fds):
    drop_privileges()
    check(Path.cwd() == Path("/tmp") and worker in ("python", "go") and
          case in ("page", "cut", "bad") and resource == "one.lab/" and
          re.fullmatch("[0-9a-f]{32}", request) and int(request, 16), "cold request")
    check(not (HERE.parent/"interop-004"/"cases.json").exists(), "issuer input still visible")
    check(len(fds) == len(set(fds)) == 23, "descriptor layout")
    program = ([sys.executable, "-I", "-B", HERE.parent/"bootstrap-006"/"recovery_worker.py"]
               if worker == "python" else ["/usr/local/bin/portlab", "-test.run=^TestRecoveryWorker$"])
    config = json.loads((HERE/"provision.json").read_bytes())
    equal(set(config), {"local", "policy"})
    with ExitStack() as stack:
        boot = Bootstrap(stack, fds[12:], int(marker))
        if case != "bad":
            circuit = Circuit(Path(case+".pcap"), fds[:12], stack)

        def restrict(event, args):
            if event.startswith("socket.") or event in ("os.exec", "os.fork", "os.system"):
                raise RuntimeError("only prebound Ethernet descriptors")
            if event == "subprocess.Popen":
                check([str(arg) for arg in args[1]] == list(map(str, program)), "unexpected child")

        sys.addaudithook(restrict)
        profile, staged = acquire(boot, config, case)
        if staged is None:
            equal(case, "bad")
            return dict(profile=profile.hex(), frames=[], decisions=None)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        row, source, send = activate(root, program, config, staged, stack)
        f = stack.enter_context(Online(root/"relay", row, circuit, staged))
        f.b.receive(S, f._setup(A, f.a.announce(S)))
        decisions = fetch(f, Conflict(boot, staged[S]), source, send, case, bytes.fromhex(request),
                          resource.encode("ascii"))
        equal(profile, f.relay.core.profile)
        return dict(profile=profile.hex(), frames=circuit.frames, decisions=decisions)


if __name__ == "__main__":
    print(json.dumps(run(*sys.argv[1:])))
