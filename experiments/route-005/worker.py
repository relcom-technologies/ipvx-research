"""ROUTE-005. A single BCP participant, local timers and inherited link sockets."""
from collections import Counter, deque
from contextlib import ExitStack, closing
import json
from pathlib import Path
import secrets
import select
import socket
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile5 import (END, NOW, PEER_LINKS, PEERS, PICKS, PROFILE, REPORT_DOMAIN, WAVES,
                      canonical, check, connection, edge, elapsed, mac, message, payload, view)
from topology import LINKS
from mesh import drop
from bcp import build
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, digest, ethernet, uint
from runners.bcp02.routes import advertise
from select_path import choose


def outgoing(n, destination):
    """Static export policy only. The suffix must come from an adjacent speaker."""
    return [p for p in PEER_LINKS[n] if ((n, p) in LINKS) == (destination == 1)]


def timers(n):
    jobs = []
    for peer in outgoing(n, 1):
        inbound = [a for a, b in LINKS if b == peer]
        jobs.append((100_000+1_400_000*inbound.index(n), "hello", peer))
    if n in (1, 2):
        jobs.extend((at, "advertise", j) for j, at in enumerate(WAVES))
        jobs.extend((at, "send", j) for j, at in enumerate(PICKS))
    return deque(sorted(jobs))


def public_keys(sign, decrypt):
    return [k.public_key().public_bytes_raw().hex() for k in (sign, decrypt)]


def clock():
    return time.monotonic_ns()//1000


class Speaker:
    core_type = Core

    def __init__(self, n, keys, ports, config, journal):
        self.n, self.ports = n, ports
        self.sign, decrypt = keys
        check(set(config) == {"origin", "roster", "quiet"} and type(config["origin"]) is int
              and type(config["quiet"]) is bool and (not config["quiet"] or n in (3, 23)),
              "invalid local setup")
        self.origin = config["origin"]
        state = view(config["roster"])
        check(config["roster"][n-1] == public_keys(*keys), "unbound private key")
        self.core = self.core_type(PROFILE, n, mac(n), state, journal,
                                   decryption_key=decrypt if n <= 2 else None)
        self.snapshot = state.packet
        self.me = self.snapshot.nodes[n]
        self.point = self.snapshot.checkpoint
        self.log = dict(schema="ROUTE-005/node/1", node=n, checkpoint=self.point.encode().hex(),
                        quiet=config["quiet"], events=[])
        self.seq, self.received = Counter(), Counter()
        self.sessions = {}

    def us(self):
        return clock()-self.origin

    def event(self, at, *args):
        check(0 <= at < END and len(self.log["events"]) < 512, "event bound")
        self.log["events"].append([at, *args])

    def next_sequence(self, peer):
        self.seq[peer] += 1
        return self.seq[peer]

    def tx(self, peer, frame):
        raw = ethernet(b"\xff"*6 if frame.kind == 1 else mac(peer), mac(self.n), frame.encode())
        at = self.us()
        if frame.kind == 1:
            self.core.sent_hello(frame, at/1e6)
        elif frame.kind == 2:
            self.core.sent_challenge(frame, at/1e6)
        elif frame.kind == 3:
            self.core.sent_confirm(frame, **elapsed(at))
            self.sessions[peer] = frame.fields["session"]
        self.event(at, "tx", peer, digest(raw).hex())
        check(self.ports[peer].send(raw) == len(raw), "short send")

    def hello(self, peer):
        self.tx(peer, build.hello(PROFILE, self.n, self.me.epoch, secrets.token_bytes(32),
                                  self.point, self.me.roles, mac(self.n), self.sign))

    def export(self, suffix=None, received_hash=None):
        check(set(self.sessions) == set(self.ports), "incomplete local sessions")
        options = {}
        if suffix is None:
            dest = self.n
        else:
            f = suffix.fields
            dest = f["path"][-1]
            self.received[f["path"]] += 1
            options = dict(suffix=suffix, edge=(edge(self.n, f["path"][0]), 1),
                           view=self.core.state)
        for peer in outgoing(self.n, dest):
            if suffix is not None and self.log["quiet"] and self.received[f["path"]] == 2:
                self.event(self.us(), "omit", peer, received_hash)
                continue
            if suffix is None:
                nonce, issued = secrets.token_bytes(32), elapsed(self.us())["now"]
            else:
                nonce, issued = f["nonce"], f["issued"]
            frame = advertise(PROFILE, self.point, self.me, self.sign, self.sessions[peer],
                              self.next_sequence(peer), nonce, issued, issued+30, **options)
            self.tx(peer, frame)

    def send(self, j, kind=5):
        a, b = self.n, 3-self.n
        origin = a if kind == 5 else b
        m, data = message(origin, j), payload(origin, j)
        rh = digest(data)
        plain = data if kind == 5 else build.receipt_plaintext(origin, m, rh, 1)
        rule = connection(a, b)
        at = self.us()
        args = elapsed(at)
        up = {p: {sid} for p, sid in self.sessions.items()}
        count = len({r.fields["path"] for r in self.core.routes(**args)
                     if r.fields["path"][-1] == b})
        try:
            route = choose(self.core, destination=b, connection=(rule, 1), up=up,
                           traffic=kind-5, size=len(plain)+16, **args)
        except Reject as err:
            check(err.code == "NO_AUTHORIZED_ROUTE" and kind == 5 and not count,
                  "unexpected route refusal")
            self.event(at, "choose", j, kind, [], 0, count)
            return
        self.event(at, "choose", j, kind, list(route.nodes), route.cost, count)
        if kind == 5:
            self.core.journal.remember_request(a, b, m, rh, data)
        target = self.snapshot.nodes[b]
        peer = route.nodes[1]
        issued = args["now"]
        frame = build.packet(PROFILE, kind, self.point, self.me, target,
                             self.snapshot.connections[rule], m, secrets.token_bytes(32),
                             plain, route.nodes, route.edges, route.session,
                             self.next_sequence(peer), 0, self.sign, self.sign,
                             X25519PublicKey.from_public_bytes(target.encryption_key),
                             issued=issued, expires=issued+60, request_hash=rh)
        self.tx(peer, frame)

    def deliver(self, result):
        k, f = result.frame.kind, result.frame.fields
        origin = f["source"] if k == 5 else self.n
        j, = [i for i in range(len(PICKS)) if f["message"] == message(origin, i)]
        request = payload(origin, j)
        plain = (request if k == 5 else
                 build.receipt_plaintext(origin, f["message"], digest(request), 1))
        check(result.disposition == ("NEW" if k == 5 else "RECEIPT") and
              result.plaintext == plain, "endpoint mismatch")
        self.event(self.us(), "deliver", j, k, digest(plain).hex(), result.disposition)
        if k == 5:
            self.send(j, 6)

    def omit_ingress(self, at, peer, raw):
        return False

    def receive_from(self, peer, raw, **clock):
        return self.core.receive(raw, **clock)

    def rx(self, peer):
        raw, addr = self.ports[peer].recvfrom(1515)
        at = self.us()
        check(addr[0] == f"r{self.n}p{peer}" and addr[1] == 0x88b5 and
              addr[2] in (0, 1) and raw[6:12] == mac(peer), "unexpected ingress")
        h = digest(raw).hex()
        self.event(at, "rx", peer, h)
        if self.omit_ingress(at, peer, raw):
            self.event(self.us(), "loss", peer, h)
            return
        result = self.receive_from(peer, raw, **elapsed(at))
        frame = result.frame
        f = frame.fields
        if result.action == "PENDING_CHALLENGE":
            check(f["node"] == peer, "wrong hello")
            transcript = (uint(peer, 32)+uint(self.n, 32)+uint(1, 8)*2+f["nonce"]+
                          secrets.token_bytes(32)+mac(peer)+mac(self.n)+self.point.encode()+
                          bytes([f["roles"], self.me.roles, 0, 0])+uint(NOW+200, 8))
            self.tx(peer, build.handshake(PROFILE, 2, transcript, self.sign))
        elif result.action == "CONFIRM_SESSION":
            self.tx(peer, build.handshake(PROFILE, 3, frame.body[:248], self.sign))
        elif result.action == "ADMIT_SESSION":
            self.sessions[peer] = f["session"]
        elif result.action == "CACHE_ROUTE":
            if self.n > 2:
                self.export(frame, h)
        elif result.action == "FORWARD":
            check(self.n > 2 and result.plaintext is None, "unexpected relay role")
            i = f["path"].index(self.n)
            nxt = f["path"][i+1]
            self.tx(nxt, build.rewrap(frame, self.sessions[nxt], self.next_sequence(nxt), i,
                                      self.sign))
        elif result.action == "DELIVER":
            self.deliver(result)
        else:
            raise ValueError("unexpected BCP disposition")

    def run(self):
        jobs = timers(self.n)
        by_sock = {s: peer for peer, s in self.ports.items()}
        while (now := self.us()) < END:
            if jobs and now >= jobs[0][0]:
                at, kind, arg = jobs.popleft()
                check(now-at <= 250_000, "missed timer")
                if kind == "hello":
                    self.hello(arg)
                elif kind == "advertise":
                    self.export()
                else:
                    self.send(arg)
                continue
            due = jobs[0][0] if jobs else END
            for port in select.select(list(by_sock), [], [], (due-now)/1e6)[0]:
                self.rx(by_sock[port])
        check(not jobs and set(self.sessions) == set(self.ports), "unfinished setup")

    def save(self):
        self.log["signature"] = self.sign.sign(REPORT_DOMAIN+canonical(self.log)).hex()
        with Path(f"/tmp/node-{self.n}.json").open("xb") as file:
            file.write(canonical(self.log)+b"\n")


def main():
    drop()
    n = int(sys.argv[1])
    check(n in PEERS, "unknown node")
    keys = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
    with ExitStack() as stack:
        ports = {}
        for peer, fd in zip(PEER_LINKS[n], sys.argv[2:], strict=True):
            s = stack.enter_context(socket.socket(fileno=int(fd)))
            check(s.family == socket.AF_PACKET and s.type == socket.SOCK_RAW and
                  s.getsockname()[:2] == (f"r{n}p{peer}", 0x88b5), "unbound port")
            s.setblocking(False)
            ports[peer] = s
        print(canonical(public_keys(*keys)).decode("ascii"), flush=True)
        setup = sys.stdin.buffer.readline(16_384)
        check(setup.endswith(b"\n") and not sys.stdin.buffer.read(1), "unexpected startup input")
        sys.stdin.close()
        actor = Speaker(n, keys, ports, json.loads(setup), stack.enter_context(closing(Journal())))
        check(actor.us() < 0, "late startup")
        print("READY", flush=True)
        sys.stdout.close()
        try:
            actor.run()
        finally:
            actor.save()


if __name__ == "__main__":
    main()
