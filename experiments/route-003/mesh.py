"""ROUTE-003. Serial actors with prebound Linux veth sockets and passive taps."""
from collections import Counter, deque
from contextlib import ExitStack, closing
import ctypes
import json
from pathlib import Path
import secrets
import socket
from struct import pack
import sys
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from topology import (CUT, LINKS, NOW, PAIRS, PATHS, PEERS, PEER_LINKS, PROFILE,
                      check, connection, edge, encrypt, handshakes, mac, path,
                      payload, region, sign, state, tag)
from bcp import build
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, digest, ethernet, uint
from runners.bcp02.routes import advertise
from select_path import choose


def drop():
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    data = (ctypes.c_uint32 * 6)()
    check(ctypes.CDLL(None).capset(header, data) == 0, "cannot drop capabilities")
    flags = dict(s.split(":", 1) for s in Path("/proc/self/status").read_text().splitlines())
    check(int(flags["NoNewPrivs"]) == 1 and
          all(int(flags[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh")), "actor capabilities")


def elapsed(us):
    return dict(now=NOW+us//1_000_000, monotonic=us/1_000_000, clock_trusted=True)


def fresh_core(n, stack):
    journal = stack.enter_context(closing(Journal()))
    return Core(PROFILE, n, mac(n), state(), journal, decryption_key=encrypt(n) if n < 3 else None)


class Circuit:
    def __init__(self, descriptors, stack):
        self.ports, self.taps = {}, {}
        pairs = [(group, p) for group in (self.ports, self.taps) for p in PAIRS]
        for (group, pair), fd in zip(pairs, descriptors, strict=True):
            s = stack.enter_context(socket.socket(fileno=int(fd)))
            s.set_inheritable(False)
            check(s.family == socket.AF_PACKET and s.type == socket.SOCK_RAW and
                  s.getsockname()[:2] == (self.name(*pair), 0x88b5), "descriptor")
            s.settimeout(3)
            group[pair] = s
        self.out = stack.enter_context(Path("transfer.pcap").open("xb"))
        self.out.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.last = 0
        self.wall = []

    def begin(self, origin):
        self.origin = origin
        return time.time_ns()//1000-(time.monotonic_ns()-origin)//1000

    @staticmethod
    def name(n, peer):
        return f"r{n}p{peer}"

    def up(self, n, peer):
        filename = Path("/sys/class/net")/self.name(n, peer)/"carrier"
        return int(filename.read_text()) == 1

    def hop(self, a, b, raw):
        def read(group):
            wire, address = group[b, a].recvfrom(1515)
            check(address[:2] == (self.name(b, a), 0x88b5) and address[2] in (0, 1), "ingress")
            return wire
        check(self.ports[a, b].send(raw) == len(raw), "short send")
        tap = read(self.taps)
        # Anchor PCAP once. Use the same elapsed clock as admission and
        # record the raw wall reading separately, including any regression.
        stamp = self.anchor+(time.monotonic_ns()-self.origin)//1000
        self.wall.append(time.time_ns()//1000)
        check(stamp > self.last, "tap time")
        self.last = stamp
        self.out.write(pack("<IIII", *divmod(stamp, 1000000), len(tap), len(tap))+tap)
        self.out.flush()
        incoming = read(self.ports)
        check(incoming == tap == raw, "capture mismatch")
        return incoming

    def cut(self):
        print("CUT", flush=True)
        check(sys.stdin.readline() == "DOWN\n", "supervisor")
        check(all(not self.up(*p) for p in CUT), "no carrier loss")


def occupancy(cores):
    rows = {}
    for n, core in cores.items():
        rows[str(n)] = dict(region=region(n), sessions=len(core._sessions),
                            routes=len(core._routes), encoded_bytes=sum(map(len, core._routes)))
    return rows


def counterfactual(core, up, when):
    # A separate read-only comparison under the original policy. Never
    # roll back the saved view or journal of the receiver being tested.
    with closing(Journal()) as journal:
        control = Core(PROFILE, core.local_nft, core.local_mac, state(), journal)
        control._routes = core._routes.copy()
        control._sessions = core._sessions.copy()
        return choose(control, destination=3-core.local_nft, up=up, traffic=0, size=224,
                      connection=(connection(core.local_nft, 3-core.local_nft), 1), **elapsed(when))


class Trial:
    def __init__(self, source, circuit, stack):
        self.source = source
        self.circuit = circuit
        self.cores = {n: fresh_core(n, stack) for n in PEERS}
        self.signers = {n: sign(n) for n in PEERS}
        self.session = {}
        self.sequence = Counter()
        self.snap = state().packet
        self.frames, self.observed, self.deliveries, self.updates = [], [], [], []
        self.report = dict(schema="ROUTE-003/1", source=source, profile=PROFILE.hex(),
                           checkpoint=self.snap.checkpoint.encode().hex(), frames=self.frames,
                           observed_us=self.observed, packets=self.deliveries, updates=self.updates)
        self.start = time.monotonic_ns()
        self.circuit.anchor = self.circuit.begin(self.start)
        self.report.update(anchor_us=self.circuit.anchor, wall_us=self.circuit.wall)

    def us(self):
        return (time.monotonic_ns()-self.start)//1000

    def seq(self, a, b):
        self.sequence[a, b] += 1
        return self.sequence[a, b]

    def transmit(self, a, b, frame, expected):
        target = b"\xff"*6 if frame.kind == 1 else mac(b)
        sent = ethernet(target, mac(a), frame.encode())
        raw = self.circuit.hop(a, b, sent)
        now = self.us()
        self.observed.append(now)
        self.frames.append([a, b, len(raw)])
        decision = self.cores[b].receive(raw, **elapsed(now))
        check(decision.action == expected, f"expected {expected}")
        return decision

    def establish(self, a, b):
        x, y = self.snap.nodes[a], self.snap.nodes[b]
        h = build.hello(PROFILE, a, 1, secrets.token_bytes(32), self.snap.checkpoint,
                        x.roles, mac(a), self.signers[a])
        self.cores[a].sent_hello(h, self.us()/1e6)
        hello = self.transmit(a, b, h, "PENDING_CHALLENGE").frame
        transcript = (uint(a, 32)+uint(b, 32)+uint(1, 8)*2+hello.fields["nonce"]+
                      secrets.token_bytes(32)+mac(a)+mac(b)+self.snap.checkpoint.encode()+
                      bytes([x.roles, y.roles, 0, 0])+uint(NOW+200, 8))
        challenge = build.handshake(PROFILE, 2, transcript, self.signers[b])
        self.cores[b].sent_challenge(challenge, self.us()/1e6)
        reply = self.transmit(b, a, challenge, "CONFIRM_SESSION").frame
        confirm = build.handshake(PROFILE, 3, reply.body[:248], self.signers[a])
        self.cores[a].sent_confirm(confirm, **elapsed(self.us()))
        accepted = self.transmit(a, b, confirm, "ADMIT_SESSION")
        self.session[a, b] = self.session[b, a] = accepted.frame.fields["session"]

    def propagate(self, destination):
        # The export policy is local to each vertex. A relay learns the
        # whole signed suffix on its receive socket, never from PATHS.
        export = LINKS if destination == 1 else tuple((b, a) for a, b in LINKS)
        todo = deque([(destination, None)])
        while todo:
            a, suffix = todo.popleft()
            for start, b in export:
                if a != start:
                    continue
                args = {}
                if suffix is None:
                    nonce = secrets.token_bytes(32)
                    issued = elapsed(self.us())["now"]
                else:
                    f = suffix.fields
                    nonce, issued = f["nonce"], f["issued"]
                    args = dict(suffix=suffix, edge=(edge(a, f["path"][0]), 1),
                                view=self.cores[a].state)
                frame = advertise(PROFILE, self.snap.checkpoint, self.snap.nodes[a], self.signers[a],
                                  self.session[a, b], self.seq(a, b), nonce, issued, issued+30, **args)
                got = self.transmit(a, b, frame, "CACHE_ROUTE")
                todo.append((b, got.frame))

    def up(self, n):
        return {peer: {self.session[n, peer]} for peer in PEER_LINKS[n] if self.circuit.up(n, peer)}

    def route(self, n, size, traffic):
        return choose(self.cores[n], destination=3-n, connection=(connection(n, 3-n), 1),
                      up=self.up(n), traffic=traffic, size=size, **elapsed(self.us()))

    def refused(self, n, size):
        try:
            self.route(n, size, 0)
        except Reject as err:
            check(err.code == "NO_AUTHORIZED_ROUTE", "unexpected rejection")
            return err.code
        raise ValueError("unexpected path")

    def send(self, base, j, receipt=False):
        a = 3-self.source if receipt else self.source
        b = 3-a
        message = tag("message", self.source, j)
        data = payload(self.source, j)
        rh = digest(data)
        plain = build.receipt_plaintext(self.source, message, rh, 1) if receipt else data
        kind = 6 if receipt else 5
        route = self.route(a, len(plain)+16, kind-5)
        picked = self.us()
        check(route.nodes == path(base, j, a) and route.cost == (7 if base == 3 else 14)+j,
              "route choice")
        if not receipt:
            self.cores[a].journal.remember_request(a, b, message, rh, data)
        issued = elapsed(self.us())["now"]
        frame = build.packet(PROFILE, kind, self.snap.checkpoint, self.snap.nodes[a], self.snap.nodes[b],
                             self.snap.connections[connection(a, b)], message, secrets.token_bytes(32),
                             plain, route.nodes, route.edges, route.session, self.seq(a, route.nodes[1]),
                             0, self.signers[a], self.signers[a],
                             X25519PublicKey.from_public_bytes(self.snap.nodes[b].encryption_key),
                             issued=issued, expires=issued+60, request_hash=rh)
        for i, (src, dst) in enumerate(zip(route.nodes, route.nodes[1:])):
            decision = self.transmit(src, dst, frame, "DELIVER" if dst == b else "FORWARD")
            f = decision.frame
            if dst != b:
                check(decision.plaintext is None, "plaintext at relay")
                peer = f.fields["path"][i+2]
                frame = build.rewrap(f, self.session[dst, peer], self.seq(dst, peer),
                                     i+1, self.signers[dst])
        delivered = self.us()
        expected = "RECEIPT" if receipt else "DUPLICATE" if base == 23 and j == 0 else "NEW"
        check(decision.plaintext == plain and decision.disposition == expected, "delivery")
        self.deliveries.append(dict(path=list(route.nodes), cost=route.cost, kind=kind,
                                    picked_us=picked, delivered_us=delivered, disposition=expected,
                                    plaintext_sha256=digest(plain).hex()))

    def run(self):
        for i, pairs in enumerate(handshakes()):
            if i:
                time.sleep(1.02)
            for a, b in pairs:
                self.establish(a, b)
        self.propagate(2)
        self.propagate(1)
        self.report["occupancy"] = occupancy(self.cores)
        for n in (1, 2):
            candidates = self.cores[n].routes(**elapsed(self.us()))
            check([(n,)+f.fields["path"] for f in candidates] ==
                  [p if n == 1 else p[::-1] for p in PATHS], "all paths")
        self.report["too_large"] = self.refused(self.source, 225)
        self.send(3, 0)
        self.report["cut_requested_us"] = self.us()
        self.circuit.cut()
        down = self.report["both_down_us"] = self.us()
        for j in range(6):
            self.send(23, j)
            self.send(23, j, receipt=True)
            if j == 0:
                check(self.deliveries[1]["picked_us"]-down <= 1_000_000 and
                      self.deliveries[2]["delivered_us"]-down <= 2_000_000, "failover deadline")
            updated = state(j+1)
            for core in self.cores.values():
                core.state = updated
            self.updates.append(dict(at_us=self.us(), latest=updated.latest.checkpoint.encode().hex()))
        self.report["refusals"] = [self.refused(n, 224) for n in (1, 2)]
        control_time = self.us()
        self.report["control_us"] = control_time
        self.report["without_withdrawals"] = []
        for n in (1, 2):
            alternative = counterfactual(self.cores[n], self.up(n), control_time)
            check(alternative.nodes == path(23, 0, n), "expired backup")
            self.report["without_withdrawals"].append(list(alternative.nodes))
        check(control_time-self.observed[156] < 5_000_000 and len(self.frames) == 383,
              "expired trial or frame count")
        return self.report


def main():
    check(Path.cwd() == Path("/tmp") and len(sys.argv) == 210 and sys.argv[1] in ("1", "2"), "context")
    drop()
    with ExitStack() as stack:
        circuit = Circuit(sys.argv[2:], stack)
        trial = Trial(int(sys.argv[1]), circuit, stack)
        result = trial.run()
        with Path("decisions.json").open("x") as out:
            print(json.dumps(result, sort_keys=True, indent=2), file=out)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
