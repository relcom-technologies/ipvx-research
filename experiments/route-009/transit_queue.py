"""Offline transit across two changing outer links. No live interfaces."""
from collections import Counter
from contextlib import ExitStack, closing
from pathlib import Path
from secrets import token_bytes
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import router_port as port
from profile8 import (NOW, PEERS, PEER_LINKS, PROFILE, canonical, check, connection,
                      edge, elapsed, mac, message, payload, view)
from bcp import build
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import digest, ethernet, uint
from runners.bcp02.routes import advertise
from select_path import choose

SCHEMA = "IPvX/ROUTE-009/transit/1"
PATH = (1, 3, 4, 7, 13, 19, 22, 2)
OUTER = ((4, 7), (19, 13))
MODES = ("steady", "renew")


class Channel:
    """The queue receives data only. It never launches a supplier program."""

    def __init__(self, nodes=(7, 13), schema=SCHEMA):
        port.send_value(dict(schema=schema, nodes=list(nodes), profile=PROFILE.hex()))
        keys = port.document(port.line(1024))
        check(type(keys) is dict and set(keys) == set(map(str, nodes)), "registrations")
        self.public = {n: keys[str(n)] for n in nodes}
        self.ready = {}
        self.installed = {n: set() for n in self.public}

    def boot(self, roster):
        port.send_value(roster)
        for n in self.public:
            check(self.event(dict(node=n, op="boot", peer=0, us=0, frame="")) is None, "boot output")

    def call(self, node, us, peer, raw=None):
        return self.event(dict(node=node, op="hello" if raw is None else "rx", peer=peer,
                               us=us, frame="" if raw is None else raw.hex()))

    def event(self, event):
        port.send_value(event)
        reply = port.document(port.line(4096))
        port.validate(event, reply)
        node = event["node"]
        check(reply["Disposition"] == reply["Code"] == "", "unexpected refusal")
        if event["op"] == "rx" and bytes.fromhex(event["frame"])[20] in (2, 3):
            self.installed[node].add(event["peer"])
        self.ready[node] = reply["Ready"]
        check(reply["Ready"] == (len(self.installed[node]) == 2), "unexpected readiness")
        peers = PEER_LINKS[node]
        probes = sorted(p for p in peers if p not in self.installed[node]
                        and (-len(peers), node) < (-len(PEER_LINKS[p]), p))
        check(reply["Probes"] == probes, "discovery")
        if reply["Frames"]:
            frame, = reply["Frames"]
            return frame["Peer"], bytes.fromhex(frame["Frame"])
        return None


class Transit:
    def __init__(self, stack, channel, *, nodes=PATH):
        self.channel = channel
        pairs = {n: (Ed25519PrivateKey.generate(), X25519PrivateKey.generate())
                 for n in PEERS if n not in channel.public}
        self.roster = [channel.public[n] if n in channel.public else
                       [k.public_key().public_bytes_raw().hex() for k in pairs[n]] for n in PEERS]
        self.state = view(self.roster)
        self.snapshot = self.state.packet
        self.point = self.snapshot.checkpoint
        self.sign, self.core = {}, {}
        for n in nodes:
            if n in pairs:
                self.sign[n] = pairs[n][0]
                journal = stack.enter_context(closing(Journal()))
                self.core[n] = Core(PROFILE, n, mac(n), self.state, journal,
                                    decryption_key=pairs[n][1] if n in (1, 2) else None)
        self.sessions, self.sent = {}, Counter()
        self.frames, self.deliveries = [], []
        channel.boot(self.roster)

    def send(self, a, b, result, at, arrival=None):
        """Record one actual send. Delay only the matching receive call."""
        if a in self.core:
            frame = result
            core, clock = self.core[a], elapsed(at)
            if frame.kind == 1:
                core.sent_hello(frame, clock["monotonic"])
            elif frame.kind == 2:
                core.sent_challenge(frame, clock["monotonic"])
            elif frame.kind == 3:
                core.sent_confirm(frame, **clock)
                self.sessions[a, b] = frame.fields["session"]
            raw = ethernet(b"\xff"*6 if frame.kind == 1 else mac(b), mac(a), frame.encode())
        else:
            check(result is not None and result[0] == b, "missing or misdirected router output")
            raw = result[1]
        self.frames.append([at, at if arrival is None else arrival, a, b, raw.hex()])
        return raw

    def receive(self, a, b, raw, at):
        if b not in self.core:
            return self.channel.call(b, at, a, raw)
        decision = self.core[b].receive(raw, **elapsed(at))
        if decision.action == "ADMIT_SESSION":
            self.sessions[b, a] = decision.frame.fields["session"]
        return decision

    def counter(self, a, b):
        sid = self.sessions[a, b]
        self.sent[a, sid] += 1
        return sid, self.sent[a, sid]

    def begin(self, a, b, at, due):
        if a in self.core:
            hello = build.hello(PROFILE, a, 1, token_bytes(32), self.point,
                                self.snapshot.nodes[a].roles, mac(a), self.sign[a])
        else:
            hello = self.channel.call(a, at, b)
        question = self.receive(a, b, self.send(a, b, hello, at), at)
        if b in self.core:
            check(question.action == "PENDING_CHALLENGE", "expected HELLO")
            h = question.frame.fields
            transcript = (uint(a, 32) + uint(b, 32) + uint(1, 8)*2 + h["nonce"] + token_bytes(32)
                          + mac(a) + mac(b) + self.point.encode()
                          + bytes([h["roles"], self.snapshot.nodes[b].roles, 0, 0]) + uint(NOW+200, 8))
            question = build.handshake(PROFILE, 2, transcript, self.sign[b])
        return self.send(b, a, question, at, due)

    def complete(self, a, b, raw, at, replacing):
        confirm = self.receive(b, a, raw, at)
        if a in self.core:
            check(confirm.action == "CONFIRM_SESSION", "expected CHALLENGE")
            confirm = build.handshake(PROFILE, 3, confirm.frame.body[:248], self.sign[a])
        result = self.receive(a, b, self.send(a, b, confirm, at), at)
        if replacing:
            direct = self.receive(b, a, self.send(b, a, result, at), at)
            f = direct.frame.fields
            check(direct.action == "CACHE_ROUTE" and f["sequence"] == 1 and f["path"] == (b,)
                  and f["session"] == self.sessions[a, b] and f["expires"] == f["issued"]+2,
                  "missing short return")
        elif b in self.core:
            check(result.action == "ADMIT_SESSION", "missing session")
        else:
            check(result is None, "unexpected return on first install")

    def announce(self, path, at):
        issued, nonce = elapsed(at)["now"], token_bytes(32)
        result = None
        for i, (a, b) in enumerate(zip(path, path[1:])):
            if a in self.core:
                options = {} if not i else dict(suffix=result.frame, edge=(edge(a, path[i-1]), 1),
                                                view=self.state)
                result = advertise(PROFILE, self.point, self.snapshot.nodes[a], self.sign[a],
                                   *self.counter(a, b), nonce, issued, issued+30, **options)
            result = self.receive(a, b, self.send(a, b, result, at), at)
        check(result.action == "CACHE_ROUTE" and result.frame.fields["path"] == path[-2::-1],
              "endpoint missing complete announcement")

    def packet(self, path, kind, msg, request, plain, at):
        a, b = path[0], path[-1]
        rule = connection(a, b)
        selected = choose(self.core[a], destination=b, connection=(rule, 1),
                          up={path[1]: {self.sessions[a, path[1]]}}, traffic=kind-5,
                          size=len(plain)+16, **elapsed(at))
        check(selected.nodes == path, "unexpected selected route")
        if kind == 5:
            self.core[a].journal.remember_request(a, b, msg, request, plain)
        return self.emit(selected, kind, msg, request, plain, at)

    def emit(self, selected, kind, msg, request, plain, at):
        path = selected.nodes
        a, b = path[0], path[-1]
        rule = connection(a, b)
        check(selected.session == self.sessions[a, path[1]], "first hop session")
        dst = self.snapshot.nodes[b]
        issued = elapsed(at)["now"]
        return build.packet(PROFILE, kind, self.point, self.snapshot.nodes[a], dst,
                            self.snapshot.connections[rule], msg, token_bytes(32), plain, path,
                            selected.edges, *self.counter(a, path[1]), 0, self.sign[a], self.sign[a],
                            X25519PublicKey.from_public_bytes(dst.encryption_key), issued=issued,
                            expires=issued+60, request_hash=request)

    def exchange(self, origin, j, at, hold=None, release=None):
        """Suspend after the central send, keeping the original frame bytes."""
        data, msg = payload(origin, j), message(origin, j)
        request = digest(data)
        receipt = build.receipt_plaintext(origin, msg, request, 2, request)
        path = PATH if origin == 1 else PATH[::-1]
        for kind, plain in ((5, data), (6, receipt)):
            result = self.packet(path, kind, msg, request, plain, at)
            for i, (a, b) in enumerate(zip(path, path[1:])):
                if i and a in self.core:
                    check(result.action == "FORWARD" and result.plaintext is None, "relay decision")
                    result = build.rewrap(result.frame, *self.counter(a, b), i, self.sign[a])
                defer = i == 3 and kind == hold
                raw = self.send(a, b, result, at, release if defer else None)
                if defer:
                    yield kind
                    at = release
                result = self.receive(a, b, raw, at)
            check(result.action == "DELIVER" and result.plaintext == plain and
                  result.disposition == ("NEW" if kind == 5 else "RECEIPT"), "delivery mismatch")
            self.deliveries.append([origin, j, kind, at, digest(plain).hex()])
            path = path[::-1]
            if kind == 5 and hold:
                yield "delivered"

    def run(self, mode):
        for a, b in ((3, 1), (3, 4), (4, 7), (7, 13), (22, 19), (22, 2), (19, 13)):
            at = 1250000 if (a, b) == (19, 13) else 100000
            self.complete(a, b, self.begin(a, b, at, at), at, False)
        check(all(self.channel.ready.values()), "incomplete links")
        for i in range(24):
            at = 2500000 + i*1000000
            for path in (PATH, PATH[::-1]):
                self.announce(path, at-125000)
            pending = {}
            if mode == "renew":
                for pos, (a, b) in enumerate(OUTER):
                    due = at + (250000 if pos == i % 2 else 375000)
                    pending[due] = (a, b, self.begin(a, b, at, due))
            hold = 5 + i % 2
            queued = [self.exchange(n, 2*i, at+125000, hold, at+500000) for n in (1, 2)]
            # Do not let a receipt overtake a DATA travelling in the
            # same direction. Deliver both requests before either reply.
            if hold == 6:
                for leg in queued:
                    check(next(leg) == "delivered", "missing request before receipt")
            for leg in queued:
                check(next(leg) == hold, "wrong held direction")
            for due, exchange in sorted(pending.items()):
                self.complete(*exchange, due, True)
            if hold == 5:
                for leg in queued:
                    check(next(leg) == "delivered", "missing request after delay")
            for leg in queued:
                check(next(leg, None) is None, "packet held twice")
            for n in (1, 2):
                check(next(self.exchange(n, 2*i+1, at+625000), None) is None, "unexpected pause")
        check(len(self.deliveries) == 192, "incomplete exchanges")
        return dict(schema=SCHEMA, mode=mode, roster=self.roster, frames=self.frames)


def run(mode, path):
    check(mode in MODES and not path.exists() and not path.is_symlink(), "new recording required")
    with ExitStack() as stack:
        trial = Transit(stack, Channel())
        data = trial.run(mode)
        raw = canonical(data)+b"\n"
        with path.open("xb") as out:
            out.write(raw)
        port.send_value(dict(done=True, mode=mode, frames=len(trial.frames), exchanges=96,
                             delivery=digest(canonical(trial.deliveries)).hex(),
                             evidence=digest(raw).hex()))


if __name__ == "__main__":
    check(len(sys.argv) == 3, "usage: transit_queue.py MODE NEW_RECORDING")
    run(sys.argv[1], Path(sys.argv[2]))
