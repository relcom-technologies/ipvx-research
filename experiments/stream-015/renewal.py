"""Participant-local renewal. No global session map, peer objects or supervisor timer."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import secrets
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-014")]
import sites
from mesh import elapsed
from topology import PROFILE, check, connection, edge, mac
from bcp.wire import ethernet, uint
from runners.bcp02.routes import advertise

START = 2_040_320
OLD = 4_000_000
NEW = 6_700_000
DOMAIN = b"IPvX/STREAM-015/route\0"


def rules(path):
    return tuple((edge(a, b), 1) for a, b in zip(path, path[1:]))


def policy(path):
    return connection(path[0], path[-1]), 1


@dataclass(frozen=True)
class Pin:
    nodes: tuple
    sessions: tuple
    contexts: tuple
    point: object
    latest: object

    def encode(self):
        check(len(self.nodes) == 8 and len(set(self.nodes)) == 8 and
              len(self.sessions) == 7 and len(self.contexts) == 2, "path dimensions")
        fields = self.sessions+self.contexts
        check(all(type(x) is bytes and len(x) == 32 and any(x) for x in fields)
              and len(set(fields)) == len(fields), "opening identity")
        raw = PROFILE+self.point.encode()+self.latest.encode()+b"".join(self.contexts)
        raw += uint(self.nodes[0], 32)+uint(sites.TOTAL, 8)+uint(OLD, 8)+uint(NEW, 8)+bytes([1, 1, 8])
        raw += b"".join(uint(n, 32)+uint(1, 8) for n in self.nodes)
        for path in (self.nodes, self.nodes[::-1]):
            raw += b"".join(rule+uint(version, 8) for rule, version in (policy(path), *rules(path)))
        raw += b"".join(self.sessions)
        check(len(raw) == 1499, "scope length")
        return raw

    def session(self, a, b):
        i, j = self.nodes.index(a), self.nodes.index(b)
        check(abs(i-j) == 1, "off-path port")
        return self.sessions[min(i, j)]

    def authorize(self, core, at):
        view = core.state
        clock = elapsed(START+at)
        check(view.packet.checkpoint == self.point and view.latest.checkpoint == self.latest,
              "checkpoint changed")
        view.check(PROFILE, self.point, clock["now"])
        a = core.local_nft
        i = self.nodes.index(a)
        for j in (i-1, i+1):
            if 0 <= j < 8:
                b = self.nodes[j]
                session = core._sessions.get(self.session(a, b))
                check(session is not None and session.identity == self.session(a, b)
                      and {session.initiator, session.responder} == {a, b}
                      and session.mac(a) == mac(a) and session.mac(b) == mac(b)
                      and session.epoch(a) == session.epoch(b) == 1
                      and clock["now"] < session.expires and clock["monotonic"] < session.monotonic_deadline,
                      "neighbour changed or expired")
                view.neighbors(a, b)
        for traffic, path in enumerate((self.nodes, self.nodes[::-1])):
            view.node(path[0], epoch=1, role=1)
            for size in ((144, 1308), (186, 60))[traffic]:
                view.authorize_path(path, rules(path), epochs=(1,)*8, connection=policy(path),
                                    traffic=traffic, size=size, max_hops=7)


class Participant:
    """One bounded round. No input can reset the round or advance the clock."""
    def __init__(self, core, key, pin, sequences, clock, commit):
        self.core, self.key, self.pin = core, key, pin
        self.local = core.local_nft
        self.index = pin.nodes.index(self.local)
        self.sequences = dict(sequences)
        self.scope = sha256(pin.encode()).digest()
        self.clock, self.commit = clock, commit
        self.last = 0
        self.probe = self.granted = self.expires = None
        self.final = self.failed = False

    def now(self, limit=OLD):
        t = self.clock()
        check(type(t) is int and self.last <= t < limit, "local clock or grant")
        if self.expires is not None and limit == OLD:
            check(elapsed(START+t)["now"] < self.expires, "announcement lifetime")
        self.last = t
        return t

    def check(self, limit=OLD):
        check(not self.failed, "stopped")
        self.pin.authorize(self.core, self.now(limit))
        return self.now(limit)

    def nonce(self, salt):
        phase = int(self.probe is not None)
        message = DOMAIN+self.scope+bytes([phase])+(self.probe or bytes(32))+salt
        return salt+sha256(message).digest()[:16]

    def admit(self, raw, path):
        # The incoming ROUTE advertises the exact path back to its origin.
        here = path.index(self.local)
        suffix = path[:here][::-1]
        decision = self.core.receive(raw, **elapsed(START+self.now()))
        check(decision.action == "CACHE_ROUTE" and suffix, "missing route")
        f = decision.frame.fields
        session = self.pin.session(self.local, suffix[0])
        check(f["session"] == session and f["path"] == suffix and f["edges"] == rules(suffix)
              and f["nodes"] == tuple((n, 1) for n in suffix), "substituted route")
        check(f["expires"] == f["issued"]+2 and f["nonce"] == self.nonce(f["nonce"][:16])
              and f["nonce"] != self.probe, "round binding")
        self.expires = min(self.expires or f["expires"], f["expires"])
        now = elapsed(START+self.now())["now"]
        check(f["issued"] <= now+1 and now < f["expires"], "announcement lifetime")
        return decision.frame

    def emit(self, peer, suffix):
        at = self.check()
        if suffix is None:
            issued = elapsed(START+at)["now"]
            nonce = self.nonce(secrets.token_bytes(16))
            fields = {}
        else:
            f = suffix.fields
            issued, nonce = f["issued"], f["nonce"]
            fields = dict(suffix=suffix, edge=(edge(self.local, f["path"][0]), 1),
                          view=self.core.state)
        self.expires = min(self.expires or issued+2, issued+2)
        self.sequences[peer] = self.sequences.get(peer, 0)+1
        frame = advertise(PROFILE, self.pin.point, self.core.state.node(self.local, epoch=1),
                          self.key, self.pin.session(self.local, peer), self.sequences[peer],
                          nonce, issued, issued+2, **fields)
        return ethernet(mac(peer), mac(self.local), frame.encode()), nonce

    def step(self, raw=None):
        try:
            check(not self.final, "round already committed")
            start = self.check()
            returning = self.probe is not None
            path = self.pin.nodes[::-1] if returning else self.pin.nodes
            i = path.index(self.local)
            if raw is None:
                check(not i and not returning and 2_350_000 <= start < 3_000_000,
                      "unexpected origin")
                suffix = None
            else:
                check(i > 0 and type(raw) is bytes, "unexpected input")
                suffix = self.admit(raw, path)
            out = None
            if returning or i == 7:
                t = self.check()
                check(0 < NEW-t <= 4_500_000, "grant lifetime")
                self.commit(t)
                self.granted = t
                self.final = True
                if not returning:
                    self.probe = suffix.fields["nonce"]
                    out, _ = self.emit(path[6], None)
                elif i != 7:
                    out, _ = self.emit(path[i+1], suffix)
            else:
                out, self.probe = self.emit(path[i+1], suffix)
            return out, self.check(), self.granted
        except Exception:
            self.failed = True
            raise
