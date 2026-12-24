"""Two synthetic IXR4 projections for the original opening. No external reader."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-016"))
import local16
import policy
import sites
from topology import NOW, PROFILE, check, connection, state_root
from bcp.core import verify
from bcp.wire import Reject
sys.path.insert(0, str(HERE.parent/"bcp02-net-001-l"))
from freshness import ClockFence

BASE = 2_040_320
ISSUE = 3_500_000
T = 8_959_680
MODES = ("before", "data", "after", "receive", "ack", "accept", "over", "younger")
CASES = tuple((source, mode) for source in (2, 1) for mode in MODES)


def state(source, mode):
    check(type(source) is int and (source, mode) in CASES, "fixture")
    view = sites.initial(source, "final")
    point = view.packet.checkpoint
    timestamp = NOW-1790+int(mode == "younger")
    block = sha256(PROFILE+point.state_root+timestamp.to_bytes(8, "big")).digest()
    point = replace(point, timestamp=timestamp, block_hash=block)
    snap = replace(view.packet, checkpoint=point)
    return replace(view, packet=snap, latest=snap)


def withdrawal(view, source):
    snap = view.packet
    rules = dict(snap.connections)
    key = connection(source, 3-source)
    rules[key] = replace(rules[key], version=2, status=2)
    root = state_root(snap.nodes, snap.edges, rules)
    point = replace(snap.checkpoint, number=2, state_root=root,
                    block_hash=sha256(snap.checkpoint.block_hash+root).digest(),
                    timestamp=NOW+(BASE+ISSUE)//1_000_000)
    return replace(view, latest=replace(snap, connections=rules, checkpoint=point))


def issue(view, source, contexts):
    key = Ed25519PrivateKey.from_private_bytes(sha256(b"IPvX/STREAM-004/issuer").digest())
    body = local16.projection(view, source, contexts)
    return (body+key.sign(policy.DOMAIN+body)).hex()


def authenticate(raw, view, source, contexts):
    body = local16.projection(view, source, contexts)
    check(type(raw) is str and len(raw) == 2*(len(body)+64)
          and raw.startswith(body.hex()) and bytes.fromhex(raw).hex() == raw, "IXR4 projection")
    verify(policy.PUBLIC, bytes.fromhex(raw)[-64:], policy.DOMAIN+body)


class Opening(sites.Sites):
    def __init__(self, source, mode, stack):
        super().__init__(source, "final", stack)
        self.view = state(source, mode)
        self.snap = self.view.packet
        for core in self.cores.values():
            core.state = self.view
        self.report["checkpoint"] = self.snap.checkpoint.encode().hex()
        self.fence = ClockFence()
        self.sample(0)

    def sample(self, tick):
        _, utc = self.fence.sample_ns(tick*1000, (NOW*1_000_000+tick)*1000, clock_trusted=True)
        return utc

    def advance(self, now):
        tick = BASE+now
        check(tick >= self.us(), "clock reversal")
        self.circuit.now = tick
        return self.sample(tick)

    def permit(self, now, lane):
        utc = self.advance(now)
        self.view.check(PROFILE, self.snap.checkpoint, utc)
        limit = self.fence.worker_limit_us(self.view, BASE*1000)
        self._confirm(self.us(), (lane,))
        self._confirm_return(lane)
        return limit

    def boundary(self, now):
        utc = self.advance(now)
        result = []
        for method, args in ((self.view.check, (PROFILE, self.snap.checkpoint, utc)),
                             (self.fence.until_ns, (self.view,))):
            try:
                method(*args)
                result.append("current")
            except Reject as err:
                result.append(err.code)
        return result
