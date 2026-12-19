"""A signed local release decision for the synthetic STREAM-014 checkpoint."""
from copy import copy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"stream-015"), str(HERE.parent/"stream-004")]
import renewal
import policy
from topology import PROFILE, NOW, check, connection, state_root
from bcp.wire import Checkpoint, Reject, digest
from mesh import elapsed

MATRIX = {
    "request": ("same", "data", "ack"),
    "answer": ("same", "keep", "data", "ack"),
    "data": ("same", "keep", "data", "ack", "missed"),
    "ack": ("same", "data", "ack"),
}
CASES = tuple((s, h, m) for s in (2, 1) for h, modes in MATRIX.items() for m in modes)


def state(source, mode):
    view = renewal.sites.initial(source, "final")
    if mode == "base":
        return view
    check(mode in ("keep", "data", "ack"), "unknown projection")
    previous = view.packet
    rules = dict(previous.connections)
    if mode != "keep":
        n = source if mode == "data" else 3-source
        key = connection(n, 3-n)
        rules[key] = replace(rules[key], status=2, version=2)
    root = state_root(previous.nodes, previous.edges, rules)
    point = Checkpoint(2, digest(previous.checkpoint.block_hash+root), root, NOW)
    return replace(view, latest=replace(previous, connections=rules, checkpoint=point))


def projection(view, source, contexts):
    # Fixed-width struct fields otherwise silently truncate or pad bytes.
    policy._source(source)
    contexts = policy._pair(contexts)
    snap = view.latest
    for point in (view.packet.checkpoint, snap.checkpoint):
        check(all(type(x) is bytes and len(x) == 32 for x in (point.block_hash, point.state_root)),
              "checkpoint width")
    fields = []
    for a in (source, 3-source):
        key = connection(a, 3-a)
        rule = snap.connections[key]
        check(type(rule.rule) is bytes and rule.rule == key, "connection binding")
        fields.extend((rule.rule, rule.version, rule.status))
    return policy.BODY.pack(b"IXR4", PROFILE, view.packet.checkpoint.encode(), source, *contexts,
                            snap.checkpoint.number, snap.checkpoint.encode(), *fields)


def issue(source, contexts, mode):
    """Lab issuer. This fixture key is public, as in STREAM-004."""
    key = Ed25519PrivateKey.from_private_bytes(digest(b"IPvX/STREAM-004/issuer"))
    body = projection(state(source, mode), source, contexts)
    return body+key.sign(policy.DOMAIN+body)


def rights(view, pin, at):
    view.check(PROFILE, pin.point, elapsed(renewal.START+at)["now"])
    allowed = []
    for i, path in enumerate((pin.nodes, pin.nodes[::-1])):
        try:
            for size in ((144, 1308), (186, 60))[i]:
                view.authorize_path(path, renewal.rules(path), epochs=(1,)*8,
                                    connection=renewal.policy(path), traffic=i, size=size, max_hops=7)
        except Reject as err:
            if err.code != "POLICY_DENIED":
                raise
            allowed.append(False)
        else:
            allowed.append(True)
    return allowed


class Local:
    """Install each signed revision once. An old scope never moves forward."""
    def __init__(self, core, pin, base):
        source = pin.nodes[0]
        self.core, self.pin = core, pin
        self.gate = policy.Gate(source, pin.contexts, pin.point.encode(), policy.PUBLIC)
        self._verified = state(source, "base")
        check(self.gate.install(base) == "base" and core.state == self._verified
              and base[:-64] == projection(core.state, source, pin.contexts), "base mismatch")
        self.raw = base
        self._last = 0
        self.failed = False

    def observe(self, raw, at):
        return self._evaluate(raw, at)

    def decide(self, at):
        return self._evaluate(self.raw, at)

    def _evaluate(self, raw, at):
        try:
            check(not self.failed and type(raw) is bytes, "closed view")
            check(type(at) is int and self._last <= at, "local clock")
            self._last = at
            # Compare both immutable snapshots before a new revision can
            # replace the current one. IXR4 projects only two connections.
            check(self.core.state == self._verified, "local state changed")
            if raw != self.raw:
                candidate = copy(self.gate)
                source = self.pin.nodes[0]
                view = state(source, candidate.install(raw))
                check(raw[:-64] == projection(view, source, self.pin.contexts), "wrong projected state")
                view.check(PROFILE, self.pin.point, elapsed(renewal.START+at)["now"])
                self.core.state, self.gate, self.raw = view, candidate, raw
                self._verified = view
            return self._verdict(at)
        except Exception:
            self.failed = True
            raise

    def _verdict(self, at):
        view = self.core.state
        check(self.raw[:-64] == projection(view, self.pin.nodes[0], self.pin.contexts),
              "view inconsistent with signed record")
        both = rights(view, self.pin, at)
        check(self.gate.allowed == all(both), "permission mismatch")
        if not all(both):
            return "POLICY_DENIED", both
        if view.latest.checkpoint != self.pin.latest:
            return "STALE_SCOPE", both
        self.pin.authorize(self.core, at)
        return "RELEASE", both


def sign_event(key, base, **fields):
    body = json.dumps(fields, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii")
    sig = key.sign(b"IPvX/STREAM-016/event\0"+sha256(base).digest()+body)
    return dict(fields, signature=sig.hex())
