"""Signed synthetic registry projections for the isolated STREAM-004 lab.

The operator and replay reconstruct the complete ROUTE-003 state. Each
worker accepts only a pinned issuer's projection for its two OPEN contexts.
The issuer seed is a public test fixture. It provides no live authority.
"""
from dataclasses import replace
from pathlib import Path
from struct import Struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"route-003"))
from topology import NOW, PROFILE, check, connection, edge, path, state, state_root
from bcp.state import StateView
from bcp.wire import Checkpoint, Reject, digest

BODY = Struct(">4s32s80sB32s32sQ80s32sQB32sQB")
DOMAIN = b"IPvX/STREAM-004/revision\0"
PUBLIC = bytes.fromhex("843214900fcfa7000de49a10a7f6e359830969cc3b45256afe6b5151032ddd5e")
MODES = {(1, 1): "keep", (2, 1): "data", (1, 2): "ack"}


def _source(source):
    check(type(source) is int and source in (1, 2), "stream source")


def _field(raw):
    return type(raw) is bytes and len(raw) == 32 and any(raw)


def _pair(pair):
    check(type(pair) in (tuple, list) and len(pair) == 2 and
          all(_field(c) for c in pair) and pair[0] != pair[1], "OPEN contexts")
    return tuple(pair)


def synthetic(source, mode) -> StateView:
    """Retain the packet checkpoint and advance only the latest view."""
    _source(source)
    check(mode in ("base", "keep", "data", "ack"), "revision mode")
    initial = state()
    if mode == "base":
        return initial
    base = initial.packet
    policies = dict(base.connections)
    if mode != "keep":
        a = source if mode == "data" else 3-source
        key = connection(a, 3-a)
        policies[key] = replace(policies[key], status=2, version=2)
    root = state_root(base.nodes, base.edges, policies)
    point = Checkpoint(2, digest(base.checkpoint.block_hash+root), root, NOW)
    return replace(initial, latest=replace(base, checkpoint=point, connections=policies))


def _rights(view, source):
    view.check(PROFILE, state().packet.checkpoint, NOW)
    decisions = []
    for family in (3, 23):
        forward = path(family, 0, source)
        for traffic, nodes in enumerate((forward, forward[::-1])):
            edges = tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))
            try:
                view.authorize_path(nodes, edges, connection=(connection(nodes[0], nodes[-1]), 1),
                                    traffic=traffic, size=(1308, 60)[traffic], max_hops=7)
            except Reject as err:
                if err.code != "POLICY_DENIED":
                    raise
                decisions.append(False)
            else:
                decisions.append(True)
    return tuple(decisions)


def rights(source, mode):
    """Check primary DATA, primary ACK, alternate DATA and alternate ACK."""
    return _rights(synthetic(source, mode), source)


def issue(source, pair, mode) -> bytes:
    """Create one reproducible, deployment-bound, synthetic signed statement."""
    view = synthetic(source, mode)
    check(_rights(view, source) == (mode != "data", mode != "ack")*2, "unexpected policy")
    contexts = _pair(pair)
    latest = view.latest
    data = latest.connections[connection(source, 3-source)]
    ack = latest.connections[connection(3-source, source)]
    body = BODY.pack(b"IXR4", PROFILE, view.packet.checkpoint.encode(), source, *contexts,
                     latest.checkpoint.number, latest.checkpoint.encode(),
                     data.rule, data.version, data.status, ack.rule, ack.version, ack.status)
    signer = Ed25519PrivateKey.from_private_bytes(digest(b"IPvX/STREAM-004/issuer"))
    return body+signer.sign(DOMAIN+body)


class Gate:
    """Monotonic two-step gate local to a single pair of OPEN contexts."""

    def __init__(self, source, pair, base, public):
        _source(source)
        check(_field(public), "pinned key")
        check(type(base) is bytes and len(base) == 80 and int.from_bytes(base[:8], "big") == 1
              and any(base[40:72]) and base[8:40] == digest(PROFILE+base[40:72])
              and int.from_bytes(base[72:], "big") == NOW, "pinned checkpoint")
        self._key = Ed25519PublicKey.from_public_bytes(public)
        self._scope = (b"IXR4", PROFILE, base, source, *_pair(pair))
        self._state = (0, False)

    @property
    def allowed(self):
        return self._state[1]

    @property
    def revision(self):
        return self._state[0]

    def install(self, raw: bytes) -> str:
        """Verify before committing. A denied direction invalidates both lanes."""
        check(type(raw) is bytes and len(raw) == BODY.size+64, "signed revision length")
        body = raw[:BODY.size]
        try:
            self._key.verify(raw[BODY.size:], DOMAIN+body)
        except InvalidSignature:
            raise ValueError("revision signature") from None
        fields = BODY.unpack(body)
        check(fields[:6] == self._scope, "revision scope")
        base, source = fields[2:4]
        rev, point, forward, fv, fs, reverse, rv, rs = fields[6:]
        check(rev in (1, 2) and rev == self.revision+1, "revision order")
        check(forward == connection(source, 3-source) and reverse == connection(3-source, source),
              "connection binding")
        check((fv, rv) == (fs, rs) and (fs, rs) in MODES, "connection versions or statuses")
        if rev == 1:
            check(point == base and (fs, rs) == (1, 1), "initial projection")
            mode = "base"
        else:
            mode = MODES[fs, rs]
            root = point[40:72]
            check(int.from_bytes(point[:8], "big") == rev and point[72:] == base[72:]
                  and any(root) and point[8:40] == digest(base[8:40]+root)
                  and (root == base[40:72]) == (mode == "keep"), "latest checkpoint")
        self._state = (rev, fs == rs == 1)
        return mode
