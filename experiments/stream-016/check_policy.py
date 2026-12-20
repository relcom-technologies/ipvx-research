"""Reconstruct the signed STREAM-016 projections and the relay's local rights."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"stream-014"), str(ROOT/"stream-004")]
import sites
from mesh import elapsed
from policy import BODY, DOMAIN, PUBLIC
from topology import PROFILE, check, connection, edge, state_root
from bcp.wire import Reject


def successor(view, source, change):
    """Derive the complete next state without taking a root from the record."""
    packet = view.packet
    rules = dict(packet.connections)
    if change != "keep":
        sender = source if change == "data" else 3-source
        key = connection(sender, 3-sender)
        rules[key] = replace(rules[key], version=2, status=2)
    root = state_root(packet.nodes, packet.edges, rules)
    point = replace(packet.checkpoint, number=2, state_root=root,
                    block_hash=sha256(packet.checkpoint.block_hash+root).digest())
    return replace(view, latest=replace(packet, connections=rules, checkpoint=point))


def authenticate(raw, view, source, contexts):
    """Match every signed field to the locally reconstructed registry."""
    check(type(raw) is bytes and len(raw) == BODY.size+64, "IXR4 record size")
    body = raw[:BODY.size]
    try:
        Ed25519PublicKey.from_public_bytes(PUBLIC).verify(raw[BODY.size:], DOMAIN+body)
    except InvalidSignature:
        raise ValueError("IXR4 signature") from None
    fields = BODY.unpack(body)
    check(fields[:6] == (b"IXR4", PROFILE, view.packet.checkpoint.encode(), source, *contexts),
          "IXR4 opening scope")
    point = view.latest.checkpoint
    check(fields[6:8] == (point.number, point.encode()), "IXR4 reconstructed checkpoint")
    for start, a in ((8, source), (11, 3-source)):
        policy = view.latest.connections[connection(a, 3-a)]
        check(fields[start:start+3] == (policy.rule, policy.version, policy.status),
              "IXR4 connection projection")


def rights(view, nodes, now):
    view.check(PROFILE, view.packet.checkpoint, now)
    view.node(nodes[0], epoch=1, role=1)
    view.node(nodes[-1], epoch=1, role=1)
    result = []
    for traffic, path in enumerate((nodes, nodes[::-1])):
        links = tuple((edge(a, b), 1) for a, b in zip(path, path[1:]))
        permitted = True
        for size in ((144, 1308), (186, 60))[traffic]:
            try:
                view.authorize_path(path, links, epochs=(1,)*len(path), max_hops=len(links),
                                    connection=(connection(path[0], path[-1]), 1),
                                    traffic=traffic, size=size)
            except Reject as err:
                if err.code != "POLICY_DENIED":
                    raise
                permitted = False
        result.append(permitted)
    return result


def verify(source, contexts, base, issued, observed, mode, at):
    """Check all records, then decide from the one actually seen by the relay.

    The caller checks the narrower grant for a held ROUTE and the live sessions.
    No barrier in this profile can outlast the extended lane grant.
    """
    check(type(source) is int and source in (1, 2), "source")
    check(type(contexts) is tuple and len(contexts) == 2 and
          all(type(c) is bytes and len(c) == 32 and any(c) for c in contexts)
          and contexts[0] != contexts[1], "ordered contexts")
    check(type(mode) is str and mode in ("same", "keep", "data", "ack", "missed"), "mode")
    check(type(at) is int and 0 <= at < 6_700_000, "local observation time")
    check(type(issued) is bytes and type(observed) is bytes, "projection bytes")

    now = elapsed(2_040_320+at)["now"]
    nodes = sites.expected(source, "final")[1]
    initial = sites.initial(source, "final")
    authenticate(base, initial, source, contexts)
    allowed = rights(initial, nodes, now)
    check(all(allowed), "ineligible opening")

    if mode == "same":
        check(issued == observed == base, "changed initial projection")
        return initial.latest.checkpoint.number, "RELEASE", allowed

    change = "data" if mode == "missed" else mode
    advanced = successor(initial, source, change)
    authenticate(issued, advanced, source, contexts)
    updated = rights(advanced, nodes, now)
    check(updated == [change != "data", change != "ack"], "unexpected successor rights")
    if mode == "missed":
        check(observed == base, "expected initial observation")
        return initial.latest.checkpoint.number, "RELEASE", allowed
    check(observed == issued, "successor not observed")
    decision = "STALE_SCOPE" if all(updated) else "POLICY_DENIED"
    return advanced.latest.checkpoint.number, decision, updated
