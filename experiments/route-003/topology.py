"""A three-region synthetic BCP deployment. All key material is public."""
from dataclasses import replace
from functools import lru_cache
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE.parent/"route-001")]
from bcp.state import Attestation, Connection, Edge, Node, Snapshot, StateView
from bcp.wire import Checkpoint, digest, uint


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def tag(key, *ids):
    return digest(("/".join(["IPvX", "ROUTE-003", key, *map(str, ids)])).encode("ascii"))


NOW = 2_000_000_000
PROFILE = tag("profile")
PEERS = tuple(range(1, 43))


def path(base, j, source=1):
    q = j//2
    lane = (1, base, base+1+q, base+4+j, base+10+j, base+16+q, base+19, 2)
    return lane if source == 1 else lane[::-1]


PATHS = tuple(path(b, j) for b in (3, 23) for j in range(6))
LINKS = tuple(dict.fromkeys(pair for p in PATHS for pair in zip(p, p[1:])))
PAIRS = tuple(pair for a, b in LINKS for pair in ((a, b), (b, a)))
CUT = {(1, 3), (2, 22)}
PEER_LINKS = {n: tuple(b for a, b in PAIRS if a == n) for n in PEERS}


def mac(n):
    return b"\x02"+uint(n, 5)


def sign(n):
    return Ed25519PrivateKey.from_private_bytes(tag("sign", n))


def encrypt(n):
    return X25519PrivateKey.from_private_bytes(tag("encrypt", n))


def owner(n):
    return tag("owner", n)[:20]


def edge(a, b):
    return tag("edge", a, b)


def connection(a, b):
    return tag("connection", a, b)


def payload(source, j):
    return bytes((i+17*source+11*j) % 251 for i in range(208))


def cost(a, b):
    for base in (3, 23):
        for j in range(6):
            p = path(base, j)
            if (a, b) in zip(p, p[1:]) or (b, a) in zip(p, p[1:]):
                return (1 if base == 3 else 2)+(j if {a, b} == set(p[3:5]) else 0)
    raise ValueError("unknown link")


def region(n):
    positions = {p.index(n) for p in PATHS if n in p}
    i, = positions
    return "left" if i < 3 else "right" if i > 4 else "middle"


def public(n):
    return Node(n, owner(n), 1, sign(n).public_key().public_bytes_raw(),
                encrypt(n).public_key().public_bytes_raw(), 1, 1 if n < 3 else 2)


def state_root(nodes, edges, policies):
    def plain(v):
        if isinstance(v, bytes):
            return v.hex()
        if isinstance(v, frozenset):
            return sorted(x.hex() for x in v)
        return v
    groups = [[[plain(x) for x in vars(v).values()] for _, v in sorted(table.items())]
              for table in (nodes, edges, policies)]
    return digest(json.dumps(groups, separators=(",", ":")).encode("ascii"))


@lru_cache(maxsize=7)
def state(withdrawn=0):
    """Fixed packet checkpoint plus a separately advanced synthetic latest view."""
    check(0 <= withdrawn <= 6, "number of withdrawals")
    if withdrawn == 0:
        nodes = {n: public(n) for n in PEERS}
        edges = {edge(a, b): Edge(edge(a, b), a, b, 1, 1, 1, cost(a, b), 1500, 7, 1)
                 for a, b in PAIRS}
        policies = {connection(a, b): Connection(connection(a, b), a, b, 1, 1, 1, 7,
                                                  7, 1500, 1, frozenset(edges))
                    for a, b in ((1, 2), (2, 1))}
        root = state_root(nodes, edges, policies)
        point = Checkpoint(1, digest(PROFILE+root), root, NOW)
        packet = Snapshot(PROFILE, point, nodes, edges, policies)
        attest = Attestation(True, True, True, True, True, "finalized", False, False, True, True, True)
        return StateView(packet, packet, attest)
    prior = state(withdrawn-1)
    latest = prior.latest
    edges = dict(latest.edges)
    a, b = path(23, withdrawn-1)[3:5]
    for key in (edge(a, b), edge(b, a)):
        edges[key] = replace(edges[key], status=2, version=2)
    root = state_root(latest.nodes, edges, latest.connections)
    point = Checkpoint(1+withdrawn, digest(latest.checkpoint.block_hash+root), root, NOW)
    return replace(prior, latest=replace(latest, edges=edges, checkpoint=point))


def handshakes():
    """Each round contains at most one incoming HELLO per responder."""
    groups = {}
    for pair in LINKS:
        groups.setdefault(pair[1], []).append(pair)
    for i in range(max(map(len, groups.values()))):
        yield tuple(group[i] for group in groups.values() if len(group) > i)
