"""Synthetic registry and checked name bindings for STACK-001 only."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1])] + [
    str(HERE.parent / (name+"-001"))
    for name in ("bootstrap", "route", "stream", "compact", "name")
]

from bcp.state import Node, Edge, Connection, Snapshot, Attestation, StateView
from bcp.wire import Checkpoint, digest, require, uint
from bootstrap import BODY, DOMAIN, Pins
from names import Anchor, RECORD, verify
from vectors import prove, PROFILE, REGISTRY
from model import Zone

A, B, R, S = 1, 2, 3, 4
PEERS = (A, B, R, S)
LINKS = ((A, R), (R, B), (B, S), (S, A))
LABELS = {A: b"one.lab", B: b"two.lab"}
START = digest(b"STACK-001 synthetic initial anchor")
EPOCH = 2_000_000_000


def mac(n):
    return b"\x02" + uint(n, 5)


def rule(a, b):
    return digest(b"STACK-001/rule" + uint(a, 32) + uint(b, 32))


def owner(n):
    return digest(b"STACK-001/test owner" + uint(n, 32))[:20]


def registry(registrations, withdrawn=None):
    """Fixed test topology. Owners and rule IDs are derived from NFT numbers."""
    return dict(schema="STACK-001", registrations=registrations, withdrawn=withdrawn,
                links=[[a, b, 1 if R in (a, b) else 2] for a, b in LINKS],
                allowed=[[A, R, B], [A, S, B], [B, R, A], [B, S, A]])


def commitment(data):
    return digest(json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def issue(keys, data, height, timestamp, predecessor, *, profile=PROFILE, namespace=REGISTRY):
    zone = Zone()
    nodes = {uint(n, 32): (owner(n), 1, True) for n in LABELS}
    for n, label in LABELS.items():
        zone.change(label, expected=0, now=EPOCH, expires=EPOCH+300,
                    approved={owner(n)}, target=uint(n, 32), nodes=nodes)
    root, _ = prove(zone.leaves, LABELS[A], profile=profile, namespace=namespace)
    proofs = {label.decode(): prove(zone.leaves, label, profile=profile, namespace=namespace)[1].hex()
              for label in LABELS.values()}
    body = BODY.pack(b"IXB1", profile, height, timestamp, predecessor, commitment(data), namespace, root)
    signed = DOMAIN + body
    record = body + b"\x07" + b"".join(k.sign(signed) for k in keys[:3])
    return dict(registry=data, record=record.hex(), proofs=proofs), digest(signed)


def snapshot(head, data, *, profile=PROFILE, namespace=REGISTRY):
    require(head.state == commitment(data) and head.registry == namespace, "STATE_CONFLICT")
    public = data["registrations"]
    revoked = data["withdrawn"]
    require(data == registry(public, revoked) and revoked in (None, [A, B], [B, A]), "STATE_CONFLICT")
    require(len(public) == len(PEERS), "STATE_UNAVAILABLE")
    nodes = {}
    for n, (signing, encryption) in zip(PEERS, public):
        nodes[n] = Node(n, owner(n), 1, bytes.fromhex(signing), bytes.fromhex(encryption), 1,
                        1 if n in LABELS else 2)
    require(len({k for node in nodes.values() for k in (node.signing_key, node.encryption_key)}) == 8,
            "STATE_CONFLICT")
    edges = {}
    for a, b, cost in data["links"]:
        for src, dst in ((a, b), (b, a)):
            edge = rule(src, dst)
            edges[edge] = Edge(edge, src, dst, 1, 1, 1, cost, 1500, 7, 1)
    connections = {}
    for a, b in ((A, B), (B, A)):
        permitted = {edge for src, via, dst in data["allowed"] if src == a and dst == b
                     for edge in (rule(src, via), rule(via, dst))}
        closed = revoked == [a, b]
        cid = rule(a, b)
        connections[cid] = Connection(cid, a, b, 2 if closed else 1, 1, 1, 7, 2, 1500,
                                      2 if closed else 1, frozenset(permitted))
    point = Checkpoint(head.height, head.identity, head.state, head.timestamp)
    return Snapshot(profile, point, nodes, edges, connections)


def view(c, latest):
    # Synthetic attestation for this offline model only, after Port and
    # commitment checks. Never pass this as an Ethereum finality statement.
    return StateView(c, latest, Attestation(True, True, True, True, True, "finalized",
                                            False, False, True, True, True))


class NameFailure(ValueError):
    """Local NAME-001 failures have no BCP wire error number."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def resolve(head, latest, name, proof, now):
    require(head.identity == latest.checkpoint.block_hash, "STATE_CONFLICT")
    anchor = Anchor(latest.profile, head.registry, head.root, head.timestamp)
    nodes = {uint(n, 32): (v.owner, v.epoch, v.status == 1) for n, v in latest.nodes.items()}
    code, raw = verify(anchor, name.encode("ascii"), bytes.fromhex(proof), nodes, now=now, trusted=True)
    if code != "FOUND":
        raise NameFailure(code)
    return int.from_bytes(RECORD.unpack(raw)[3], "big")
