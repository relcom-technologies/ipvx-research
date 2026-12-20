"""Public parameters for the isolated process-per-node ROUTE-005 exercise."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"route-003"))
from topology import (NOW, PAIRS, PEERS, PEER_LINKS, PROFILE, check, connection, cost, edge, mac,
                      owner, payload, state_root)
from bcp.state import Attestation, Connection, Edge, Node, Snapshot, StateView
from bcp.wire import Checkpoint, digest, uint


MODES = ("full", "primary", "both")
WAVES = (4_000_000, 7_650_000, 11_250_000)
PICKS = (5_450_000, 10_400_000, 12_950_000, 17_750_000)
END = 18_400_000
REPORT_DOMAIN = b"IPvX/ROUTE-005/report\0"


def message(source, j):
    return digest(b"IPvX/ROUTE-005/message\0"+uint(source, 1)+uint(j, 1))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def elapsed(us):
    return dict(now=NOW+us//1_000_000, monotonic=us/1_000_000, clock_trusted=True)


def public(raw):
    check(type(raw) is str and len(raw) == 64, "public key length")
    value = bytes.fromhex(raw)
    check(len(value) == 32 and any(value) and value.hex() == raw, "noncanonical public key")
    return value


def view(roster):
    """Test registration of fresh public keys. No participant's private keys are required."""
    check(type(roster) is list and len(roster) == len(PEERS), "roster length")
    nodes = {}
    seen = set()
    for n, pair in zip(PEERS, roster, strict=True):
        check(type(pair) is list and len(pair) == 2, "key pair")
        signing, encryption = map(public, pair)
        seen.update((signing, encryption))
        nodes[n] = Node(n, owner(n), 1, signing, encryption, 1, 1 if n < 3 else 2)
    check(len(seen) == 2*len(nodes), "repeated public key")
    edges = {edge(a, b): Edge(edge(a, b), a, b, 1, 1, 1, cost(a, b), 1500, 7, 1)
             for a, b in PAIRS}
    policies = {connection(a, b): Connection(connection(a, b), a, b, 1, 1, 1, 7, 7, 1500,
                                             1, frozenset(edges)) for a, b in ((1, 2), (2, 1))}
    root = state_root(nodes, edges, policies)
    snapshot = Snapshot(PROFILE, Checkpoint(1, digest(PROFILE+root), root, NOW),
                        nodes, edges, policies)
    synthetic = Attestation(True, True, True, True, True, "finalized", False, False, True, True, True)
    return StateView(snapshot, snapshot, synthetic)
