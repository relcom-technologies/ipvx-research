"""Translate only the local MemoryEVM fixture into synthetic BCP state views."""
from dataclasses import replace
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from grant_updates import CASES
from profile8 import NOW, PROFILE, canonical, check, path
from topology import public, state_root
from bcp.state import Attestation, Connection, Edge, Node, Snapshot, StateView
from bcp.wire import Checkpoint, digest, uint
from capture_reader import bounded, document

PRIMARY, BACKUP = path(3, 1), path(23, 1)
FIXTURE = {i: public(i) for i in range(1, 44)}


def contracts(out):
    """The offline preload applies to the compiler, EVM and all test calls."""
    source = out/"registration.json"
    pairs = [[n.signing_key.hex(), n.encryption_key.hex()] for n in FIXTURE.values()]
    with source.open("xb") as f:
        f.write(canonical(pairs)+b"\n")
    dest = out/"effective.json"
    with dest.open("xb") as f:
        subprocess.run(["node", "--import", "./contracts/bcp02/test/offline.mjs",
                        HERE/"grant_evm.mjs", source.resolve()], cwd=HERE.parents[1],
                       stdout=f, check=True, timeout=180)
    return document(bounded(dest, 1 << 20))


def read(row, height):
    check(set(row) == {"nodes", "edges", "connections"}, "EVM read groups")
    nodes = {}
    for i, owner, epoch, signing, encryption, status, roles in row["nodes"]:
        nodes[i] = Node(i, bytes.fromhex(owner), epoch, bytes.fromhex(signing), bytes.fromhex(encryption),
                        status, roles)
    edges = {bytes.fromhex(k): Edge(bytes.fromhex(k), *fields) for k, *fields in row["edges"]}
    grants = {bytes.fromhex(k): Connection(bytes.fromhex(k), *fields, frozenset(map(bytes.fromhex, rules)))
              for k, *fields, rules in row["connections"]}
    check(len(nodes) == len(row["nodes"]) and len(edges) == len(row["edges"]) == 29 and
          len(grants) == len(row["connections"]) == 2, "EVM catalog size")
    root = state_root(nodes, edges, grants)
    block = digest(b"IPvX/ROUTE-009/memory-view\0"+uint(height, 8)+root)
    point = Checkpoint(height, block, root, NOW if height == 1 else NOW+6)
    return Snapshot(PROFILE, point, nodes, edges, grants)


def verify_base(snapshot):
    nodes, edges, grants = snapshot.nodes, snapshot.edges, snapshot.connections
    check(set(nodes) == set(range(1, 43)), "registry identifiers")
    for n, node in nodes.items():
        owner = uint({1: 0xa1, 2: 0xb2}.get(n, 0xc3), 20)
        check(node == replace(FIXTURE[n], owner=owner), "registered keys or roles")
    links = {(e.source, e.destination): rule for rule, e in edges.items()}
    rights = {(g.source, g.destination): rule for rule, g in grants.items()}
    costs = {(18, 12): 3}
    for cost, route in enumerate((PRIMARY, BACKUP), 1):
        for a, b in zip(route, route[1:]):
            costs[a, b] = costs[b, a] = cost
    check(set(links) == set(costs) and set(rights) == {(1, 2), (2, 1)}, "effective directions")
    for pair, rule in links.items():
        check(len(rule) == 32 and edges[rule] == Edge(rule, *pair, 1, 1, 1, costs[pair], 1500, 7, 1),
              "transit terms")
    for pair, rule in rights.items():
        routes = (PRIMARY, BACKUP) if pair[0] == 1 else (PRIMARY[::-1], BACKUP[::-1])
        allowed = {links[a, b] for r in routes for a, b in zip(r, r[1:])}
        check(len(rule) == 32 and len(allowed) == 14 and
              grants[rule] == Connection(rule, *pair, 1, 1, 1, 3, 7, 1500, 1, allowed),
              "effective directional grant")
    return links, rights


def verify_delta(base, latest, case, links, rights):
    # Derive the expected changes independently of the Solidity reads.
    nodes, edges, grants = map(dict, (base.nodes, base.edges, base.connections))
    if case == "enroll":
        nodes[43] = replace(FIXTURE[43], owner=uint(0xc3, 20))
    elif case in ("forward", "reverse"):
        k = rights[1, 2] if case == "forward" else rights[2, 1]
        grants[k] = replace(grants[k], version=2, status=2, allowed_edges=())
    elif case == "owner":
        nodes[2] = Node(2, uint(0xd4, 20), 2, bytes(32), bytes(32), 2, 0)
        edges = {k: replace(v, status=2) if 2 in (v.source, v.destination) else v for k, v in edges.items()}
        grants = {k: replace(v, status=2, allowed_edges=()) for k, v in grants.items()}
    elif case in ("edge", "unused"):
        k = links[14, 8] if case == "edge" else links[18, 12]
        edges[k] = replace(edges[k], version=2, status=2)
        grants = {r: replace(g, allowed_edges=g.allowed_edges-{k}) for r, g in grants.items()}
    check((latest.nodes, latest.edges, latest.connections) == (nodes, edges, grants),
          "unexpected effective state for "+case)


def views(records):
    check(set(records) == {"base", "enroll", "forward", "reverse", "owner", "edge", "unused"}, "EVM cases")
    base = read(records["base"], 1)
    links, rights = verify_base(base)
    synthetic = Attestation(True, True, True, True, True, "finalized", False, False, True, True, True)
    states = {}
    for case in CASES:
        latest = base if case == "same" else read(records["base" if case == "advance" else case], 2)
        verify_delta(base, latest, case, links, rights)
        states[case] = StateView(base, latest, synthetic)
        states[case].check(PROFILE, base.checkpoint, NOW+6)
    return states, links, rights
