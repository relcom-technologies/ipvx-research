"""Synthetic effective registry reads for one sender in the offline gap exercise."""
from dataclasses import replace
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"route-008"))
import profile8
from profile5 import Checkpoint, StateView, digest, uint
from topology import check, connection, edge, owner, path, public, state_root

CASES = ("same", "advance", "enroll", "forward", "reverse", "owner", "edge", "unused")
POLL, REFRESH = 6_625_000, 6_750_000


def change(state: StateView, origin: int, case: str, us: int) -> StateView:
    """Apply at POLL, then to that result after both announcements at REFRESH."""
    check(type(origin) is int and origin in (1, 2) and case in CASES
          and type(us) is int and us in (POLL, REFRESH), "unexpected grant update")
    latest, dst = state.latest, 3-origin
    old = latest.checkpoint
    prior = 0 if us == POLL else {"advance": 32, "enroll": 1}.get(case, 0)
    check(old.number == state.packet.checkpoint.number + prior, "wrong prior height")
    if (case == "same" or (case == "advance" and us == REFRESH)
            or (us == POLL and case not in ("advance", "enroll"))):
        return state

    nodes, edges, grants = map(dict, (latest.nodes, latest.edges, latest.connections))
    if case == "enroll":
        n = 43 if us == POLL else 44
        check(set(nodes) == set(range(1, n)), "unexpected registration order")
        nodes[n] = public(n)
        check(len({key for row in nodes.values() for key in (row.signing_key, row.encryption_key)})
              == 2*len(nodes), "repeated public registration")
    elif case in ("forward", "reverse"):
        rule = connection(origin, dst) if case == "forward" else connection(dst, origin)
        grant = grants[rule]
        grants[rule] = replace(grant, version=grant.version+1, status=2, allowed_edges=frozenset())
    elif case == "owner":
        node = nodes[dst]
        nodes[dst] = replace(node, owner=owner(45), epoch=node.epoch+1, status=2, roles=0,
                             signing_key=bytes(32), encryption_key=bytes(32))
        # A transfer invalidates the pinned epochs without rewriting agreement versions.
        for rule, link in edges.items():
            if dst in (link.source, link.destination):
                edges[rule] = replace(link, status=2)
        for rule, grant in grants.items():
            if dst in (grant.source, grant.destination):
                grants[rule] = replace(grant, status=2, allowed_edges=frozenset())
    elif case in ("edge", "unused"):
        reverse = path(3, 1 if case == "edge" else 5, dst)
        rule = edge(*reverse[3:5])
        link = edges[rule]
        edges[rule] = replace(link, version=link.version+1, status=2)
        # Both active agreements lose only this directed allowsEdge result.
        for key, grant in grants.items():
            grants[key] = replace(grant, allowed_edges=grant.allowed_edges - {rule})

    number = old.number + (32 if case == "advance" else 1)
    root = state_root(nodes, edges, grants)
    block = digest(b"IPvX/ROUTE-009/grant-update\0" + uint(number, 8) + old.block_hash + root)
    point = Checkpoint(number, block, root, profile8.elapsed(us)["now"])
    return replace(state, latest=replace(latest, checkpoint=point, nodes=nodes,
                                         edges=edges, connections=grants))
