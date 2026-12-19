"""Compute candidate two-port positions in one pinned offline exercise."""
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import sys
from zipfile import ZipFile


TASK_HASH = "c05439cd2bed81526830610ced13eac6f27b93779f61e72929f1d5472c1685e6"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inventory(raw):
    config = json.loads(raw)
    nodes = {r["nft"]: r for r in config["nodes"]}
    require(len(nodes) == 42 and all(r["status"] == r["epoch"] == 1 for r in nodes.values()),
            "static registrations")
    edges = {(r["source"], r["destination"]): r for r in config["edges"]}
    rules = {(r["source"], r["destination"]): r for r in config["connections"]}
    require(len(edges) == 104 and all((v, u) in edges for u, v in edges), "directed edges")
    for r in [*edges.values(), *rules.values()]:
        require(r["version"] == r["source_epoch"] == r["destination_epoch"] == r["status"] == 1,
                "unexpected version or status")
    neighbors = {n: sorted(v for u, v in edges if u == n) for n in nodes}
    endpoints = sorted(n for n, row in nodes.items() if row["roles"] == 1)
    require(len(endpoints) == 2, "endpoint roles")
    assignments = []
    for n, peers in sorted(neighbors.items()):
        if nodes[n]["roles"] != 2 or len(peers) != 2:
            continue
        probes = [p for p in peers if (-len(peers), n) < (-len(neighbors[p]), p)]
        assignments.append(dict(node=n, ports=peers, probes=probes))

    def paths(origin, target):
        # The input has no external policy source. Both directions must be listed.
        forward, back = rules[origin, target], rules[target, origin]
        limit = min(forward["max_hops"], back["max_hops"])
        approved = {}
        for (u, v), edge in edges.items():
            reverse = edges[v, u]
            if (edge["rule"] in forward["allowed_edges"] and reverse["rule"] in back["allowed_edges"]
                    and all(x["traffic_mask"] & 1 and x["max_ciphertext"] >= 224 for x in (edge, forward))
                    and all(x["traffic_mask"] & 2 and x["max_ciphertext"] >= 186 for x in (reverse, back))):
                approved[u, v] = edge["cost"]

        def visit(steps, cost):
            u = steps[-1]
            if u == target:
                if 700 + 72 * len(steps) + 224 <= 1500:
                    yield cost, steps
                return
            if len(steps) - 1 >= limit:
                return
            for v in neighbors[u]:
                if (u, v) in approved and v not in steps and (v == target or nodes[v]["roles"] == 2):
                    yield from visit(steps+[v], cost + approved[u, v])

        return sorted(visit([origin], 0))

    outward, inbound = paths(*endpoints), paths(*endpoints[::-1])
    require(sorted((weight, road[::-1]) for weight, road in inbound) == outward, "direction mismatch")
    pairs = [[i, j] for i, j in combinations(range(len(outward)), 2)
             if set(outward[i][1][1:-1]).isdisjoint(outward[j][1][1:-1])]
    candidates = {entry["node"] for entry in assignments}
    routes = []
    for cost, path in outward:
        middle = [n for n in path if n in candidates]
        require(len(middle) == 2 and tuple(middle) in edges, "nonadjacent assignment")
        routes.append(dict(cost=cost, path=path, middle=middle))
    require({n for r in routes for n in r["middle"]} == candidates, "uncovered assignment")
    return dict(task_sha256=TASK_HASH, registry_sha256=sha256(raw).hexdigest(),
                assignments=assignments, routes=routes, disjoint_route_indices=pairs)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "usage: placements.py exercise.zip")
    with Path(sys.argv[1]).open("rb") as stream:
        require(sha256(stream.read()).hexdigest() == TASK_HASH, "unexpected exercise archive")
        stream.seek(0)
        with ZipFile(stream) as z:
            print(json.dumps(inventory(z.read("registry.json")), indent=2))
