"""Check an offline inventory against the public fixture and path policy."""
from pathlib import Path
from itertools import combinations
import json
import sys

repo, review, listing = map(Path, sys.argv[1:])
sys.path.insert(0, str(repo/"experiments/route-005"))
from profile5 import PROFILE, NOW, view, edge, connection, check, message, payload
from topology import PATHS, PEER_LINKS
from bcp import build
from bcp.wire import digest

test = json.loads((review/"checkpoint-example.json").read_bytes())
data = json.loads(listing.read_bytes())
state = view(test["roster"])
state.check(PROFILE, state.packet.checkpoint, NOW)
check(state.packet.checkpoint.encode().hex() == test["checkpoint"], "checkpoint mismatch")
expected = sorted(n for n, peers in PEER_LINKS.items() if len(peers) == 2 and n not in (1, 2))
check(len(expected) == 24 and expected == [row["node"] for row in data["assignments"]], "assignment")
for row in data["assignments"]:
    n = row["node"]
    peers = sorted(PEER_LINKS[n])
    check(row["ports"] == peers and row["probes"] == [p for p in peers if
          len(PEER_LINKS[p]) < 2 or (len(PEER_LINKS[p]) == 2 and n < p)], "port or discovery")
paths = [tuple(row["path"]) for row in data["routes"]]
check(len(paths) == len(set(paths)) == 12 and set(paths) == set(PATHS), "fixture path set")
allowed = 0
for row, path in zip(data["routes"], paths, strict=True):
    check(row["middle"] == list(path[3:5]), "pair mismatch")
    for route in (path, path[::-1]):
        start, end = route[0], route[-1]
        edges = tuple((edge(a,b),1) for a,b in zip(route, route[1:]))
        body = payload(start,0)
        request = digest(payload(end,0))
        receipt = build.receipt_plaintext(end, message(end,0), request, 2, request)
        for t, plain in enumerate((body, receipt)):
            size = len(plain) + 16
            cost = state.authorize_path(route, edges, connection=(connection(start,end),1),
                                        traffic=t, size=size, max_hops=len(edges))
            check(cost == row["cost"] and size == (224,186)[t], "cost or size")
            allowed += 1
pairs = [[i,j] for i,j in combinations(range(len(paths)),2) if set(paths[i]) & set(paths[j]) == {1,2}]
check(pairs == data["disjoint_route_indices"] and len(pairs) == 36, "pair inventory")
print("BCP checkpoint and costs matched",allowed,"path decisions,",len(expected),"two-port positions,",len(pairs),"disjoint pairs")
