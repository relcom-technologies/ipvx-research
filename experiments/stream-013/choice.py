"""Project a source's admitted routes. Never consult another node's cache."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"route-001"), str(HERE.parents[1])]
from bcp.wire import Reject, require
from select_path import admitted
import rank


def _excluded(err):
    if err.code not in ("POLICY_DENIED", "KEY_REVOKED", "ROUTE_INVALID"):
        raise err


def _return_allowed(state, nodes, connection, size):
    """For each hop find one permitted edge under the same reverse policy."""
    if 700 + 72*len(nodes) + size > 1500:
        return False
    rule, version = connection
    policy = state.packet.connections.get(rule)
    if policy is None or policy.version != version:
        return False
    edges = []
    for a, b in zip(nodes, nodes[1:]):
        for key in policy.allowed_edges:
            e = state.packet.edges.get(key)
            if e is None or (e.source, e.destination) != (a, b):
                continue
            try:
                state.edge(key, e.version, a, b, traffic=1, size=size)
            except Reject as err:
                _excluded(err)
                continue
            edges.append((key, e.version))
            break
        else:
            return False
    try:
        for length in (size, 60):
            state.authorize_path(nodes, edges, connection=connection, traffic=1,
                                 size=length, max_hops=len(edges))
    except Reject as err:
        _excluded(err)
        return False
    return True


def offers(core, *, destination, forward, reverse, up, now, monotonic, clock_trusted):
    """The caller holds the same state and journal guard as ROUTE-001."""
    candidates = admitted(core, destination=destination, connection=forward, up=up,
                          traffic=0, size=144, now=now, monotonic=monotonic,
                          clock_trusted=clock_trusted)
    seen, masks = {}, {}
    for route in candidates:
        try:
            core.state.authorize_path(route.nodes, route.edges, connection=forward, traffic=0,
                                      size=1308, max_hops=route.hops)
        except Reject as err:
            _excluded(err)
            continue
        if route.nodes not in masks:
            returning = route.nodes[::-1]
            mask = 0
            if _return_allowed(core.state, returning, reverse, 154):
                mask = 3 if _return_allowed(core.state, returning, reverse, 186) else 1
            masks[route.nodes] = mask
        if masks[route.nodes]:
            # Refreshed advertisements can name the very same local route.
            seen[route] = masks[route.nodes]
            require(len(seen) <= rank.MAX_OFFERS, "POLICY_DENIED")
    return tuple((mask, route) for route, mask in seen.items())


def choose_pair(options):
    """Return concrete routes only when a complete assignment is possible."""
    answer = rank.select(rank.encode(options))
    require(answer != b"\0", "NO_AUTHORIZED_ROUTE")
    _, i, j = struct.unpack(">BHH", answer)
    return options[i][1], options[j][1]
