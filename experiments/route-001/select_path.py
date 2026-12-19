"""Source choice among routes admitted by the BCP core, without network I/O."""
from dataclasses import dataclass

from bcp.wire import Reject, require


@dataclass(frozen=True, order=True)
class Path:
    cost: int
    hops: int
    nodes: tuple
    edges: tuple
    session: bytes


def admitted(core, *, destination, connection, up, traffic, size, now, monotonic, clock_trusted,
             via=None, disjoint_from=None):
    """Iterate all permitted first edges while the caller holds the state/journal guard."""
    require(type(traffic) is int and 0 <= traffic <= 2 and type(size) is int and size >= 16,
            "POLICY_DENIED")
    require(type(now) is int and now >= 0 and clock_trusted is True, "TIME_UNTRUSTED")
    source = core.local_nft
    state = core.state
    require(state is not None, "STATE_UNAVAILABLE")
    state.check(core.profile, state.packet.checkpoint, now)
    state.node(source, role=1)
    state.node(destination, role=1)
    routes = core.routes(now=now, monotonic=monotonic, clock_trusted=clock_trusted)
    if not routes:
        # Core.routes filters individual rejections. An empty set can also
        # mean that the whole view conflicts with our saved checkpoint.
        # Check it after the core has validated the local clock.
        core.journal.checkpoint(state.latest.checkpoint, state.attestation.latest_extends_saved)
    for frame in routes:
        f = frame.fields
        first = f["path"][0]
        if f["path"][-1] != destination or first not in up or f["session"] not in up[first]:
            continue
        path = (source,) + f["path"]
        # Optional ROUTE-004 constraints can remove candidates only. They
        # supply neither edges nor permission to send a response.
        if via is not None and path != via:
            continue
        if disjoint_from is not None and (path == disjoint_from or
                                          not set(disjoint_from[1:-1]).isdisjoint(path[1:-1])):
            continue
        # 716 + 72 bytes per node + plaintext. Size already includes the 16-byte tag.
        if 700 + 72 * len(path) + size > 1500:
            continue
        for e in state.packet.edges.values():
            if (e.source, e.destination) != (source, first):
                continue
            edges = ((e.rule, e.version),) + f["edges"]
            try:
                cost = state.authorize_path(path, edges, connection=connection, traffic=traffic,
                                            size=size, max_hops=len(edges))
            except Reject as err:
                if err.code not in ("POLICY_DENIED", "KEY_REVOKED", "ROUTE_INVALID"):
                    raise
                continue
            yield Path(cost, len(edges), path, edges, f["session"])


def choose(core, *, destination, connection, up, traffic, size, now, monotonic, clock_trusted,
           via=None, disjoint_from=None):
    """The caller holds the state/journal guard and supplies current local liveness."""
    best = min(admitted(core, destination=destination, connection=connection, up=up,
                        traffic=traffic, size=size, now=now, monotonic=monotonic,
                        clock_trusted=clock_trusted, via=via, disjoint_from=disjoint_from),
               default=None)
    require(best is not None, "NO_AUTHORIZED_ROUTE")
    return best
