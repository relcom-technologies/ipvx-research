"""Offline path, frame and route-cache controls with synthetic sessions and clocks."""
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "route-001"), str(HERE.parents[1])]
from bcp import build
from bcp.core import Core, Session
from bcp.journal import Journal
from bcp.state import Attestation, Connection, Edge, Node, Snapshot, StateView
from bcp.wire import Checkpoint, Reject, digest, ethernet
from runners.bcp02.routes import advertise
from select_path import choose
from topology import NOW, PROFILE, check, connection, edge, encrypt, mac, owner, sign, state_root, tag


def clock(elapsed=0):
    return dict(now=NOW + int(elapsed), monotonic=elapsed, clock_trusted=True)


def session(a, b):
    return tag("bounds/session", *sorted((a, b)))


@contextmanager
def chain(count):
    """Provide one policy and two directed consents per adjacent pair."""
    nodes = {
        n: Node(n, owner(n), 1, sign(n).public_key().public_bytes_raw(),
                encrypt(n).public_key().public_bytes_raw(), 1, 1 if n in (1, count) else 2)
        for n in range(1, count + 1)
    }
    edges = {}
    for n in range(1, count):
        for a, b in ((n, n + 1), (n + 1, n)):
            rule = edge(a, b)
            edges[rule] = Edge(rule, a, b, 1, 1, 1, cost=1, max_ciphertext=1500,
                               traffic_mask=1, status=1)
    policy = Connection(connection(1, count), 1, count, 1, 1, 1, traffic_mask=1,
                        max_hops=7, max_ciphertext=1500, status=1,
                        allowed_edges=frozenset(edge(n, n + 1) for n in range(1, count)))
    policies = {policy.rule: policy}
    root = state_root(nodes, edges, policies)
    point = Checkpoint(1, digest(PROFILE + root), root, NOW)
    snapshot = Snapshot(PROFILE, point, nodes, edges, policies)
    trust = Attestation(authenticated=True, chain_identity_matches=True, el_synced=True,
                        cl_synced=True, execution_hash_matches=True, finality_tag="finalized",
                        optimistic=False, checkpoint_available=True)
    view = StateView(snapshot, snapshot, trust)
    with ExitStack() as stack:
        cores = {}
        for n in nodes:
            journal = Journal()
            stack.callback(journal.close)
            cores[n] = Core(PROFILE, n, mac(n), view, journal,
                            decryption_key=encrypt(n) if n == count else None)
        for n in range(1, count):
            sid = session(n, n + 1)
            link = Session(sid, n, n + 1, mac(n), mac(n + 1), 1, 1, NOW + 120, 120)
            for receiver in (n, n + 1):
                cores[receiver]._sessions[sid] = link
        yield cores


def receive(cores, a, b, frame, elapsed=0):
    return cores[b].receive(ethernet(mac(b), mac(a), frame.encode()), **clock(elapsed))


def announce(cores, sequence=1, elapsed=0):
    """Each relay extends the suffix admitted by its own receive path."""
    view = cores[1].state
    snap = view.packet
    nonce = tag("bounds/route", len(cores), sequence)
    issued = clock(elapsed)["now"]
    suffix = None
    for n in range(len(cores), 1, -1):
        next_edge = (edge(n, n + 1), 1) if suffix else None
        frame = advertise(PROFILE, snap.checkpoint, snap.nodes[n], sign(n), session(n - 1, n),
                          sequence, nonce, issued, issued + 30, suffix=suffix, edge=next_edge, view=view)
        if suffix:
            check(frame.fields["node_signatures"][1:] == suffix.fields["node_signatures"],
                  "changed suffix signatures")
        outcome = receive(cores, n, n - 1, frame, elapsed)
        check(outcome.action == "CACHE_ROUTE", "route admission")
        suffix = outcome.frame
    return suffix


def pick(cores, plaintext_size, elapsed=0):
    return choose(cores[1], destination=len(cores), connection=(connection(1, len(cores)), 1),
                  up={2: {session(1, 2)}}, traffic=0, size=plaintext_size + 16, **clock(elapsed))


def rejection(expected, function, *args):
    try:
        function(*args)
    except Reject as err:
        check(err.code == expected, f"expected {expected}, got {err.code}")
        return err.code
    raise ValueError(f"{function.__name__} accepted, expected {expected}")


def packet(cores, path, plaintext):
    snap = cores[1].state.packet
    end = len(cores)
    return build.packet(PROFILE, 5, snap.checkpoint, snap.nodes[1], snap.nodes[end],
                        snap.connections[connection(1, end)], digest(b"bounds/message"),
                        digest(b"bounds/packet"), plaintext, path.nodes, path.edges,
                        path.session, 1, 0, sign(1), sign(1), encrypt(end).public_key(),
                        issued=NOW, expires=NOW + 60)


def path_case(count):
    with chain(count) as cores:
        route = announce(cores)
        check(cores[1].routes(**clock()) == [route], "route unavailable after admission")
        check(route.fields["path"] == tuple(range(2, count + 1)), "unexpected suffix")
        result = dict(nodes=count, suffix_nodes=len(route.fields["path"]),
                      route_bytes=len(route.encode()))
        if count == 9:
            # One plaintext byte easily fits the MTU. Isolate the node limit.
            result["choice"] = rejection("NO_AUTHORIZED_ROUTE", pick, cores, 1)
            result["authorization"] = rejection("ROUTE_INVALID", cores[1].state.authorize_path,
                                                (1,) + route.fields["path"],
                                                ((edge(1, 2), 1),) + route.fields["edges"])
            return result

        limit = 784 - 72 * count
        path = pick(cores, limit)
        check(path.nodes == tuple(range(1, count + 1)) and path.cost == count - 1, "wrong choice")
        payload = bytes(i % 251 for i in range(limit))
        frame = packet(cores, path, payload)
        result.update(plaintext_bytes=limit, data_bytes=len(frame.encode()),
                      oversize_choice=rejection("NO_AUTHORIZED_ROUTE", pick, cores, limit + 1),
                      oversize_packet=rejection("PACKET_TOO_LARGE", packet, cores, path, payload + b"x"))
        for hop, (a, b) in enumerate(zip(path.nodes, path.nodes[1:])):
            if hop:
                frame = build.rewrap(outcome.frame, session(a, b), 1, hop, sign(a))
            check(len(frame.encode()) == 1500, "DATA size at MTU")
            outcome = receive(cores, a, b, frame)
            if b != count:
                check(outcome.action == "FORWARD" and outcome.plaintext is None, "relay decision")
        check(outcome.action == "DELIVER" and outcome.disposition == "NEW"
              and outcome.plaintext == payload, "endpoint delivery")
        result["delivery"] = outcome.disposition
        return result


def cache_case():
    """Pace a single peer at one advertisement per replenished control token."""
    with chain(2) as cores:
        def visible(elapsed):
            return sorted(f.fields["sequence"] for f in cores[1].routes(**clock(elapsed)))

        for seq in range(1, 65):
            announce(cores, seq, (seq - 1) / 16)
        full = visible(4)
        check(full == list(range(1, 65)), "expected 64 distinct advertisements")
        overflow = rejection("POLICY_DENIED", announce, cores, 65, 4)
        # A rate-limit rejection would occur before committing the sequence.
        replay = rejection("SESSION_REPLAY", announce, cores, 65, 4 + 1 / 16)
        at_deadline = visible(5)
        check(at_deadline == full, "early eviction")
        after = visible(5 + 1 / 16)
        check(after == full[1:], "first entry expiry")
        announce(cores, 66, 5 + 1 / 16)
        restored = visible(5 + 1 / 16)
        check(restored == after + [66], "cache slot reuse")
        check(visible(10 + 1 / 16) == [66] and not visible(10 + 2 / 16), "cache expiry")
        expired = rejection("NO_AUTHORIZED_ROUTE", pick, cores, 1, 10 + 2 / 16)
        announce(cores, 67, 10 + 2 / 16)
        recovered = pick(cores, 1, 10 + 2 / 16)
        check(recovered.nodes == (1, 2), "route refresh")
        return dict(entries=len(full), advertisement_65=overflow, retry_65=replay,
                    at_five_seconds=len(at_deadline), after_first_expiry=len(after),
                    after_refill=len(restored), all_expired=expired, refreshed_path=recovered.nodes)


if __name__ == "__main__":
    print(json.dumps({"paths": [path_case(n) for n in range(2, 10)], "cache": cache_case()},
                     sort_keys=True, indent=2))
