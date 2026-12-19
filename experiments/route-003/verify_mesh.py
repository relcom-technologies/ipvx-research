"""Audit one ROUTE-003 trial from the independent receiving taps and ledger."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture_reader import read_capture, bounded
from mesh import elapsed, fresh_core, occupancy, counterfactual
from topology import (CUT, PATHS, PEERS, PEER_LINKS, PROFILE, check, connection,
                      edge, handshakes, path, payload, state, tag)
from bcp import build
from bcp.wire import Reject, decode_ethernet, digest
from select_path import choose


def equal(actual, expected, reason):
    check(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), reason)


def instant(t):
    check(type(t) is int and 0 <= t <= 120_000_000, "event time")
    return t


def restore_setup(d, wires, stack, *, view=None):
    """Replay the shared 52 sessions and 136 announcements before either fault."""
    times = d["observed_us"]
    cores = {n: fresh_core(n, stack) for n in PEERS}
    if view is not None:
        # A caller-selected synthetic policy. Never derive it from a capture.
        for core in cores.values():
            core.state = view
    links = {}
    seen = set()

    def fresh(value):
        check(any(value) and value not in seen, "zero or repeated identifier")
        seen.add(value)

    def receive(i, a, b, kind, expected):
        check(d["frames"][i][:2] == [a, b], "wire order")
        f = decode_ethernet(wires[i], PROFILE)[2]
        check(f.kind == kind, "wire kind")
        clock = elapsed(times[i])
        if kind == 1:
            fresh(f.fields["nonce"])
            cores[a].sent_hello(f, clock["monotonic"])
        elif kind == 2:
            fresh(f.fields["responder_nonce"])
            cores[a].sent_challenge(f, clock["monotonic"])
        elif kind == 3:
            fresh(f.fields["session"])
            cores[a].sent_confirm(f, **clock)
            links[a, b] = links[b, a] = f.fields["session"]
        got = cores[b].receive(wires[i], **clock)
        check(got.action == expected, "admission")
        return got

    i = 0
    for group in handshakes():
        for a, b in group:
            receive(i, a, b, 1, "PENDING_CHALLENGE")
            receive(i+1, b, a, 2, "CONFIRM_SESSION")
            receive(i+2, a, b, 3, "ADMIT_SESSION")
            i += 3
    check(i == 156 and len(links) == 104, "setup")
    for j in range(156, 292):
        a, b, _ = d["frames"][j]
        got = receive(j, a, b, 4, "CACHE_ROUTE")
        if len(got.frame.fields["path"]) == 1:
            fresh(got.frame.fields["nonce"])
    equal(d["occupancy"], occupancy(cores), "local state")
    for n in (1, 2):
        paths = [(n,)+f.fields["path"] for f in cores[n].routes(**elapsed(times[291]))]
        check(paths == [p if n == 1 else p[::-1] for p in PATHS], "advertised choices")

    def up(n, cut):
        return {peer: {links[n, peer]} for peer in PEER_LINKS[n] if not cut or (n, peer) not in CUT}

    return cores, up, receive, fresh


def replay(source, d, wires, stack):
    check(set(d) == {"anchor_us", "both_down_us", "checkpoint", "control_us", "cut_requested_us",
                     "frames", "observed_us", "occupancy", "packets", "profile", "refusals", "schema",
                     "source", "too_large", "updates", "wall_us", "without_withdrawals"}, "decision fields")
    check(len(d["packets"]) == 13 and len(d["updates"]) == 6, "trial schedule")
    times = d["observed_us"]
    cores, up, receive, fresh = restore_setup(d, wires, stack)

    def pick(n, cut, at, size, traffic=0):
        return choose(cores[n], destination=3-n, connection=(connection(n, 3-n), 1),
                      up=up(n, cut), size=size, traffic=traffic, **elapsed(at))

    def refused(n, cut, at, size):
        try:
            pick(n, cut, at, size)
        except Reject as err:
            check(err.code == "NO_AUTHORIZED_ROUTE", "different rejection")
            return err.code
        raise ValueError("unexpected path")

    equal(d["too_large"], refused(source, False, times[291], 225), "oversize decision")
    last = times[291]
    down = instant(d["both_down_us"])
    for k, item in enumerate(d["packets"]):
        start = 292+7*k
        j = max(0, (k-1)//2)
        base = 23 if k else 3
        receipt = k > 0 and k % 2 == 0
        a = 3-source if receipt else source
        b = 3-a
        message = tag("message", source, j)
        data = payload(source, j)
        rh = digest(data)
        plain = build.receipt_plaintext(source, message, rh, 1) if receipt else data
        kind = 6 if receipt else 5
        picked, delivered = instant(item["picked_us"]), instant(item["delivered_us"])
        check(last <= picked <= times[start] and times[start+6] <= delivered, "application timing")
        choice = pick(a, bool(k), picked, len(plain)+16, kind-5)
        check(choice.nodes == path(base, j, a) and choice.cost == (7 if k == 0 else 14)+j, "rank")
        if not receipt:
            cores[a].journal.remember_request(a, b, message, rh, data)
        for i, (src, dst) in enumerate(zip(choice.nodes, choice.nodes[1:])):
            decision = receive(start+i, src, dst, kind, "FORWARD" if i < 6 else "DELIVER")
            f = decision.frame.fields
            check(f["path"] == choice.nodes and f["edges"] == choice.edges and
                  f["hop_index"] == i and f["message"] == message and f["request_hash"] == rh,
                  "packet binding")
            if i == 0:
                fresh(f["packet"])
                fresh(f["enc"])
                immutable = f["immutable"]
            check(f["immutable"] == immutable, "changed immutable packet")
            if i < 6:
                check(decision.plaintext is None, "plaintext at relay")
        disposition = "RECEIPT" if receipt else "DUPLICATE" if k == 1 else "NEW"
        check(decision.plaintext == plain and decision.disposition == disposition, "endpoint")
        equal(item, dict(kind=kind, disposition=disposition, plaintext_sha256=rh.hex()
                         if not receipt else digest(plain).hex(), picked_us=picked,
                         delivered_us=delivered, path=choice.nodes, cost=choice.cost), "delivery ledger")
        last = delivered
        if k == 0:
            asked = instant(d["cut_requested_us"])
            check(last <= asked < down, "link cut")
            last = down
        elif receipt:
            update = d["updates"][j]
            change = instant(update["at_us"])
            check(change >= last, "withdrawal before receipt")
            last = change
            view = state(j+1)
            equal(update, dict(at_us=change, latest=view.latest.checkpoint.encode().hex()), "withdrawal")
            x, y = path(23, j)[3:5]
            check({rule for rule, e in view.latest.edges.items() if e != cores[1].state.latest.edges[rule]}
                  == {edge(x, y), edge(y, x)}, "unrelated mutation")
            for core in cores.values():
                core.state = view
    final = instant(d["control_us"])
    check(last <= final < times[156]+5_000_000, "cache lifetime")
    equal(d["refusals"], [refused(n, True, final, 224) for n in (1, 2)], "final refusals")
    controls = [counterfactual(cores[n], up(n, True), final).nodes for n in (1, 2)]
    equal(controls, [path(23, 0, n) for n in (1, 2)], "failed age control")
    equal(d["without_withdrawals"], controls, "age control ledger")
    choice_us = d["packets"][1]["picked_us"]-down
    receipt_us = d["packets"][2]["delivered_us"]-down
    check(0 <= choice_us <= 1_000_000 and choice_us <= receipt_us <= 2_000_000, "late failover")
    check(cores[source].journal.db.execute("SELECT COUNT(*) FROM receipts WHERE phase=1").fetchone()
          == (6,) and cores[3-source].journal.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()
          == (6,), "duplicate execution or absent receipt")
    return dict(source=source, frames=len(wires), octets=sum(map(len, wires)),
                advertisements_us=times[291]-times[155], cut_us=down-asked,
                backup_choice_us=choice_us, backup_delivery_us=d["packets"][1]["delivered_us"]-down,
                backup_receipt_us=receipt_us, first_route_to_control_us=final-times[156],
                unique_deliveries=6, duplicate_deliveries=1, receipts=6, final_refusals=2,
                nonincreasing_wall_samples=sum(b <= a for a, b in zip(d["wall_us"], d["wall_us"][1:])))


def verify(directory, source):
    d, wires = read_capture(directory, source)
    with ExitStack() as stack:
        result = replay(source, d, wires, stack)
    return dict(result, sha256=sha256(bounded(directory/"transfer.pcap", 600000)).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: verify_mesh.py EVIDENCE_DIRECTORY SOURCE")
    print(json.dumps(verify(Path(sys.argv[1]), int(sys.argv[2])), indent=2, sort_keys=True))
