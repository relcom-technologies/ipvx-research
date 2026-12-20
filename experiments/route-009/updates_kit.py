"""Hand off only the signed observations and trusted tables for each router."""
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from propagation_review import (EFFECTIVE, bounded, cases, check, digest, document,
                                recording, views)
from checked_kit import instructions, shared
from profile8 import mac


def registry(snapshot):
    """Match the public field names used in the INTEROP-001 Go fixtures."""
    def rule(r):
        return dict(rule_id_hex=r.rule.hex(), version=r.version, status=r.status,
                    max_ciphertext=r.max_ciphertext, traffic_mask=r.traffic_mask)

    cp = snapshot.checkpoint
    return dict(
        fixture_only=True, network_access_allowed=False, profile_id_hex=snapshot.profile.hex(),
        checkpoint=dict(number=cp.number, timestamp=cp.timestamp, block_hash_hex=cp.block_hash.hex(),
                        state_root_hex=cp.state_root.hex()),
        finality_assumptions=dict(clock_trusted=True, authenticated_state_channel=True,
                                  chain_identity_matches=True, cl_synced=True, el_synced=True,
                                  el_cl_execution_hash_match=True, finality_tag="finalized",
                                  execution_optimistic=False, finalized_conflict=False),
        nodes=[dict(nft_hex=n.nft.to_bytes(32, "big").hex(), owner_hex=n.owner.hex(),
                    key_epoch=n.epoch, signing_public_key_hex=n.signing_key.hex(),
                    encryption_public_key_hex=n.encryption_key.hex(), mac_hex=mac(n.nft).hex(),
                    roles=n.roles, status=n.status) for _, n in sorted(snapshot.nodes.items())],
        edges=[dict(rule(e), from_nft=e.source, to_nft=e.destination, from_epoch=e.source_epoch,
                    to_epoch=e.destination_epoch, cost=e.cost) for _, e in sorted(snapshot.edges.items())],
        connections=[dict(rule(c), source_nft=c.source, destination_nft=c.destination,
                          source_epoch=c.source_epoch, destination_epoch=c.destination_epoch,
                          max_hops=c.max_hops, allowed_edges_hex=sorted(x.hex() for x in c.allowed_edges))
                     for _, c in sorted(snapshot.connections.items())])


def history(case, node, frames, trace, decisions):
    """Construct the input in wire order. Omit all outgoing routed frames."""
    install, = (us for us, n in case.updates if n == node)
    events = [{"us": install, "from": 0, "to": 0, "frame": ""}]
    for raw, item in zip(frames, trace, strict=True):
        sent, arrival, src, dst, kind = item[:5]
        if dst == node or (kind <= 3 and src == node):
            events.append({"us": arrival if dst == node else sent, "from": src, "to": dst,
                           "frame": raw[4]})
    events.sort(key=lambda e: e["us"])  # stable, install wins a tie
    task = dict(case=case.number, node=node, update=case.change, events=events)

    # Review the local input against the original full signed exchange.
    expected = []
    for item in trace:
        _, at, _, dst, kind = item[:5]
        if dst != node or kind < 4:
            continue
        height = 1 + int(install <= at)
        action = "CACHE_ROUTE"
        if kind >= 5:
            decision, = (d for d in decisions if d[:2] == [at, node])
            action = decision[3]
            check(decision[2] == height and action in ("FORWARD", "POLICY_DENIED"), "local decision")
            outgoing = [r for r in trace if r[2] == node and r[4] == kind]
            check(len(outgoing) == int(action == "FORWARD") and
                  (not outgoing or outgoing[0][0] == at), "recorded next hop")
        expected.append((case.number, node, at, kind, height, action))
    return shared.encoded(task), expected


def build(folder):
    raw = bounded(folder/"effective.json", 128 << 10)
    check(digest(raw).hex() == EFFECTIVE, "expected pinned readings")
    states, links, rights = views(document(raw))
    snapshots = {name: registry(states[name].latest)
                 for name in ("enroll", "unused", "forward", "reverse")}
    snapshots["base"] = registry(states["same"].packet)
    inputs, answers, seen = [], [], set()
    for case in cases():
        data = bounded(folder/f"{case.number:03}.json", 192 << 10)
        trace, (_, decisions, _), _, _ = recording(data, case, states, links, rights, seen)
        frames = document(data)["frames"]
        for node in (8, 14):
            row, expected = history(case, node, frames, trace, decisions)
            inputs.append(row)
            answers.extend(expected)

    tables, ports = shared.encoded(snapshots), b"".join(inputs)
    identity = digest(tables+ports).hex()
    result = "".join(" ".join(map(str, row))+"\n" for row in answers).encode("ascii")
    common = instructions()
    exercise = {k: common[k] for k in ("wire-format.json", "parameters.json", "policy.md")}
    exercise.update({"START.md": bounded(HERE/"updates-exercise.md", 16384),
                     "views.json": tables, "ports.jsonl": ports})
    review = {"expected.txt": result, "id.txt": (identity+"\n").encode("ascii")}
    print("input", identity, "answer", digest(result).hex(), "histories", len(inputs))
    print("counts", sorted(Counter((r[3], r[5]) for r in answers).items()))
    return {"exercise.zip": shared.archive(exercise), "review.zip": shared.archive(review)}


if __name__ == "__main__":
    check(len(sys.argv) == 3, "usage: updates_kit.py PROPAGATION_RECORDS NEW_DIRECTORY")
    dest = Path(sys.argv[2])
    dest.mkdir(mode=0o700)
    files = build(Path(sys.argv[1]))
    for name, data in files.items():
        with (dest/name).open("xb") as stream:
            stream.write(data)
    print(shared.manifest(files).decode("ascii"), end="")
