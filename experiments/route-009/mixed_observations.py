"""Derive expected router observations from reports already verified by audit9.

The caller supplies the Go placement. Public traffic identifies the node's
role, not the implementation language or the physical process.
"""
from ethernet import parameters
from profile8 import FAIL, HALT, PROFILE, check
from bcp.wire import decode_ethernet


def observe(rows, wires, case, node):
    """Count recovery roles once per trial and transmissions per local boot."""
    mode, kind, _, receiver, sender = parameters(case)
    check(type(node) is int and node in (7, 13), "unexpected Go placement")
    other = 20-node
    markers = [(n, op, args) for n, row in rows.items() for _, op, *args in row["events"]
               if op in ("defer", "resume", "superseded")]
    check(len(markers) == 3, "missing delayed decision")
    delayed = markers[0][2][1]
    check(markers == [(receiver, op, [sender, delayed]) for op in
                      ("defer", "resume", "superseded")], "wrong delayed decision")

    generations, replies, active = [], [], {}
    current = proof = forwarding = None
    hops = dict(tx_data=0, rx_data=0, tx_receipt=0, rx_receipt=0)
    for at, op, *args in rows[node]["events"]:
        if op == "boot":
            check(args == [len(generations)], "local generation order")
            current = dict(counts=[0]*7, boots=1, installs=0, replacements=0, direct=0)
            generations.append(current)
            active.clear()
        elif op in ("halt", "finish"):
            check(current is not None and forwarding is None, "unfinished generation")
            current = None
        elif op in ("tx", "rx"):
            peer, key = args
            packet = decode_ethernet(wires[key], PROFILE)[2]
            k, f = packet.kind, packet.fields
            direct = k == 4 and len(f["path"]) == 1 and f["path"][0] > 2
            if op == "tx":
                check(current is not None, "transmission outside local generation")
                current["counts"][k] += 1
                current["direct"] += int(direct)
            # Sending CONFIRM installs even if the peer defers it. Receiving
            # that same deferred CONFIRM never installs the earlier session.
            if k == 3 and (op == "tx" or key != delayed):
                check(current is not None and active.get(peer) != f["session"], "duplicate install")
                current["installs"] += 1
                current["replacements"] += int(peer in active)
                active[peer] = f["session"]
            if at < HALT:
                continue
            if k in (5, 6):
                check(current is not None and active.get(peer) == f["session"], "inactive data link")
                if op == "rx":
                    check(forwarding is None, "overlapping forwarding")
                    forwarding = (peer, k, f["immutable"])
                else:
                    check(forwarding is not None and forwarding[0] != peer
                          and forwarding[1:] == (k, f["immutable"]), "changed forwarded packet")
                    forwarding = None
            if peer != other:
                continue
            if k == kind:
                replies.append((op, key, f))
            if direct:
                check(proof is None and f["session"] == active.get(peer), "wrong return session")
                proof = f["session"]
            if k in (5, 6):
                check(f["session"] == proof, "wrong final hop session")
                hops[op+("_data" if k == 5 else "_receipt")] += 1

    restarts = len(generations)-1
    check(current is None and restarts == int(node in FAIL[mode]) and all(v == 1 for v in hops.values()),
          "generation or final hop coverage")
    check(len(replies) == 2 and replies[0][1] == delayed, "first recovery reply")
    (direction, _, old), (again, _, final) = replies
    initiator, responder = final["initiator"], final["responder"]
    expected = 13 if mode == "passive" else 7
    check(direction == again == ("rx" if node == receiver else "tx")
          and (old["initiator"], old["responder"]) == (initiator, responder) == (expected, 20-expected)
          and old["session"] != proof == final["session"] == active[other], "wrong recovery role")
    return dict(initiator=int(node == initiator), responder=int(node == responder),
                delayed_tx=int(direction == "tx"), delayed_rx=int(direction == "rx"),
                superseded=sum(n == node and op == "superseded" for n, op, _ in markers),
                restarts=restarts, generations=generations, **hops)
