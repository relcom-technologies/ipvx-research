"""Replay signed route refreshes in each local event order after IXO3."""
from collections import Counter, deque

from refresh21 import FIRST, STEP, TTL
from profile5 import PROFILE, check, connection, edge, elapsed, mac
from topology import path
from bcp.wire import decode_ethernet, digest, uint
from select_path import choose


def _edges(nodes):
    return tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))


def _policy(core, lane, index, at, proofs):
    """Both local directions must be live now, including the exact round suffix."""
    nodes, sessions = lane["nodes"], lane["sessions"]
    n, state, clock = core.local_nft, core.state, elapsed(at)
    point = state.packet.checkpoint
    state.check(PROFILE, point, clock["now"])
    check(state.latest.checkpoint == point, "changed refresh checkpoint")
    live = {f.encode() for f in core.routes(**clock)}
    for traffic, walk, ids, control, bulk in (
            (0, nodes, sessions, 144, 1308),
            (1, nodes[::-1], sessions[::-1], (154, 186)[index], 60)):
        a, b = walk[0], walk[-1]
        state.node(a, role=1)
        if n != b:
            proof = proofs[b]
            check(proof.encode() in live and proof.fields["session"] == ids[walk.index(n)],
                  "inactive refresh proof")
        policy, rules = (connection(a, b), 1), _edges(walk)
        for size in (control, bulk):
            state.authorize_path(walk, rules, connection=policy, traffic=traffic,
                                 size=size, max_hops=7)
        if n == a:
            route = choose(core, destination=b, connection=policy, up={walk[1]: {ids[0]}},
                           via=walk, traffic=traffic, size=control, **clock)
            check((route.nodes, route.edges, route.session) == (walk, rules, ids[0]),
                  "renewed route choice")


def _links(lanes, source):
    result = {}
    for i, lane in enumerate(lanes):
        nodes, ids = lane["nodes"], lane["sessions"]
        check(nodes == path((3, 23)[i], 0, source) and len(ids) == 7, "opening path")
        for walk, sessions in ((nodes, ids), (nodes[::-1], ids[::-1])):
            for hop, (a, b) in enumerate(zip(walk, walk[1:])):
                result[a, b] = i, walk, hop, sessions[hop]
    check(len(result) == 28, "opening edges")
    return result


def _frame(wire, pair, link, context, k):
    i, walk, hop, sid = link
    dst, src, frame = decode_ethernet(wire, PROFILE)
    f = frame.fields
    nodes = walk[:hop+1][::-1]
    token = digest(b"IPvX/STREAM-021/refresh\0"+context+uint(k, 8)+bytes([i, walk[0]]))
    issued = elapsed(FIRST+k*STEP)["now"]
    check(frame.kind == 4 and (src, dst) == tuple(map(mac, pair)) and
          f["session"] == sid and f["path"] == nodes and f["edges"] == _edges(nodes)
          and f["nodes"] == tuple((n, 1) for n in nodes) and
          (f["nonce"], f["issued"], f["expires"]) == (token, issued, issued+30),
          "refresh frame binding")
    return frame


def _replay(events, raw, cores, lanes, sequences, source, rows, run):
    links = _links(lanes, source)
    grants = {(n, i): [] for i, lane in enumerate(lanes) for n in lane["nodes"]}
    check(set(rows) == {n for n, _ in grants} and set(rows) <= events.keys(), "bulk roles")
    stops = [at for log in events.values() for at, op, *_ in log if op == "stop"]
    check(len(stops) == len(events) and min(stops) >= FIRST, "missing stop")
    last = (min(stops)-FIRST)//STEP
    final = FIRST+last*STEP
    check(3 <= last < 114 and final+1_000_000 <= min(stops) <= max(stops) < final+STEP,
          "quiet stop interval")
    killed = run.get("killed_us")
    if run["mode"] != "control":
        check(type(killed) is int and FIRST+3*STEP <= killed < final, "post-stop wave")
    else:
        check(killed is None, "control stop")
    traffic, outgoing, incoming = Counter(), {}, {}
    seq = sequences.copy()

    for n, log in events.items():
        # A local refresh callback is synchronous. Any extension and resulting
        # grants must precede the next input, even at equal timestamps.
        pending, seen, offers = deque(), {}, set()
        ready = finished = dead = False
        first = 3 if n == source else 0
        for at, op, *args in log:
            if pending:
                action = pending.popleft()
                check([op, *args][:len(action)] == action, "missing local extension or grant")
            else:
                check(op != "grant", "unsolicited grant")
                action = None
            if op == "ready":
                ready = True
            elif op == "killed":
                check(n == 7 and at == killed and not dead, "unexpected worker death")
                dead = finished = True
            elif op in ("sent", "received"):
                finished = True
            if at < FIRST or op not in ("tx", "rx", "grant"):
                continue
            k = (at-FIRST)//STEP
            start = FIRST+k*STEP
            check(k <= last and at < start+1_000_000, "refresh window")
            if op == "grant":
                number, i, until = args
                history = grants[n, i]
                check(all(type(x) is int for x in args) and ready and not finished and
                      number == k and until == start+TTL <= 190_000_000 and
                      (not history or at < history[-1][1] < until) and
                      (i or killed is None or start <= killed), "local grant timing")
                _policy(cores[n], lanes[i], i, at, seen[k, i])
                history.append((at, until))
                continue
            peer, key = args
            tx = op == "tx"
            pair = (n, peer) if tx else (peer, n)
            i, walk, hop, sid = link = links[pair]
            origin = walk[0]
            wire = raw[key]
            check(digest(wire).hex() == key, "refresh digest")
            f = _frame(wire, pair, link, lanes[i]["context"], k)
            check(f.fields["checkpoint"] == cores[n].state.packet.checkpoint, "refresh checkpoint")
            proofs = seen.setdefault((k, i), {})
            if tx:
                check(not dead and key not in outgoing, "unexpected refresh transmission")
                outgoing[key] = (pair, at)
                traffic[k, i] += 1
                seq[pair] += 1
                check(f.fields["sequence"] == seq[pair], "refresh sequence")
                if hop:
                    prior = proofs[origin].fields
                    check(action and all(f.fields[name][1:] == prior[name]
                                         for name in ("nodes", "edges", "node_signatures")),
                          "changed refresh suffix")
                else:
                    check(origin not in proofs and (i == 0 or action), "refresh origin order")
                    proofs[origin] = f
            else:
                check(key not in incoming and origin not in proofs, "repeated refresh")
                incoming[key] = (pair, at)
                result = cores[n].receive(wire, **elapsed(at))
                check(result.action == "CACHE_ROUTE", "refresh admission")
                proofs[origin] = result.frame
                if dead:
                    continue
                if n != walk[-1]:
                    pending.append(["tx", walk[hop+2]])
                    continue
            if len(proofs) == 2:
                _policy(cores[n], lanes[i], i, at, proofs)
                if k >= first and not finished:
                    check(ready, "offer before ready")
                    if n <= 2 and k == first:
                        offers.add(i)
                        if offers == {0, 1}:
                            pending.extend([["grant", k, lane, start+TTL] for lane in (0, 1)])
                    else:
                        pending.append(["grant", k, i, start+TTL])
            if tx and not hop and i == 0:
                pending.append(["tx", lanes[1]["nodes"][1 if n == source else -2]])
        check(not pending and (n != 7 or dead == (killed is not None)), "unfinished local wave")
        if n in (1, 2):
            check(all(n in seen.get((k, i), {}) for k in range(last+1) for i in (0, 1)),
                  "missing endpoint wave")

    check(outgoing.keys() == incoming.keys() and
          all(pair == incoming[key][0] and at <= incoming[key][1]
              for key, (pair, at) in outgoing.items()), "refresh delivery")
    for k in range(last+1):
        start = FIRST+k*STEP
        check(traffic[k, 1] == 14 and (traffic[k, 0] == 14 if killed is None or start+1_000_000 <= killed
              else traffic[k, 0] == 7 if start > killed else 7 <= traffic[k, 0] <= 14),
              "round coverage")
    for (n, _), history in grants.items():
        check(history and history[0][0] <= rows[n]["start_us"] < history[0][1], "worker start grant")
    return grants


def waves(events, raw, cores, lanes, sequences, source, rows, run):
    """Return local (issued_us, until_us) histories keyed by (node, lane)."""
    try:
        return _replay(events, raw, cores, lanes, sequences, source, rows, run)
    except (KeyError, IndexError, TypeError, OverflowError) as exc:
        raise ValueError("malformed wave evidence") from exc
