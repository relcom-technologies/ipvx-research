"""Reconcile private NODE-003 probe records without loading the service or its policy.

Checks agreement of the recorded observations. Frame digests and the file readback
are supplied by the probe. This is not a signature verifier or a packet capture.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re


IDS = {"A": 1, "B": 2, "R": 3, "S": 4}
COST = {"R": 2, "S": 4}
LINKS = ("AR", "AS", "BR", "BS")  # profile_cli.wire session order
FIRST = dict(baseline="RR", clean="R", one="RS", two="RSR", three="RSR", cap="RR",
             withdraw="R", suspend="RS", blocked="R", expired="R", restart="RS", late="RS")
STOP = {"three", "blocked", "expired", "withdraw"}
WAIT, SPAN = 5000, 15000
SIZE, CHUNK = 265, 128
IMMUTABLE = ("kind", "size", "packet", "message", "request", "immutable", "encryption",
             "signature", "grant", "path", "edges")
OFFER = ("nonce", "issued", "expires")


def need(ok, what):
    if not ok:
        raise ValueError(what)


def token(value):
    need(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "digest field")
    return value


def number(value):
    need(type(value) is int and value >= 0, "counter or clock")
    return value


def edges(path):
    return [[sha256(bytes([a, b])).hexdigest(), 1] for a, b in zip(path, path[1:])]


def fields(event, names):
    return tuple(event[k] for k in names)


def link(source, target):
    pair = source + target
    return pair if pair in LINKS else pair[::-1]


def reconcile(run, totals, seen):
    """Match both ends in per-link order. Only trailing ROUTE may be in flight."""
    sessions = dict(zip(LINKS, run["sessions"], strict=True))
    for sid in sessions.values():
        need(token(sid) not in seen["session"], "session reuse")
        seen["session"].add(sid)
    clocks, seq, setup = Counter(), Counter(), defaultdict(list)
    tx, rx = defaultdict(list), defaultdict(list)
    forward, pending, packets, arrivals = {}, {}, defaultdict(list), {}
    offers = Counter()
    for e in run["events"]:
        role, peer, direction, kind = fields(e, ("role", "peer", "direction", "kind"))
        need(role in IDS and peer in IDS and direction in ("tx", "rx")
             and 1 <= number(kind) <= 6, "unexpected event")
        need(number(e["ms"]) >= clocks[role], "local clock regression")
        clocks[role] = e["ms"]
        src, dst = (role, peer) if direction == "tx" else (peer, role)
        line = link(src, dst)
        need(line in sessions, "off-topology event")
        token(e["h"])
        number(e["size"])
        (tx if direction == "tx" else rx)[src + dst].append(e)
        if direction == "tx":
            need(e["h"] not in seen["wire"], "duplicate Ethernet transmission")
            seen["wire"].add(e["h"])
            totals[kind] += 1
        if "withheld" in e:
            need(e["withheld"] is True and role in "RS" and peer == "B" and
                 direction == "rx" and kind == 6 and e["hop"] == 0, "invalid suppression")
            # forward() reserved the next relay-to-A sequence before the test cut.
            seq[role + "A"] += 1
        if kind < 4:
            need((src in "RS") == (kind != 2) and e["size"] == (282 if kind == 1 else 402),
                 "handshake direction or size")
            setup[role + peer].append(kind)
            continue
        need(setup[role + peer] == [1, 2, 3], "traffic before handshake")
        need(e["session"] == sessions[line], "wrong link session")
        if direction == "tx":
            seq[src + dst] += 1
            need(number(e["sequence"]) == seq[src + dst], "outgoing sequence")
        if kind == 4:
            path = [IDS[src]] if src in "AB" else [IDS[src], 3 - IDS[dst]]
            need(e["size"] == 254 + 144 * len(path), "ROUTE size")
            if direction == "rx":
                need(e["decision"] == "CACHE_ROUTE", "route rejected")
                if role in "RS":
                    need((role, peer) not in forward, "unexported relay suffix")
                    forward[role, peer] = e
                elif role == "A":
                    offers[peer] += 1
            elif role in "RS":
                origin = "B" if peer == "A" else "A"
                suffix = forward.pop((role, origin))
                need(fields(e, OFFER) == fields(suffix, OFFER), "changed route suffix")
            need(e["path"] == path and e["edges"] == edges(path)
                 and number(e["issued"]) + 10 == e["expires"], "ROUTE advertisement")
            if direction == "tx" and role in "AB":
                need(token(e["nonce"]) not in seen["nonce"], "replayed advertisement")
                seen["nonce"].add(e["nonce"])
            continue
        if direction == "tx":
            if role in "RS":
                need(pending.pop(role, None) == e["packet"], "forwarding without ingress")
            packets[token(e["packet"])].append(e)
        else:
            if role in "RS" and not e.get("withheld"):
                need(role not in pending, "unforwarded packet")
                pending[role] = e["packet"]
            arrivals[e["h"]] = e
    need(len(setup) == 8 and all(v == [1, 2, 3] for v in setup.values()), "handshake count")
    need(not pending and not forward and set(offers) == {"R", "S"}, "missing route export or admission")
    for pair in tx.keys() | rx.keys():
        sent, received = tx[pair], rx[pair]
        need(len(received) <= len(sent), "unmatched receive")
        for a, b in zip(sent, received):
            keys = ("kind", "size", "h")
            if a["kind"] >= 4:
                keys += ("sequence", "session")
            if a["kind"] == 4:
                keys += (*OFFER, "path", "edges")
            if a["kind"] >= 5:
                keys += (*IMMUTABLE, "hop")
            need(fields(a, keys) == fields(b, keys), "different frame on " + pair)
        tail = sent[len(received):]
        need(all(e["kind"] == 4 for e in tail), "unobserved non-ROUTE transmission")
        totals["in_flight"] += len(tail)
    for hops in packets.values():
        hops.sort(key=lambda e: number(e["hop"]))
        first = hops[0]
        for k in ("packet", "immutable", "signature", "encryption"):
            need(token(first[k]) not in seen[k], "reused " + k)
            seen[k].add(first[k])
        src, dst = "AB" if first["kind"] == 5 else "BA"
        mid = first["peer"]
        path = [IDS[src], IDS[mid], IDS[dst]]
        need(mid in "RS" and first["role"] == src and first["path"] == path and
             first["edges"] == edges(path) and number(first["grant"]) == 1, "packet path")
        relay = arrivals[first["h"]]
        need(relay["decision"] == "FORWARD" and first["hop"] == 0, "relay admission")
        if relay.get("withheld"):
            need(len(hops) == 1 and first["kind"] == 6, "forwarded withheld packet")
            totals["withheld"] += 1
        else:
            need(len(hops) == 2, "missing or extra forwarding")
            second = hops[1]
            need((second["role"], second["peer"], second["hop"]) == (mid, dst, 1)
                 and fields(second, IMMUTABLE) == fields(first, IMMUTABLE), "changed relay packet")
    return sessions, offers, packets, arrivals


def choices(case, e, sessions, cache, index, prior):
    expected = []
    for via in "RS":
        need(via in cache and 0 <= e["ms"] - cache[via] <= WAIT,
             "missing fresh path via " + via)
        if case == "cap" and index and via == "S":
            continue
        path = [1, IDS[via], 2]
        expected.append([COST[via], 2, path, edges(path), sessions["A" + via]])
    candidates = e["eligible"]
    if case == "baseline":
        # The predecessor enumerates each still-valid advertisement.
        need(all(p in expected for p in candidates) and candidates == sorted(candidates)
             and all(p in candidates for p in expected), "baseline candidates")
    else:
        need(candidates == expected, "admitted candidates")
    winner = min(expected, key=lambda p: (case != "baseline" and p[2][1] == prior, p))
    need(e["path"] == winner[2] and e["session"] == winner[4], "incorrect choice")


def schedule(case, e, block, attempt, first, previous):
    now = number(e["sent_ms"])
    need(now >= e["ms"], "transmission precedes dispatch")
    due = end = 0
    prior = None
    if attempt > 1:
        prior = IDS[previous["peer"]]
        due = previous["sent_ms"] + (2 if case == "suspend" else 1) * WAIT
        end = first + SPAN
        need(due <= now < end, "retry outside opportunity")
    if case != "baseline":
        names = ("prior", "attempt", "offset", "grant_version", "previous_due", "deadline")
        need(fields(e, names) == (prior, attempt, block * CHUNK, 1, due, end), "retry cursor")
    return prior


def verify(row):
    case, runs, ids = fields(row, ("case", "runs", "ids"))
    token(row["profile"])
    token(row["digest"])
    need(len(ids) == len(set(map(token, ids))) == 3, "message identifiers")
    restarted = case in ("restart", "late")
    need(len(runs) == 1 + restarted, "launch count")
    failed = case in STOP
    trace = FIRST[case]
    routers = trace + ("" if failed else "RR")
    losses = len(trace) - int(not failed)
    seen, totals = defaultdict(set), Counter()
    requests, delays = {}, []
    stored = confirmed = index = 0
    first = previous = None
    for launch, run in enumerate(runs):
        sessions, offers, packets, arrivals = reconcile(run, totals, seen)
        events = run["events"]
        final = run["final"]
        need(final["role"] == "A" and final["failed"] is False, "service failure")
        if launch:
            resumed = min(e["ms"] for e in events)
            need(resumed >= max(e["ms"] for e in runs[0]["events"]), "restart clock regression")
            need(resumed >= first + 6000 if case == "late" else resumed < first + WAIT,
                 "unexpected startup time")
        a = [e for e in events if e["role"] == "A"]
        b = [e for e in events if e["role"] == "B" and e["kind"] >= 5]
        start = index
        cache, refreshed, credits = {}, set(), []
        for e in a:
            if e["kind"] == 4 and e["direction"] == "rx":
                cache[e["peer"]] = e["ms"]
                refreshed.add(e["peer"])
            if e["kind"] == 6:
                need(credits and credits.pop() is e, "unexpected or reordered credit")
                continue
            if e["kind"] != 5:
                continue
            need(not credits and index < len(routers) and e["peer"] == routers[index],
                 "unexpected DATA or overlapping blocks")
            block = max(0, index + 1 - len(trace))
            attempt = 1 if block else index + 1
            if index == 0:
                first = e["sent_ms"]
            if not block:
                need(refreshed == {"R", "S"}, "missing refresh before first-block attempt")
                refreshed.clear()
                if index:
                    delays.append(e["sent_ms"] - previous["sent_ms"])
            prior = schedule(case, e, block, attempt, first, previous)
            choices(case, e, sessions, cache, index, prior)
            message = ids[block]
            request = token(e["request"])
            need(message == e["message"] and requests.setdefault(message, request) == request,
                 "record changed on retry")
            end = min((block + 1) * CHUNK, SIZE)
            # Ethernet + 3-node protected envelope + IXT1 record / phase-2 ACK.
            need(e["size"] == 946 + 72 + end - block * CHUNK, "DATA size")
            pos = 2 * (index - start)
            delivery, answer = b[pos:pos + 2]
            hop = packets[e["packet"]][1]
            need(arrivals[hop["h"]] is delivery and
                 delivery["decision"] == ("NEW" if attempt == 1 else "DUPLICATE")
                 and (delivery["before"], delivery["stored"]) == (stored, end), "receiver prefix")
            stored = end
            need((answer["kind"], answer["direction"], answer["size"]) == (6, "tx", 946 + 162)
                 and answer["peer"] == e["peer"] and answer["message"] == message
                 and answer["request"] == request, "unrelated RECEIPT")
            withheld = index < losses
            need(arrivals[answer["h"]].get("withheld", False) is withheld, "wrong withheld reply")
            if not withheld:
                receipt = arrivals[packets[answer["packet"]][1]["h"]]
                need(receipt["decision"] == "RECEIPT" and receipt["confirmed"] == end
                     and confirmed == block * CHUNK, "sender prefix")
                limit = (e["sent_ms"] if block else first) + SPAN
                need(e["sent_ms"] <= receipt["ms"] < limit, "credit outside block lifetime")
                credits.append(receipt)
                confirmed = end
            previous = e
            index += 1
        need(not credits and len(b) == len(packets) == 2 * (index - start), "unbound exchange")
        need(index == (1 if restarted and not launch else len(routers)), "launch boundary")
        if case == "expired":
            need(offers == {"R": 1, "S": 1}, "unexpected B refresh")
        elif failed:
            need(refreshed == {"R", "S"} and all(
                cache[r] >= row["ended"] - WAIT for r in "RS"), "no live refresh after final loss")
        for r in "RS":
            totals[r] += offers[r]
        totals["skipped"] += number(final["counters"].get("skipped", 0))
    need(len(set(requests.values())) == len(requests), "request digest collision")
    need(totals["withheld"] == losses and totals[5] == 2 * index
         and totals[6] == 2 * index - losses, "packet accounting")
    need(totals["skipped"] == {"blocked": 2, "expired": 2, "suspend": 1}.get(case, 0),
         "skipped opportunities")
    need(final["paths"] == ({} if case in ("blocked", "expired", "withdraw") else
                            {"R": 2} if case == "cap" else COST), "final route availability")
    expected = sorted(ids[:1] if failed else ids)
    need(row["requested"] == row["delivered"] == expected
         and row["credited"] == ([] if failed else expected), "journal identities")
    need((row["stored"], row["confirmed"]) == (stored, confirmed) and
         row["hint"] is None and row["attempts"] == (len(trace) if failed else 0), "final cursor")
    reason = "POLICY_DENIED" if case == "withdraw" else "TIMEOUT" if failed else None
    result = "POLICY_DENIED" if case == "withdraw" else "INCONCLUSIVE" if failed else "COMPLETE"
    need((row["result"], row["reason"]) == (result, reason), "terminal status")
    ended = row["ended"]
    if failed:
        need(number(ended) < first + 36000, "timeout outside launch lease")
        if case == "withdraw":
            need(first + WAIT <= ended < first + SPAN, "withdrawal decision")
        else:
            need(ended >= first + SPAN, "premature stop")
    else:
        need(ended is None, "completion with failure timestamp")
    return dict(case=case, result=result, launches=len(runs), sessions=len(seen["session"]),
                first_block=trace, routes=routers, retry_ms=delays, skipped=totals["skipped"],
                stopped_after_ms=ended - first if failed else None,
                data_attempts=index, data_hops=totals[5], receipt_hops=totals[6],
                withheld=losses, delivered=len(expected), credited=len(row["credited"]),
                stored=stored, confirmed=confirmed, route_frames=totals[4],
                routes_to_A={r: totals[r] for r in "RS"}, unmatched_routes=totals["in_flight"])


def audit(row):
    """Raise ValueError on a malformed or inconsistent private trace."""
    try:
        return verify(row)
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise ValueError("invalid or missing trace field") from exc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    reports = []
    for path in parser.parse_args().files:
        try:
            reports.append(audit(json.loads(path.read_bytes())))
        except ValueError as exc:
            raise ValueError(f"{path.name}: {exc}") from exc
    print(json.dumps(reports, sort_keys=True))
