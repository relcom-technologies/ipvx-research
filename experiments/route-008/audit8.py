"""Join signed ROUTE-008 records and distinguish wire delivery from admission."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile8 import (ATTEMPTS, FAIL, HALT, HELLO, MODES, OMIT, PAIRS, PEER_LINKS, REFRESH,
                      REOPEN, REPORT_DOMAIN, RETRY, SLACK, affected, best, canonical, check, initiates)
from audit6 import EXPORTS, capture, identity
from eight_protocol import verify


def direct(frame):
    return frame.kind == 4 and len(frame.fields["path"]) == 1 and frame.fields["path"][0] > 2


def handshakes(mode, traffic, boots, *, deferred_kind=None):
    start = {(a, b) for a, b in PAIRS if initiates(a, b)}
    failed = set(FAIL[mode])
    probes = {(a, b) for a in failed for b in PEER_LINKS[a]}
    suppressed = {(a, b) for a, b in probes if b in failed and initiates(b, a)}
    target = (13, 7) if mode in ("passive", "answer") else (7, 13)
    # The ROUTE-009 caller separately verifies the deferred input at resume.
    # This schedule counts only frames available during the first attempt.
    if deferred_kind is None:
        sender, receiver, kind, budget = OMIT[mode]
    else:
        check(mode in ("single", "passive", "cross") and deferred_kind in (2, 3),
              "unexpected deferred schedule")
        sender, receiver = target if deferred_kind == 3 else target[::-1]
        kind, budget = deferred_kind, 1
    skip = int(deferred_kind == 2)
    lost, hello, confirmed = Counter(), defaultdict(list), defaultdict(list)
    installed, initiated, proofs, opened, setup = {}, set(), {}, {}, {}
    ordinary = omitted = 0
    for a, b, tx, rx, action, frame in traffic:
        k, f = frame.kind, frame.fields
        second = tx >= HALT
        link = a, b
        port = a, b, second
        # A wrapper records outage traffic before the receiving child
        # restarts. Those discards must not use its test loss budget.
        missing = (second and (a, b, k) == (sender, receiver, kind) and
                   rx >= boots[b, int(b in failed)] and omitted < budget)
        check((action == "loss") == (missing and deferred_kind is None), "wrong ingress loss")
        if missing and deferred_kind is not None:
            check(action is None and rx <= 20_950_000, "deferred arrival")
        omitted += int(missing)
        if k in (1, 3):
            check(link in (probes if second else start), "unexpected initiator")
            if k == 1:
                t = boots[a, int(second)]+(REOPEN if second else HELLO)+len(hello[port])*RETRY
                check(0 <= tx-t <= SLACK, "HELLO timer")
                if second:
                    check(action == ("prefer" if link in suppressed else None), "recovery HELLO")
                    if hello[port]:
                        check(link == target and link not in opened and mode != "answer"
                              and len(confirmed[port]) == 1-skip, "unexpected retry")
                else:
                    check(action in (None, "drop", "reject") and link not in setup, "initial HELLO")
                    lost[action] += 1
                hello[port].append((tx, rx, action))
            else:
                check(hello[port] and hello[port][-1][2] is None and hello[port][-1][1] <= tx
                      and action in (None, "loss"), "CONFIRM without accepted HELLO")
                sid = f["session"]
                check(sid not in initiated, "repeated CONFIRM")
                initiated.add(sid)
                confirmed[port].append(sid)
                if second:
                    offset = skip if link == target else 0
                    check(len(confirmed[port])+offset == len(hello[port]), "unsolicited CONFIRM")
                    deadline = 20_950_000 if len(hello[port]) == 1 else 23_950_000
                    check(rx <= deadline, "late replacement CONFIRM")
                    if not missing:
                        installed[sid] = (link, rx, deadline)
                else:
                    check(link not in setup and all(r[2] in ("drop", "reject") for r in hello[port][:-1])
                          and rx <= 8_800_000, "initial setup")
                    setup[link] = rx
        elif k == 4 and second:
            sid = f["session"]
            if direct(frame):
                check(sid in installed and sid not in proofs, "unbound direct return")
                pair, at, until = installed[sid]
                check(pair == (b, a) and at <= tx <= rx <= until and
                      action in (None, "loss"), "direct return timing")
                proofs[sid] = rx
            if (sid in installed and installed[sid][0] == (b, a) and
                    (b, a) not in opened and action is None):
                check(sid in proofs and sid == confirmed[b, a, True][-1], "wrong return session")
                if not direct(frame):
                    check(mode == "answer" and (b, a) == target, "unexpected ordinary return")
                    ordinary += 1
                deadline = 20_950_000
                if (b, a) == target:
                    deadline = 22_000_000 if mode == "answer" else 23_950_000
                check(rx <= deadline, "late release")
                opened[b, a] = rx
    check(omitted == budget and start == setup.keys() and lost["drop"] and lost["reject"],
          "omissions or initial coverage")
    check(installed.keys() == proofs.keys() and opened.keys() == probes-suppressed
          and len(opened) == len(affected(mode)) and ordinary == int(mode == "answer"),
          "incomplete return evidence")
    for a, b in probes:
        count = 1+int((a, b) == target and mode != "answer")
        expected = 0 if (a, b) in suppressed else count-int(skip and (a, b) == target)
        check(len(hello[a, b, True]) == count and
              len(confirmed[a, b, True]) == expected, "probe count")
    for a, b in suppressed:
        first, = hello[a, b, True]
        # Only the first two opposing probes participate in the crossing.
        # The preferred router later retries without another crossing.
        second = hello[b, a, True][0]
        check(max(first[0], second[0]) <= min(first[1], second[1]), "missing crossing")
    return dict(preboot_drops=lost["drop"], rate_rejections=lost["reject"],
                retries=sum(len(v)-1 for v in hello.values()), setup_us=max(setup.values()),
                reconnect_us=[max(t for pair, t in opened.items() if n in pair)-boots[n, 1]
                              for n in FAIL[mode]],
                sessions=len(setup)+len(installed), crossings=len(suppressed),
                losses=omitted if deferred_kind is None else 0,
                direct_returns=len(proofs), ordinary_returns=ordinary)


def schedule(mode, traffic, boots, *, deferred_kind=None):
    metrics = handshakes(mode, traffic, boots, deferred_kind=deferred_kind)
    late = set(FAIL[mode]) if mode != "answer" else set()
    waves = {(j, n): {} for j in range(len(REFRESH)) for n in (1, 2)}
    held = stale = 0
    for a, b, tx, rx, action, frame in traffic:
        k, f = frame.kind, frame.fields
        if direct(frame):
            continue
        if k == 4:
            origin = f["path"][-1]
            j, = [j for j, t in enumerate(REFRESH)
                  if boots[origin, 0]+t <= tx <= rx <= boots[origin, 0]+t+1_000_000]
            key = (b,)+f["path"]
            wave = waves[j, origin]
            check(key[1] == a and key not in wave, "duplicate export")
            expected = "drop" if j in (2, 3) and b in FAIL[mode] else None
            if j == 4 and b in late:
                if a in (7, 13):
                    expected = "loss" if mode == "both" else "reject"
                else:
                    expected = "hold"
                held += int(expected == "hold")
                stale += int(expected == "reject")
            check(action == expected, "router availability")
            if len(key) == 2:
                check(tx <= boots[origin, 0]+REFRESH[j]+SLACK, "late advertisement")
            wave[key] = (tx, rx, f)
        elif k not in (1, 3):
            check(action is None, "lost application or handshake")
    check((held, stale) == (len(late), int(mode in ("single", "passive"))), "route dispositions")
    counts, latencies = [], []
    for (j, n), wave in waves.items():
        off = set(FAIL[mode]) if j in (2, 3) else late if j == 4 else set()
        check(set(wave) == {p for p in EXPORTS if p[-1] == n and off.isdisjoint(p[1:])},
              "propagation coverage")
        counts.append(len(wave))
        latencies.append(max(r[1] for r in wave.values())-boots[n, 0]-REFRESH[j])
        for p, (tx, _, f) in wave.items():
            if len(p) > 2:
                _, rx, old = wave[p[1:]]
                check(rx <= tx and
                      all(f[k][1:] == old[k] for k in ("nodes", "edges", "node_signatures"))
                      and all(f[k] == old[k] for k in ("issued", "expires", "nonce")),
                      "suffix causality")
    return dict(held=held, stale_rejections=stale, exports=counts,
                propagation_us=latencies, **metrics)


def audit(directory, mode, used=None):
    check(mode in MODES, "bad mode")
    hashes = {}
    state, rows = identity(directory, mode, hashes, set() if used is None else used,
                           schema="ROUTE-008", domain=REPORT_DOMAIN, failures=FAIL)
    boots, wires, traffic, delays, kinds, octets = capture(
        directory, hashes, rows, mode, state, schema="ROUTE-008", failures=FAIL, select=best)
    metrics = schedule(mode, traffic, boots)
    probes = verify(state, rows, wires)
    for n in (1, 2):
        for t, op, *args in rows[n]["events"]:
            if op == "deliver" and args[1] == 6:
                check(0 <= t-boots[n, 0]-ATTEMPTS[args[0]] <= 750_000,
                      "receipt past scheduled deadline")
    dropped = sum(f.kind == 4 and d == "drop" for *_, d, f in traffic)
    return dict(mode=mode, frames=len(wires), octets=octets, confirms=kinds["3"],
                advertisements=kinds["4"], outage_drops=dropped, stale_probes=probes,
                exchanges=len(delays), refusals=2*len(ATTEMPTS)-len(delays),
                round_trip_us=delays, **metrics)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: audit8.py DIRECTORY MODE")
    print(canonical(audit(Path(sys.argv[1]), sys.argv[2])).decode())
