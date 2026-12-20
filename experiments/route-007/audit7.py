"""Join the ROUTE-007 evidence, verify the schedule and replay all public BCP state."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile7 import (ATTEMPTS, FAIL, HALT, HELLO, MODES, PAIRS, PEER_LINKS, REFRESH, REOPEN,
                      REPORT_DOMAIN, RETRY, SLACK, affected, best, canonical, check, initiates)
from audit6 import EXPORTS, capture, identity
from seven_protocol import verify


def handshakes(mode, traffic, boots):
    failed = set(FAIL[mode])
    initial = {(a, b, 0) for a, b in PAIRS if initiates(a, b)}
    probes = {(a, b, 1) for a in failed for b in PEER_LINKS[a]}
    suppressed = {(a, b, 1) for a, b, _ in probes if b in failed and initiates(b, a)}
    hello, completed, lost = defaultdict(list), {}, Counter()
    late = set()
    for a, b, tx, rx, action, frame in traffic:
        if frame.kind not in (1, 3):
            continue
        generation = int(tx >= HALT)
        port = a, b, generation
        check((port in initial or port in probes) and port not in completed, "unexpected port")
        if frame.kind == 1:
            due = boots[a, generation]+(REOPEN if generation else HELLO)+RETRY*len(hello[port])
            check(0 <= tx-due <= SLACK, "HELLO timer")
            if generation:
                if action == "reject":
                    check(mode == "shared" and b == 3 and not late and not hello[port],
                          "unexpected recovery rate limit")
                    late.add(a)
                else:
                    check(action == ("prefer" if port in suppressed else None), "HELLO decision")
            else:
                check(action in ("reject", "drop", None), "startup HELLO decision")
            hello[port].append((tx, rx, action))
            lost[action, generation] += 1
        else:
            check(hello[port] and hello[port][-1][2] is None and action is None and
                  all(r[2] in ("drop", "reject") for r in hello[port][:-1]), "retry history")
            deadline = 8_800_000
            if generation:
                deadline = 23_950_000 if a in late and b == 3 else 20_950_000
            check(rx <= deadline, "discovery window")
            completed[port] = rx
    check(hello.keys() == initial | probes and completed.keys() == initial | (probes-suppressed)
          and lost["drop", 0] and lost["reject", 0] and len(late) == int(mode == "shared"),
          "incomplete startup or recovery")
    for a, b, _ in suppressed:
        first, = hello[a, b, 1]
        second, = hello[b, a, 1]
        check(max(first[0], second[0]) <= min(first[1], second[1]), "missing crossing")
    resumed = {(a, b): t for (a, b, g), t in completed.items() if g}
    check(len(resumed) == len(affected(mode)), "replacement count")
    return late, dict(preboot_drops=lost["drop", 0],
                      rate_rejections=lost["reject", 0]+lost["reject", 1],
                      retries=sum(len(v)-1 for v in hello.values()),
                      setup_us=max(completed[p] for p in initial),
                      reconnect_us=[max(t for p, t in resumed.items() if n in p)-boots[n, 1]
                                    for n in FAIL[mode]],
                      crossings=len(suppressed),
                      reversals=sum(not initiates(a, b) for a, b in resumed))


def schedule(mode, traffic, boots):
    late, metrics = handshakes(mode, traffic, boots)
    waves = {(j, n): {} for j in range(len(REFRESH)) for n in (1, 2)}
    held = stale = 0
    for a, b, tx, rx, action, frame in traffic:
        k, f = frame.kind, frame.fields
        if k == 4:
            origin = f["path"][-1]
            j, = [j for j, t in enumerate(REFRESH)
                  if boots[origin, 0]+t <= tx <= rx <= boots[origin, 0]+t+1_000_000]
            key = (b,)+f["path"]
            wave = waves[j, origin]
            check(key[1] == a and key not in wave, "duplicate export")
            expected = "drop" if j in (2, 3) and b in FAIL[mode] else None
            if j == 4 and b in late:
                expected = "reject" if a == 3 else "hold"
                held += int(expected == "hold")
                stale += int(expected == "reject")
            check(action == expected, "router availability")
            if len(key) == 2:
                check(tx <= boots[origin, 0]+REFRESH[j]+SLACK, "late advertisement")
            wave[key] = (tx, rx, f)
        elif k not in (1, 3):
            check(action is None, "lost application or handshake")
    check((held, stale) == ((2, 1) if late else (0, 0)), "incomplete route dispositions")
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
                           schema="ROUTE-007", domain=REPORT_DOMAIN, failures=FAIL)
    boots, wires, traffic, delays, kinds, octets = capture(
        directory, hashes, rows, mode, state, schema="ROUTE-007", failures=FAIL, select=best)
    metrics = schedule(mode, traffic, boots)
    probes = verify(state, rows, wires)
    for n in (1, 2):
        for t, op, *args in rows[n]["events"]:
            if op == "deliver" and args[1] == 6:
                check(0 <= t-boots[n, 0]-ATTEMPTS[args[0]] <= 750_000,
                      "receipt past scheduled deadline")
    dropped = sum(f.kind == 4 and d == "drop" for *_, d, f in traffic)
    return dict(mode=mode, frames=len(wires), octets=octets, sessions=kinds["3"],
                advertisements=kinds["4"], outage_drops=dropped, stale_probes=probes,
                exchanges=len(delays), refusals=2*len(ATTEMPTS)-len(delays),
                round_trip_us=delays, **metrics)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: audit7.py DIRECTORY MODE")
    print(canonical(audit(Path(sys.argv[1]), sys.argv[2])).decode())
