"""Join signed local lifetimes with every ROUTE-006 tap frame and replay the protocol."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from profile6 import (ATTEMPTS, END, FAIL, GAP, HALT, HELLO, MODES, NOW, PAIRS, PATHS, PEER_LINKS,
                      PEERS, PROFILE, REFRESH, REPORT_DOMAIN, RETRY, SLACK, canonical, check,
                      initiates, mac, path, startup, view)
from capture_reader import HEADER, bounded, document, exports
from topology import public
from bcp.wire import decode_ethernet
from six_protocol import verify

EXPORTS = exports(PATHS) | exports(p[::-1] for p in PATHS)
FIXTURE = {k.hex() for n in PEERS for k in (public(n).signing_key, public(n).encryption_key)}


def identity(directory, mode, hashes, used, *, schema="ROUTE-006", domain=REPORT_DOMAIN,
             failures=FAIL):
    def read(name):
        raw = bounded(directory/name, 262144)
        obj = document(raw)
        check(raw == canonical(obj)+b"\n", "noncanonical evidence")
        hashes[name] = sha256(raw).hexdigest()
        return obj

    setup = read("bootstrap.json")
    roster = setup["roster"]
    check(setup == dict(schema=schema+"/setup/1", mode=mode, roster=roster), "wrong setup")
    state = view(roster)
    keys = {k for pair in roster for k in pair}
    check(keys.isdisjoint(used | FIXTURE), "reused key")
    rows = {}
    point = state.packet.checkpoint.encode().hex()
    for n in PEERS:
        row = read(f"node-{n}.json")
        sig = row.pop("signature")
        events = row["events"]
        check(type(events) is list and 0 < len(events) <= 1024 and
              canonical(row) == canonical(dict(schema=schema+"/node/1", node=n,
                                                restart=n in failures[mode], checkpoint=point,
                                                events=events)), "worker scope")
        value = bytes.fromhex(sig)
        check(sig == value.hex(), "signature encoding")
        try:
            Ed25519PublicKey.from_public_bytes(state.key(n)).verify(value, domain+canonical(row))
        except InvalidSignature:
            raise ValueError("invalid log signature") from None
        rows[n] = row
    used.update(keys)
    return state, rows


def lifecycle(rows, mode, *, failures=FAIL, select=None, omissions=False):
    boots, down, requests, receipts = {}, {}, {}, {}
    tx, rx, arrival, discarded = {}, {}, [], {}
    order = defaultdict(list)
    for n, row in rows.items():
        last = 0
        for i, event in enumerate(row["events"]):
            t, op, *args = event
            check(type(t) is int and last <= t <= END+SLACK, "local clock")
            last = t
            if op == "boot":
                gen, = args
                due = down[n]+GAP if gen else startup(n)
                check(0 <= t-due <= SLACK, "boot window")
                boots[n, gen] = t
            elif op == "halt":
                check(HALT <= t <= HALT+SLACK, "halt window")
            elif op == "down":
                check(HALT <= t <= 13_900_000, "death observation")
                down[n] = t
            elif (op in ("tx", "rx", "drop", "reject") or (select and op in ("hold", "prefer"))
                  or (omissions and op == "loss")):
                peer, h = args[:2]
                check(type(peer) is int and peer in PEER_LINKS[n] and type(h) is str and t < END,
                      "link event")
                if op == "tx":
                    check(h not in tx, "duplicate transmission")
                    tx[h] = (n, peer, t)
                    order[n, peer].append(h)
                elif op == "rx":
                    check(h not in rx, "duplicate reception")
                    rx[h] = (peer, n, t)
                    arrival.append((t, n, i, h))
                else:
                    check(h not in discarded and i and row["events"][i-1][1:] == ["rx", peer, h],
                          "disposition without frame")
                    discarded[h] = op
            elif op == "choose":
                j, kind, route, price, count = args
                if select is not None:
                    check((route, price, count) == select(mode, n, j), "choice mismatch")
                    if kind == 5 and route:
                        requests[n, j] = t
                elif j == 0 or (j == 2 and mode == "split"):
                    check((kind, route, price, count) == (5, [], 0, 0), "unexpected emission")
                else:
                    alt = j == 2 and mode in ("left", "right")
                    check(route == list(path(23 if alt else 3, 0, n)) and
                          (price, count) == ((14, 6) if alt else (7, 12)), "choice mismatch")
                    if kind == 5:
                        requests[n, j] = t
            elif op == "deliver" and args[1] == 6:
                receipts[n, args[0]] = t
    check(tx.keys() == rx.keys() and requests.keys() == receipts.keys(), "incomplete exchange")
    check(set(down) == set(failures[mode]) and set(boots) ==
          {(n, 0) for n in PEERS} | {(n, 1) for n in down}, "process lifetimes")
    delays = [receipts[k]-t for k, t in sorted(requests.items())]
    check(len(delays) == (4 if mode == "split" else 6) and
          all(0 <= d <= 750_000 for d in delays), "delivery count or delay")
    received = defaultdict(list)
    for t, n, _, h in sorted(arrival):
        a, b, started = tx[h]
        check((a, n, t) == rx[h] and b == n and started <= t, "direction or causality")
        received[a, b].append(h)
    check(received == order, "link order")
    return boots, tx, sorted(arrival), discarded, delays


def capture(directory, hashes, rows, mode, state, *, schema="ROUTE-006", failures=FAIL, select=None):
    boots, tx, arrivals, discarded, delays = lifecycle(
        rows, mode, failures=failures, select=select, omissions=schema == "ROUTE-008")
    data = bounded(directory/"frames.pcap", 2 << 20)
    hashes["frames.pcap"] = sha256(data).hexdigest()
    check(data.startswith(HEADER), "PCAP format")
    offset = len(HEADER)
    wires, traffic, kinds = {}, [], Counter()
    deltas = {f"r{a}p{b}": [0]*6 for a, b in PAIRS}
    for t, n, _, h in arrivals:
        check(offset+16 <= len(data), "missing record")
        sec, micros, size, original = unpack_from("<IIII", data, offset)
        offset += 16
        check(sec == NOW+t//1_000_000 and micros == t%1_000_000 and
              21 <= original == size <= 1514 and offset+size <= len(data), "PCAP record")
        raw = data[offset:offset+size]
        offset += size
        check(sha256(raw).hexdigest() == h, "capture digest")
        wires[h] = raw
        a, b, start = tx[h]
        dst, src, frame = decode_ethernet(raw, PROFILE)
        check(b == n and src == mac(a) and dst == (b"\xff"*6 if frame.kind == 1 else mac(b))
              and frame.fields["checkpoint"] == state.packet.checkpoint, "Ethernet binding")
        kinds[str(frame.kind)] += 1
        for dev, i in ((f"r{a}p{b}", 0), (f"r{b}p{a}", 2)):
            deltas[dev][i] += 1
            deltas[dev][i+1] += size
        traffic.append((a, b, start, t, discarded.get(h), frame))
    check(offset == len(data), "extra captured bytes")
    report = document(bounded(directory/"report.json", 65536))
    started, exited = report["ready_us"], report["exit_us"]
    check(len(started) == len(exited) == 42 and
          all(type(t) is int and -3_000_000 <= t < 0 for t in started) and
          all(type(t) is int and rows[n]["events"][-1][0] <= t < END+10_000_000
              for n, t in zip(PEERS, exited)), "worker time")
    octets = sum(map(len, wires.values()))
    expected = dict(schema=schema+"/supervisor/1", mode=mode, distinct_pids=42,
                    ready_us=started, exit_us=exited, no_ip=True, all_carrier=True,
                    loopback_delta=[0]*6, links_removed=True, files=hashes, frames=len(wires),
                    octets=octets, c99_kinds=dict(kinds), link_deltas=deltas)
    check(canonical(expected) == canonical(report), "supervisor mismatch")
    return boots, wires, traffic, delays, kinds, octets

def schedule(mode, traffic, boots):
    expected = {(a, b, 0) for a, b in PAIRS if initiates(a, b)}
    expected.update((a, b, 1) for a in FAIL[mode] for b in PEER_LINKS[a])
    hello, completed, lost = defaultdict(list), {}, Counter()
    waves = {(j, n): {} for j in range(len(REFRESH)) for n in (1, 2)}
    for a, b, tx, rx, action, frame in traffic:
        k, f = frame.kind, frame.fields
        if k in (1, 3):
            generation = int(tx >= HALT)
            port = a, b, generation
            check(port in expected and port not in completed, "unexpected handshake")
            if k == 1:
                due = boots[a, generation]+HELLO+RETRY*len(hello[port])
                check(0 <= tx-due <= SLACK, "HELLO timer")
                hello[port].append(action)
                lost[action] += 1
            else:
                check(hello[port] and hello[port][-1] is None and action is None and
                      all(v in ("drop", "reject") for v in hello[port][:-1]), "retry history")
                check(rx <= (20_950_000 if generation else 8_800_000), "discovery window")
                completed[port] = rx
        elif k == 4:
            origin = f["path"][-1]
            j, = [j for j, t in enumerate(REFRESH)
                  if boots[origin, 0]+t <= tx <= rx <= boots[origin, 0]+t+1_000_000]
            key = (b,)+f["path"]
            wave = waves[j, origin]
            check(key[1] == a and key not in wave, "duplicate export")
            off = j in (2, 3) and b in FAIL[mode]
            check(action == ("drop" if off else None), "router availability")
            if len(key) == 2:
                check(tx <= boots[origin, 0]+REFRESH[j]+SLACK, "late advertisement")
            wave[key] = (tx, rx, f)
        else:
            check(action is None, "lost application or handshake")
    check(completed.keys() == expected and lost["drop"] and lost["reject"], "missing recovery")
    counts, latencies = [], []
    for (j, n), wave in waves.items():
        off = set(FAIL[mode]) if j in (2, 3) else set()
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
    return dict(preboot_drops=lost["drop"], rate_rejections=lost["reject"],
                retries=sum(len(v)-1 for v in hello.values()),
                setup_us=max(t for (_, _, g), t in completed.items() if not g),
                reconnect_us=[max(completed[n, p, 1] for p in PEER_LINKS[n])-boots[n, 1]
                              for n in FAIL[mode]], exports=counts, propagation_us=latencies)


def audit(directory, mode, used=None):
    check(mode in MODES, "bad mode")
    hashes = {}
    state, rows = identity(directory, mode, hashes, set() if used is None else used)
    boots, wires, traffic, delays, kinds, octets = capture(directory, hashes, rows, mode, state)
    metrics = schedule(mode, traffic, boots)
    probes = verify(state, rows, wires)
    dropped = sum(f.kind == 4 and d == "drop" for *_, d, f in traffic)
    return dict(mode=mode, frames=len(wires), octets=octets, sessions=kinds["3"],
                advertisements=kinds["4"], outage_drops=dropped, stale_probes=probes,
                exchanges=len(delays), refusals=2*len(ATTEMPTS)-len(delays),
                round_trip_us=delays, **metrics)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: audit6.py DIRECTORY MODE")
    print(canonical(audit(Path(sys.argv[1]), sys.argv[2])).decode())
