"""Cross-check ROUTE-005 signed observations, Ethernet and local replay."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from profile5 import (END, MODES, NOW, PAIRS, PEER_LINKS, PEERS, PICKS, PROFILE, REPORT_DOMAIN,
                      WAVES, canonical, check, mac, view)
from topology import LINKS, PATHS, path, public
from capture_reader import HEADER, bounded, document, exports
from bcp.wire import decode_ethernet
from protocol import verify

QUIET = {"full": (), "primary": (3,), "both": (3, 23)}
EXPORTS = exports(PATHS) | exports(p[::-1] for p in PATHS)


def records(directory, mode, hashes, used):
    def read(name):
        raw = bounded(directory/name, 262144)
        hashes[name] = sha256(raw).hexdigest()
        obj = document(raw)
        check(raw == canonical(obj)+b"\n", "noncanonical evidence")
        return obj

    setup = read("bootstrap.json")
    roster = setup["roster"]
    check(setup == dict(schema="ROUTE-005/setup/1", mode=mode, roster=roster), "wrong setup")
    state = view(roster)
    keys = {k for pair in roster for k in pair}
    known = {key.hex() for n in PEERS for key in (public(n).signing_key, public(n).encryption_key)}
    check(keys.isdisjoint(used | known), "reused key")
    rows = {}
    point = state.packet.checkpoint.encode().hex()
    for n in PEERS:
        row = read(f"node-{n}.json")
        sig = bytes.fromhex(row.pop("signature"))
        events = row["events"]
        check(type(events) is list and 0 < len(events) <= 512 and
              canonical(row) == canonical(dict(schema="ROUTE-005/node/1", node=n,
                                                quiet=n in QUIET[mode], checkpoint=point,
                                                events=events)), "worker scope")
        try:
            Ed25519PublicKey.from_public_bytes(state.key(n)).verify(sig, REPORT_DOMAIN+canonical(row))
        except InvalidSignature:
            raise ValueError("invalid log signature") from None
        check(hashes[f"node-{n}.json"] ==
              sha256(canonical(dict(row, signature=sig.hex()))+b"\n").hexdigest(), "signature encoding")
        rows[n] = row
    used.update(keys)
    return state, rows


def events(rows, mode):
    tx, rx, arrival, omitted, requests, receipts = {}, {}, [], {}, {}, {}
    sequence = defaultdict(list)
    for n, row in rows.items():
        last = 0
        for i, event in enumerate(row["events"]):
            t, op, *args = event
            check(type(t) is int and last <= t < END, "clock order")
            last = t
            if op in ("tx", "rx", "omit"):
                peer, h = args
                check(type(peer) is int and peer in PEER_LINKS[n] and type(h) is str, "bad peer")
                if op == "omit":
                    check((n, peer, h) not in omitted and WAVES[1] <= t < WAVES[1]+1_000_000,
                          "omission scope")
                    omitted[n, peer, h] = t
                elif op == "tx":
                    check(h not in tx, "duplicate transmission")
                    tx[h] = (n, peer, t)
                    sequence[n, peer].append(h)
                else:
                    check(h not in rx, "duplicate reception")
                    rx[h] = (peer, n, t)
                    arrival.append((t, n, i, h))
            elif op == "choose":
                j, kind, route, cost, count = args
                if j == 3 or (mode == "both" and j == 1):
                    check((kind, route, cost, count) == (5, [], 0, 0), "expected refusal")
                else:
                    alt = mode == "primary" and j == 1
                    check(route == list(path(23 if alt else 3, 0, n)) and
                          (cost, count) == ((14, 6) if alt else (7, 12)), "choice mismatch")
                    if kind == 5:
                        requests[n, j] = t
            elif op == "deliver" and args[1] == 6:
                receipts[n, args[0]] = t
    check(tx.keys() == rx.keys() and requests.keys() == receipts.keys(), "incomplete exchange")
    delivery = [receipts[k]-t for k, t in sorted(requests.items())]
    check(len(delivery) == (4 if mode == "both" else 6) and
          all(0 <= d <= 750_000 for d in delivery), "delivery count or delay")
    received = defaultdict(list)
    for t, n, i, h in sorted(arrival):
        a, b, started = tx[h]
        check((a, b, t) == rx[h] and started <= t, "direction or causality")
        received[a, b].append(h)
    check(sequence == received, "link order")
    return tx, sorted(arrival), omitted, delivery

def schedule(mode, traffic, omitted):
    setup = {p: 0 for p in LINKS}
    stamps, ads = [], [{} for _ in WAVES]
    for a, b, tx, rx, h, frame in traffic:
        k, f = frame.kind, frame.fields
        if k <= 3:
            pair = (b, a) if k == 2 else (a, b)
            check(setup.get(pair) == k-1 and rx <= 3_900_000, "handshake schedule")
            if k == 1:
                rank = [n for n, peer in LINKS if peer == b].index(a)
                check(0 <= tx-100_000-1_400_000*rank <= 250_000, "HELLO timer")
            setup[pair] = k
            stamps.append(rx)
        if k == 4:
            j, = [j for j, t in enumerate(WAVES) if t <= tx <= rx <= t+1_000_000]
            key = (b,)+f["path"]
            check(key[1] == a and key not in ads[j], "repeated or misdirected export")
            if len(key) == 2:
                check(tx <= WAVES[j]+250_000, "late advertisement")
            ads[j][key] = (tx, rx, h, f)
    check(set(setup.values()) == {3}, "incomplete setup")
    expected = {}
    for j, wave in enumerate(ads):
        quiet = set(QUIET[mode]) if j == 1 else set()
        check(set(wave) == {p for p in EXPORTS if quiet.isdisjoint(p[1:-1])}, "wave coverage")
        for p in EXPORTS:
            if p[1] in quiet:
                _, received, key, _ = wave[p[1:]]
                expected[p[1], p[0], key] = received
            if len(p) > 2 and p in wave:
                sent, _, _, f = wave[p]
                _, received, _, old = wave[p[1:]]
                check(received <= sent and
                      all(f[k][1:] == old[k] for k in ("nodes", "edges", "node_signatures"))
                      and all(f[k] == old[k] for k in ("issued", "expires", "nonce")),
                      "suffix causality")
    check(expected.keys() == omitted.keys() and all(omitted[k] >= t for k, t in expected.items()),
          "unaccounted suppression")
    return max(stamps), [max(v[1] for v in wave.values())-WAVES[j] for j, wave in enumerate(ads)]


def audit(directory, mode, used=None, write=False):
    check(mode in MODES, "mode")
    report = document(bounded(directory/"report.json", 65536))
    hashes = {}
    state, rows = records(directory, mode, hashes, set() if used is None else used)
    tx, arrival, omitted, delays = events(rows, mode)
    data = bounded(directory/"frames.pcap", 1 << 20)
    hashes["frames.pcap"] = sha256(data).hexdigest()
    check(data.startswith(HEADER), "PCAP format")
    offset = len(HEADER)
    wires, traffic, kinds = {}, [], Counter()
    deltas = {f"r{a}p{b}": [0]*6 for a, b in PAIRS}
    for t, n, _, h in arrival:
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
        traffic.append((a, b, start, t, h, frame))
    check(offset == len(data), "extra captured bytes")
    started, exited = report["ready_us"], report["exit_us"]
    check(len(started) == len(exited) == 42 and
          all(type(t) is int and -3_000_000 <= t < 0 for t in started) and
          all(type(t) is int and END <= t < END+10_000_000 for t in exited), "worker time")
    octets = sum(map(len, wires.values()))
    expected = dict(schema="ROUTE-005/supervisor/1", mode=mode, distinct_pids=42,
                    ready_us=started, exit_us=exited, no_ip=True, all_carrier=True,
                    loopback_delta=[0]*6, links_removed=True, files=hashes, frames=len(wires),
                    octets=octets, c99_kinds=dict(kinds), link_deltas=deltas)
    check(canonical(expected) == canonical(report), "supervisor mismatch")
    setup, waves = schedule(mode, traffic, omitted)
    verify(state, rows, wires)
    inputs = canonical(dict(schema="ROUTE-005/input/1", mode=mode,
                            setup_sha256=hashes["bootstrap.json"], capture_sha256=hashes["frames.pcap"],
                            frames=[list(sample[:4]) for sample in traffic]))+b"\n"
    target = directory/"inputs.json"
    if write:
        with target.open("xb") as file:
            file.write(inputs)
    if target.exists() or target.is_symlink():
        check(bounded(target, 65536) == inputs, "input ledger mismatch")
    return dict(mode=mode, frames=len(wires), octets=octets, sessions=kinds["3"],
                advertisements=kinds["4"], omitted=len(omitted), exchanges=len(delays),
                refusals=2*len(PICKS)-len(delays), setup_us=setup, wave_us=waves,
                round_trip_us=delays)


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "--write-inputs"):
        sys.exit("usage: audit_routes.py DIRECTORY MODE [--write-inputs]")
    print(canonical(audit(Path(sys.argv[1]), sys.argv[2], write=len(sys.argv) == 4)).decode())
