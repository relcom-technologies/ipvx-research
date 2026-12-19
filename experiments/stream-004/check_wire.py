"""Replay all STREAM-004 ingress, including frames stopped inside a relay."""
from collections import Counter
from hashlib import sha256
import hmac
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-002")]
from schedule import BATCH, NODES, TOTAL
from check_samples import CHUNK, samples
from layout import assigned, binding
from probe import decode, mac
from topology import PAIRS, check
from verify_mesh import equal


def accounting(rows, control, report, frames, sizes, digests):
    # Rebuild both halves of each worker port from ingress alone. Include
    # directions with zero frames and the digest of the empty sequence.
    ports = {}
    for n, row in rows.items():
        check(type(row["ports"]) is list and len(row["ports"]) == 2, "worker port count")
        for port in row["ports"]:
            check(type(port) is dict and type(port.get("peer")) is int, "worker peer")
            edge = n, port["peer"]
            check(edge in digests and edge not in ports, "unexpected worker port")
            ports[edge] = port
    check(ports.keys() == digests.keys(), "missing worker port")
    for (a, b), port in ports.items():
        equal(port, dict(peer=b, tx=frames[a, b], rx=frames[b, a],
                         tx_bytes=sizes[a, b], rx_bytes=sizes[b, a],
                         tx_sha256=digests[a, b].hexdigest(),
                         rx_sha256=digests[b, a].hexdigest()), "worker link totals")

    for a, b, size in control["frames"]:
        frames[a, b] += 1
        sizes[a, b] += size
    links = {f"r{a}p{b}": [frames[a, b], sizes[a, b], frames[b, a], sizes[b, a], 0, 0]
             for a, b in PAIRS}
    equal(report["links"], links, "kernel counters and drops")


def verify_wire(source, lanes, control, rows, calls, revision, report, *, file_bytes=None):
    """Use the verified command schedule, signed revision and replayed OPENs."""
    check(set(rows) == set(NODES) and all(type(n) is int for n in rows), "worker set")
    check(type(revision) is bytes and len(revision) == 415, "revision length")
    streams = {n: samples(row, n) for n, row in rows.items()}
    digests = {edge: sha256() for edge in assigned(source)}
    frames, sizes = Counter(), Counter()
    sealed, nonces = {}, set()
    obj = bytes(i % 251 for i in range(TOTAL)) if file_bytes is None else file_bytes
    delivered = bytearray()

    # Each edge can have one outstanding batch, ACK or notice. A relay hold
    # consumes ingress but postpones any egress decision until after revision.
    pending, held = {}, {}

    def send(n, batch):
        index, kind, _ = batch
        path = lanes[index]["nodes"]
        if kind == 2:
            path = path[::-1]
        edge = n, path[path.index(n)+1]
        check(edge not in pending, "overlapping sends")
        pending[edge] = batch

    for n, step, before, answer, after in calls:
        op = step["Op"]
        if op == "release":
            check(n in held, "release without hold")
            queued = held.pop(n)
            if answer["status"] == "ok":
                send(n, queued)
            continue
        if op in ("send", "announce"):
            if answer["status"] == "ok":
                send(n, (step["Lane"], int(op == "send"), step.get("First")))
            continue
        if op not in ("pass", "hold", "deliver", "receipt", "update"):
            continue

        index, first = step["Lane"], step.get("First")
        kind = step["Kind"] if op in ("pass", "hold") else {"deliver": 1, "receipt": 2, "update": 0}[op]
        lane = lanes[index]
        path = lane["nodes"][::-1] if kind == 2 else lane["nodes"]
        hop = path.index(n)-1
        a = path[hop]
        batch = index, kind, first
        check(hop >= 0 and pending.pop((a, n), None) == batch, "unsent or misdirected batch")
        key = binding(lanes, index, a, n)
        if kind == 0:
            positions = (None,)
        else:
            end = min(first+BATCH, TOTAL)
            count = (end-first+CHUNK-1)//CHUNK
            positions = range(first, end, CHUNK) if kind == 1 else (end,)

        for pos in positions:
            item = next(streams[n], None)
            check(item is not None, f"missing ingress at {n}")
            at, raw = item
            check(before <= at <= answer["us"] <= after, "ingress outside command")
            frames[a, n] += 1
            sizes[a, n] += len(raw)
            digests[a, n].update(len(raw).to_bytes(2, "big")+raw)
            if kind == 0:
                body = mac(n)+mac(a)+b"\x88\xb6"+revision
                check(hmac.compare_digest(raw, body+hmac.digest(key, body, "sha256")), "notice frame")
                if answer["status"] != "duplicate":
                    check(at <= rows[n]["events"]["observed"], "observation before notice")
                continue

            secret = lane["data" if kind == 1 else "ack"]
            r = decode(raw, path=path, key=key, secret=secret, context=lane["context"],
                       total=TOTAL, kind=kind, hop=hop, sequence=frames[a, n])
            if kind == 1:
                plain = obj[pos:pos+CHUNK]
            else:
                check(len(delivered) == end, "receipt beyond delivered data")
                plain = sha256(delivered).digest() if end == TOTAL else b""
            check((r["first"], r["count"], r["offset"], r["plain"]) ==
                  (first, count, pos, plain), "batch contents")
            identity = batch, pos
            if hop == 0:
                nonce = r["sealed"][:12]
                check(identity not in sealed and nonce not in nonces, "repeated record or nonce")
                sealed[identity] = r["sealed"]
                nonces.add(nonce)
            check(sealed.get(identity) == r["sealed"], "changed ciphertext in transit")
            if op == "deliver":
                check(len(delivered) == pos, "noncontiguous delivery")
                delivered.extend(r["plain"])

        if op == "hold":
            check(n not in held, "second hold")
            held[n] = batch
        elif op == "pass" or (op == "update" and n != 3-source):
            send(n, batch)
        elif op == "deliver":
            send(n, (index, 2, first))

    check(not pending and not held, "unresolved traffic")
    check(all(next(stream, None) is None for stream in streams.values()), "extra ingress")
    accounting(rows, control, report, frames, sizes, digests)
    return bytes(delivered)
