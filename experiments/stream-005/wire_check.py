"""Reconstruct STREAM-005 ingress and link totals from the checked trial schedule."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import hmac

from sequence import BATCH, LIMIT, NODES, TOTAL
from check_wire import accounting
from check_samples import CHUNK, samples
from layout import assigned, binding
from probe import decode, mac
from topology import check


def verify_wire(source, lanes, control, rows, calls, revision, report):
    """Check all hops against the admitted OPENs and the signed successor."""
    check(set(rows) == set(NODES) and all(type(n) is int for n in rows), "worker set")
    check(type(revision) is bytes and len(revision) == 415, "revision length")
    streams = {n: samples(row, n) for n, row in rows.items()}
    digests = {edge: sha256() for edge in assigned(source)}
    frames, sizes = Counter(), Counter()
    obj = bytes(i % 251 for i in range(TOTAL))
    delivered = bytearray()
    sealed, nonces = {}, set()

    # Each entry carries a direction and a batch offset (None for IXR4).
    # A released ACK can follow the reverse notice on the same link before
    # the next relay reads either frame. Preserve that order on each edge.
    pending, held = defaultdict(deque), {}

    def route(index, kind):
        path = lanes[index]["nodes"]
        return path if kind == 1 else path[::-1]

    def send(n, batch, earliest):
        index, kind, _ = batch
        path = route(index, kind)
        hop = path.index(n)
        check(hop < len(path)-1, "send beyond endpoint")
        pending[n, path[hop+1]].append((batch, earliest))

    def receive(n, batch, op, before, answer):
        index, kind, first = batch
        lane = lanes[index]
        path = route(index, kind)
        hop = path.index(n)-1
        check(hop >= 0, "ingress at origin")
        a = path[hop]
        edge = a, n
        check(pending[edge], "unsent ingress")
        sent, earliest = pending[edge].popleft()
        check(sent == batch, "misdirected or reordered ingress")
        key = binding(lanes, index, a, n)
        if first is None:
            positions = (None,)
        else:
            end = min(first+BATCH, TOTAL)
            count = (end-first+CHUNK-1)//CHUNK
            positions = range(first, end, CHUNK) if kind == 1 else (end,)

        for pos in positions:
            item = next(streams[n], None)
            check(item is not None, f"missing ingress at {n}")
            at, raw = item
            # The holder receives autonomously during the preceding back
            # command. The controller's collect can start after this read.
            lower = earliest if op == "collect" else max(earliest, before)
            check(lower <= at <= answer["us"], "ingress outside command")
            frames[edge] += 1
            sizes[edge] += len(raw)
            digests[edge].update(len(raw).to_bytes(2, "big")+raw)
            if first is None:
                body = mac(n)+mac(a)+b"\x88\xb6"+revision
                check(hmac.compare_digest(raw, body+hmac.digest(key, body, "sha256")), "notice frame")
                observed = rows[n]["events"]["observed"]
                if answer["status"] == "duplicate":
                    check(observed <= at, "duplicate before first notice")
                else:
                    check(at <= observed <= answer["us"], "observation before notice or after reply")
                continue

            secret = lane["data" if kind == 1 else "ack"]
            r = decode(raw, path=path, key=key, secret=secret, context=lane["context"],
                       total=TOTAL, kind=kind, hop=hop, sequence=frames[edge])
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
        return at

    for n, step, before, answer, after in calls:
        op, status = step["Op"], answer["status"]
        check(before <= answer["us"] <= after, "command time")
        if op == "collect":
            check(n in held, "collect without hold")
            queued = held.pop(n)
            events = rows[n]["events"]
            limit = events["queued"]+LIMIT
            if status == "expired":
                check("observed" not in events and limit <= events["expired"] <= answer["us"],
                      "expiry without partition")
                continue
            check(status in ("released", "refused"), "unknown queue decision")
            back = queued[0], 2, None
            at = receive(n, back, op, before, answer)
            check(events["queued"] <= at <= events["observed"] <= events[status] < limit
                  and events[status] <= answer["us"],
                  "late notice or wrong queue decision time")
            send(n, back, events["observed"])
            if status == "released":
                send(n, queued, events[status])
            continue

        if op in ("send", "announce"):
            if status == "ok":
                send(n, (step["Lane"], 1, step.get("First")), before)
            continue
        if op not in ("pass", "hold", "deliver", "receipt", "update", "back", "omit"):
            continue

        index, first = step["Lane"], step.get("First")
        kind = step.get("Kind", 2 if op in ("receipt", "back") else 1)
        batch = index, kind, first
        at = receive(n, batch, op, before, answer)
        if op == "hold":
            check(n not in held and at <= rows[n]["events"]["queued"] <= answer["us"], "queue time")
            held[n] = batch
        elif op == "pass":
            send(n, batch, before)
        elif op == "deliver":
            send(n, (index, 2, first), at)
        elif op == "update" and n == 3-source:
            send(n, (1-index, 2, None), rows[n]["events"]["observed"])
        elif op in ("update", "back") and status != "duplicate":
            send(n, batch, rows[n]["events"]["observed"])
        # Omission consumes authenticated ingress without creating egress.

    check(not any(pending.values()) and not held, "unresolved traffic")
    check(all(next(stream, None) is None for stream in streams.values()), "extra ingress")
    accounting(rows, control, report, frames, sizes, digests)
    return bytes(delivered)
