"""Replay IXB2 ingress on two verified IXO3 lanes with 32-batch barriers."""
from base64 import b64decode, b64encode
from collections import Counter, deque
from hashlib import sha256, shake_256
from pathlib import Path
from runpy import run_path

# Resolve the earlier link accountant by path even if stdlib trace is imported.
_previous = run_path(str(Path(__file__).resolve().parent.parent/"stream-003"/"trace.py"))
_account = _previous["_account"]
from check_samples import BATCH, CHUNK, OVERHEAD
from layout import binding
from probe import check, decode
from topology import path


GROUP = 32 * BATCH
SHORT, LARGE = 706_561, 1_000_000_000
DIGEST = {
    SHORT: bytes.fromhex("92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a"),
    LARGE: bytes.fromhex("1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f"),
}


def _plan(lanes, total, mode):
    """Derive exact totals for each direction without looking at the captures."""
    cut = total // 2 // GROUP * GROUP
    plan = {}
    for index, lane in enumerate(lanes):
        nodes = lane["nodes"]
        for hop, (a, b) in enumerate(zip(nodes, nodes[1:])):
            final = index == int(mode != "control")
            if final:
                payload = total - (cut if index else 0)
                receipts = (payload+BATCH-1)//BATCH
            elif index:
                payload = receipts = 0
            else:
                # The relay consumes the remaining group on the failed leg.
                beyond = hop >= nodes.index(7)
                payload = cut + (7*CHUNK if beyond and mode == "prefix7" else GROUP)
                receipts = cut//BATCH + (32 if beyond and mode == "ackgroup" else 0)
            chunks = (payload+CHUNK-1)//CHUNK
            plan[a, b] = chunks, payload + OVERHEAD*chunks
            plan[b, a] = receipts, OVERHEAD*receipts + (32 if final else 0)
    return plan


def _streams(rows, plan):
    """Preserve each link's order without imposing an order across directions."""
    streams = {pair: deque() for pair in plan}
    for node, row in rows.items():
        check(type(row) is dict and type(row.get("node")) is int and row["node"] == node,
              "sample worker")
        previous, end = row.get("start_us"), row.get("end_us")
        check(type(previous) is int and type(end) is int and 0 <= previous <= end < 195_000_000,
              "worker time")
        records = row.get("samples")
        check(type(records) is list and len(records) <= 1024, "sample count")
        for item in records:
            check(type(item) is dict and item.keys() == {"raw", "us"}, "sample fields")
            at, text = item["us"], item["raw"]
            check(type(at) is int and previous <= at <= end, "sample time")
            previous = at
            check(type(text) is str and 0 < len(text) <= 4*((OVERHEAD+CHUNK+2)//3), "sample size")
            raw = b64decode(text, validate=True)
            check(OVERHEAD <= len(raw) <= OVERHEAD+CHUNK and b64encode(raw).decode() == text,
                  "sample encoding")
            # Use the source MAC only to demultiplex. decode authenticates
            # the full Ethernet header, including the actual receiving node.
            pair = raw[11], node
            check(pair in streams, "unknown ingress")
            streams[pair].append((at, raw))
    return streams


def _groups(sender, total, mode, cut):
    attempts = sender.get("groups")
    schedule = [(i, base) for base in range(0, total, GROUP) for i in (
        (0,) if mode == "control" or base < cut else (0, 1) if base == cut else (1,))]
    check(type(attempts) is list and len(attempts) == len(schedule), "group count")
    times = {}
    previous = sender["start_us"]
    for (index, base), row in zip(schedule, attempts):
        check(type(row) is list and len(row) == 7 and all(type(v) is int for v in row),
              "group fields")
        check(row[:3] == [index, base, min(total, base+GROUP)], "group boundary")
        start, sent, first, last = row[3:]
        check(previous <= start <= sent <= sender["end_us"], "group ordering")
        if index == 0 and base == cut and mode != "control":
            check(first == last == 0, "unexpected primary receipt")
            previous = sent
        else:
            check(sent <= first <= last <= sender["end_us"], "group receipt times")
            previous = last
        times[index, base] = start, sent, first, last
    return times


def trace(rows, lanes, control, report, total, mode):
    """Verify every retained crossing and compare both port ends with Linux."""
    check(type(total) is int and total in DIGEST, "object size")
    check(mode in ("control", "prefix7", "ackgroup"), "loss mode")
    source = control["source"]
    check(type(source) is int and source in (1, 2) and
          [l["nodes"] for l in lanes] == [path(base, 0, source) for base in (3, 23)], "paths")
    nodes = set().union(*(lane["nodes"] for lane in lanes))
    check(set(rows) == nodes and all(type(n) is int for n in rows), "sample topology")
    cut = total // 2 // GROUP * GROUP
    positions = (range(0, total, BATCH) if total == SHORT else
                 (0, cut-BATCH, cut, cut+GROUP-BATCH, cut+GROUP, (total-1)//BATCH*BATCH))
    plan = _plan(lanes, total, mode)
    streams = _streams(rows, plan)
    times = _groups(rows[source], total, mode, cut)
    counts = Counter()
    digests = {pair: sha256() for pair in plan}
    nonces = set()
    destination = {}

    def packet(index, kind, batch, offset, count, plain, after, held):
        lane = lanes[index]
        route, key = lane["nodes"], lane["data"]
        seq_base = cut if index else 0
        seq = 1 + (offset-seq_base)//CHUNK
        if kind == 2:
            route, key = route[::-1], lane["ack"]
            seq = 1 + (batch-seq_base)//BATCH
        base = batch // GROUP * GROUP
        start, sent, first, last = times[index, base]
        deadline = last or times[1, cut][0]
        previous = max(after, start)
        for hop in range(route.index(7) if held else 7):
            a, b = pair = route[hop:hop+2]
            check(streams[pair], "missing ingress")
            at, raw = streams[pair].popleft()
            check(previous <= at <= deadline, "ingress outside causal interval")
            previous = at
            if b == source:
                # Earlier links can carry a reply before the last DATA send.
                # Only reads at the sender are subject to the group barrier.
                check(sent <= at <= first if batch == base else first <= at <= last,
                      "sender ACK time")
            record = decode(raw, path=route, key=binding(lanes, index, a, b), secret=key,
                            context=lane["context"], total=total, kind=kind, hop=hop, sequence=seq)
            check((record["first"], record["offset"], record["count"], record["plain"]) ==
                  (batch, offset, count, plain), "unexpected batch or content")
            if hop == 0:
                sealed = record["sealed"]
                nonce = key, sealed[:12]
                check(nonce not in nonces, "repeated nonce")
                nonces.add(nonce)
            check(record["sealed"] == sealed, "changed encrypted record")
            counts[pair] += 1
            digests[pair].update(len(raw).to_bytes(2, "big") + raw)
        if not held and kind == 1:
            if offset in destination:
                check(index == 1 and cut <= offset < cut+GROUP and destination[offset] == plain,
                      "unexpected duplicate")
            destination[offset] = plain
        return previous

    for index in (0, 1):
        for batch in positions:
            if (index, batch//GROUP*GROUP) not in times:
                continue
            failed = index == 0 and cut <= batch < cut+GROUP and mode != "control"
            end = min(total, batch+BATCH)
            payload = shake_256(bytes(range(16)) + batch.to_bytes(4, "big")).digest(end-batch)
            count = (len(payload)+CHUNK-1)//CHUNK
            arrived = 0
            for pos in range(0, len(payload), CHUNK):
                offset = batch + pos
                held = failed and mode == "prefix7" and offset >= cut+7*CHUNK
                at = packet(index, 1, batch, offset, count, payload[pos:pos+CHUNK], 0, held)
                arrived = max(arrived, at)
            if not (failed and mode == "prefix7"):
                packet(index, 2, batch, end, count, DIGEST[total] if end == total else b"",
                       arrived, failed)
    check(not any(streams.values()), "extra sample")
    frames, octets = _account(rows, plan, counts, digests, control, report)
    observed = sum(counts.values())
    if total == SHORT:
        check(frames == observed and sha256(b"".join(destination.values())).digest() == DIGEST[total],
              "incomplete short transfer")
    return dict(bulk_frames=frames, bulk_octets=octets, samples=observed,
                direct_bytes=sum(map(len, destination.values())))
