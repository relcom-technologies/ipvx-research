"""Audit the retained STREAM-003 frames and account for every directed link."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-002"))
from check_samples import BATCH, CHUNK, OVERHEAD, PATTERN, samples
from layout import binding, checksum_for
from probe import check, decode
from topology import PAIRS, path
sys.path.insert(0, str(HERE))

PREFIX = {"prefix1": 1, "prefix4": 4, "prefix7": 7}


def _plan(lanes, total, cut, prefix):
    """Derive frame and octet counts from the two paths and the fault alone."""
    plan = {}
    primary, backup = (entry["nodes"] for entry in lanes)
    relay = primary.index(7)
    for hop, (a, b) in enumerate(zip(primary, primary[1:])):
        # Every DATA chunk reaches the relay. Beyond it only the forwarded
        # prefix arrives, or the whole batch when the relay holds its ACK.
        payload = min(total, cut+BATCH)
        if prefix and hop >= relay:
            payload = cut + prefix*CHUNK
        chunks = (payload+CHUNK-1)//CHUNK
        held_ack = not prefix and hop >= relay
        receipts = cut//BATCH + held_ack
        plan[a, b] = chunks, payload+chunks*OVERHEAD
        plan[b, a] = receipts, receipts*OVERHEAD + (32 if held_ack and payload == total else 0)

    payload = total-cut
    chunks = (payload+CHUNK-1)//CHUNK
    receipts = (payload+BATCH-1)//BATCH
    for a, b in zip(backup, backup[1:]):
        plan[a, b] = chunks, payload+chunks*OVERHEAD
        plan[b, a] = receipts, receipts*OVERHEAD+32
    return plan


def _account(rows, plan, counts, digests, control, report):
    ports = {}
    for node, row in rows.items():
        check(type(row["ports"]) is list and len(row["ports"]) == 2, "port count")
        for p in row["ports"]:
            check(type(p) is dict and set(p) == {
                "peer", "rx", "tx", "rx_bytes", "tx_bytes", "rx_sha256", "tx_sha256"
            }, "port fields")
            check(all(type(p[k]) is int for k in ("peer", "rx", "tx", "rx_bytes", "tx_bytes")),
                  "port counters")
            pair = node, p["peer"]
            check(pair in plan and pair not in ports, "wrong or repeated port")
            ports[pair] = p

    packets, octets = Counter(), Counter()
    for pair, (n, size) in plan.items():
        sent, received = ports[pair], ports[pair[::-1]]
        digest = sent["tx_sha256"]
        check(n == sent["tx"] == received["rx"] and size == sent["tx_bytes"] == received["rx_bytes"]
              and type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest)
              and digest != "0"*64 and digest == received["rx_sha256"], "directed link mismatch")
        check(counts[pair] <= n, "excess samples")
        if counts[pair] == n:
            check(digests[pair].hexdigest() == digest, "complete link digest")
        packets[pair], octets[pair] = n, size
    bulk = sum(packets.values()), sum(octets.values())

    # Linux counters include both EtherTypes, in both directions.
    for a, b, size in control["frames"]:
        packets[a, b] += 1
        octets[a, b] += size
    expected = {f"r{a}p{b}": [packets[a, b], octets[a, b], packets[b, a], octets[b, a], 0, 0]
                for a, b in PAIRS}
    check(report["links"] == expected and
          all(type(v) is int for ports in report["links"].values() for v in ports), "kernel counters")
    return bulk


def trace(rows, lanes, control, report, total, mode, *, stream7=None):
    """Use the verified OPEN contexts to replay all required ingress samples."""
    check(type(total) is int and total in (40961, 1_000_000_000), "object length")
    check(type(mode) is str and mode in (*PREFIX, "ack", "final"), "loss mode")
    source = control["source"]
    check(type(source) is int and source in (1, 2) and
          [l["nodes"] for l in lanes] == [path(base, 0, source) for base in (3, 23)], "paths")
    nodes = set().union(*(lane["nodes"] for lane in lanes))
    check(set(rows) == nodes and all(type(n) is int for n in rows), "sample topology")

    mid = total//(2*BATCH)*BATCH
    last = (total-1)//BATCH*BATCH
    cut = last if mode == "final" else mid
    prefix = PREFIX.get(mode, 0)
    positions = (range(0, total, BATCH) if total == 40961 else (0, mid-BATCH, mid, last))
    plan = _plan(lanes, total, cut, prefix)
    checksum = checksum_for(total) if stream7 is None else stream7.checksum
    streams = {n: samples(rows[n], n) for n in nodes}
    counts = Counter()
    digests = {pair: sha256() for pair in plan}
    nonces = set()
    destination = {}

    def packet(index, kind, first, offset, count, seq, plain, after, held):
        lane = lanes[index]
        route, key = lane["nodes"], lane["data"]
        if kind == 2:
            route, key = route[::-1], lane["ack"]
        for hop in range(route.index(7) if held else 7):
            a, b = route[hop:hop+2]
            ingress = next(streams[b], None)
            check(ingress is not None, f"missing ingress at {b}")
            when, raw = ingress
            check(when >= after, "ingress before predecessor")
            after = when
            record = decode(raw, path=route, key=binding(lanes, index, a, b), secret=key,
                            context=lane["context"], total=total, kind=kind, hop=hop, sequence=seq)
            check((record["first"], record["offset"], record["count"], record["plain"]) ==
                  (first, offset, count, plain), "unexpected batch or content")
            if hop == 0:
                sealed = record["sealed"]
                nonce = key, sealed[:12]
                check(nonce not in nonces, "repeated nonce")
                nonces.add(nonce)
            check(record["sealed"] == sealed, "changed encrypted record")
            counts[a, b] += 1
            digests[a, b].update(len(raw).to_bytes(2, "big")+raw)
            if hop == 6 and kind == 1:
                if offset in destination:
                    check(index == 1 and first == cut and destination[offset] == record["plain"],
                          "unexpected duplicate")
                destination[offset] = record["plain"]
        return after

    gate = 0
    for index, base in enumerate((0, cut)):
        for first in positions:
            if first < base or (index == 0 and first > cut):
                continue
            failed = index == 0 and first == cut
            end = min(first+BATCH, total)
            if stream7 is not None:
                batch = stream7.batch(first, end-first)
            count = (end-first+CHUNK-1)//CHUNK
            arrived = gate
            for j in range(count):
                offset = first+j*CHUNK
                if stream7 is None:
                    start = offset % 251
                    plain = PATTERN[start:start+min(CHUNK, total-offset)]
                else:
                    plain = batch[j*CHUNK:(j+1)*CHUNK]
                seq = 1+(offset-base)//CHUNK
                held = failed and prefix > 0 and j >= prefix
                # Members can overlap in flight. ACK or retry follows the
                # last ingress of the preceding batch, including any hold.
                arrived = max(arrived, packet(index, 1, first, offset, count, seq, plain, gate, held))
            if failed and prefix:
                gate = arrived
            else:
                seq = 1+(first-base)//BATCH
                gate = packet(index, 2, first, end, count, seq,
                              checksum if end == total else b"", arrived, failed)
    check(all(next(s, None) is None for s in streams.values()), "extra sample")
    frames, octets = _account(rows, plan, counts, digests, control, report)
    observed = sum(counts.values())
    if total == 40961:
        check(frames == observed and sha256(b"".join(destination.values())).digest() == checksum,
              "incomplete short transfer")
    return dict(bulk_frames=frames, bulk_octets=octets, samples=observed,
                direct_bytes=sum(map(len, destination.values())))
