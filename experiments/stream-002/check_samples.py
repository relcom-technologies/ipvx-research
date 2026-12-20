"""Reconstruct the required STREAM-002 ingress samples on both paths."""
from base64 import b64decode, b64encode
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from probe import CHUNK, OVERHEAD, check, decode

BATCH = 8*CHUNK
PATTERN = bytes(range(251))*7


def samples(row, node):
    check(type(row) is dict and type(row.get("node")) is int and row["node"] == node, "sample worker")
    start, end = row.get("start_us"), row.get("end_us")
    check(type(start) is int and type(end) is int and 0 <= start <= end < 195_000_000, "worker time")
    records = row.get("samples")
    check(type(records) is list and len(records) <= 100, "sample count")
    previous = start
    for record in records:
        check(type(record) is dict and set(record) == {"us", "raw"}, "sample fields")
        at, text = record["us"], record["raw"]
        check(type(at) is int and previous <= at <= end, "sample time")
        previous = at
        check(type(text) is str and 0 < len(text) <= 4*((OVERHEAD+CHUNK+2)//3), "sample size")
        raw = b64decode(text, validate=True)
        check(b64encode(raw).decode("ascii") == text, "noncanonical sample")
        yield at, raw


def check_samples(rows, lanes, total, checksum, link_key):
    """Verify complete small traces or just the prescribed boundaries of large ones."""
    check(type(total) is int and 40961 <= total <= 1_000_000_000 and
          type(checksum) is bytes and len(checksum) == 32 and any(checksum), "object")
    check(len(lanes) == 2, "path count")
    primary, alternate = (lane["nodes"] for lane in lanes)
    nodes = set(primary) | set(alternate)
    check(len(nodes) == 14 and 7 in primary[1:-1] and primary[::7] == alternate[::7] and
          set(rows) == nodes and all(type(n) is int for n in rows), "sample topology")
    streams = {n: samples(rows[n], n) for n in nodes}
    seen = set()
    cut = total//(2*BATCH)*BATCH
    positions = (range(0, total, BATCH) if total <= 65536 else
                 sorted({0, cut-BATCH, cut, (total-1)//BATCH*BATCH}))

    def packet(index, kind, first, offset, count, sequence, plain, after):
        lane = lanes[index]
        path, secret = lane["nodes"], lane["data"]
        if kind == 2:
            path, secret = path[::-1], lane["ack"]
        held = index == 0 and first == cut
        hops = path.index(7) if held else 7
        for hop in range(hops):
            a, b = path[hop:hop+2]
            sample = next(streams[b], None)
            check(sample is not None, f"missing ingress at {b}")
            at, raw = sample
            check(at >= after, "ingress before predecessor")
            after = at
            record = decode(raw, path=path, key=link_key(index, a, b), secret=secret,
                            context=lane["context"], total=total, kind=kind, hop=hop, sequence=sequence)
            check((record["first"], record["offset"], record["count"], record["plain"]) ==
                  (first, offset, count, plain), "unexpected batch or content")
            if hop == 0:
                sealed = record["sealed"]
                nonce = (secret, sealed[:12])
                check(nonce not in seen, "repeated nonce")
                seen.add(nonce)
            check(record["sealed"] == sealed, "changed encrypted record")
        return hops, after

    captured, previous_ack = 0, 0
    for index, base in enumerate((0, cut)):
        for first in positions:
            if first < base or (index == 0 and first > cut):
                continue
            count = min(8, (total-first+CHUNK-1)//CHUNK)
            for j in range(count):
                offset = first+j*CHUNK
                start = offset % 251
                plain = PATTERN[start:start+min(CHUNK, total-offset)]
                seq = (offset-base)//CHUNK+1
                # DATA can overlap within a batch. Only a preceding ACK gates the batch.
                hops, last = packet(index, 1, first, offset, count, seq, plain, previous_ack)
                captured += hops
            if index == 0 and first == cut:
                continue
            end = min(first+BATCH, total)
            seq = (first-base)//BATCH+1
            hops, previous_ack = packet(index, 2, first, end, count, seq,
                                        checksum if end == total else b"", last)
            captured += hops
    check(all(next(stream, None) is None for stream in streams.values()), "extra ingress sample")
    return captured
