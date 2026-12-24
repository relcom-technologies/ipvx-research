"""Reproduce every complete short STREAM-003 transit history against the C relay."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
STREAM = HERE.parent/"stream-003"
TOTAL = 40_961


def _imports():
    # The STREAM-003 reader uses unqualified imports including "trace",
    # which can already refer to the Python standard-library module.
    saved = sys.path[:]
    names = ("trace", "audit", "verify", "binding")
    previous = {k: sys.modules.pop(k) for k in names if k in sys.modules}
    try:
        sys.path[:0] = [str(HERE), str(STREAM)]
        from binding import Relay
        import audit
        from layout import binding
        return Relay, audit, binding
    finally:
        sys.path[:] = saved
        for k in names:
            sys.modules.pop(k, None)
        sys.modules.update(previous)


Relay, audit, link_key = _imports()
check = audit.check


def _links(rows):
    # The original verifier has checked every authenticated ingress including
    # its directed sequence. Each link has just one path and one direction.
    incoming, next_hops = {}, {}
    injected = delivered = 0
    for node, row in rows.items():
        incoming[node] = list(audit.samples(row, node))
        for us, raw in incoming[node]:
            if node <= 2:
                delivered += 1
            if raw[11] <= 2:
                injected += 1
                continue
            key = raw[11], node, int.from_bytes(raw[70:78], "big")
            check(key not in next_hops, "duplicate link sequence")
            next_hops[key] = us, raw
    return incoming, next_hops, injected, delivered


def _events(lane, renewals, incoming, row):
    if "transit" in row:
        # Use the two replacement workers' local grant observations, even
        # when the last frame and next installation share a timestamp.
        start = 0
        for now, until, count, begin, end in row["transit"]["grants"]:
            yield now, False, until
            for us, raw in incoming[start:start+count]:
                check(begin <= us <= end, "record outside its local grant")
                yield us, True, raw
            start += count
        check(start == len(incoming), "local grant count")
        return

    # Other workers only have controller completion times. Model grant
    # installation at completion without inferring actual pipe latency.
    events = [(g["end_us"], False, g["start_us"] + 4_500_000)
              for g in renewals if g["index"] == lane]
    events.extend((us, True, raw) for us, raw in incoming)
    # Process grants before a same-tick ingress and preserve ingress order.
    yield from sorted(events, key=lambda event: event[:2])


def _suppressed(node, mode, first, frontier, raw):
    if node != 7 or int.from_bytes(raw[54:62], "big") != first:
        return False
    if mode in audit.PREFIX:
        return raw[18] == 1 and int.from_bytes(raw[62:70], "big") >= frontier
    return raw[18] == 2


def _transit(summary, rows, lanes, control, libpath):
    incoming, next_hops, injected, delivered = _links(rows)
    counts = dict(ingresses=sum(map(len, incoming.values())), injections=injected,
                  delivered=delivered, instances=0, grants=0, transit=0, held=0,
                  matched=0, matched_bytes=0)
    mode = summary["mode"]
    for lane, path in enumerate(lanes):
        nodes = list(path["nodes"])
        for index, node in enumerate(nodes[1:-1], 1):
            up, down = nodes[index-1], nodes[index+1]
            pairs = ((up, node), (node, down), (down, node), (node, up))
            keys = b"".join(link_key(lanes, lane, a, b) for a, b in pairs)
            with Relay(libpath, lane, index, TOTAL, nodes, path["context"], keys) as relay:
                counts["instances"] += 1
                check(not relay.current(0), "grant before installation")
                events = _events(lane, control["renewals"], incoming[node], rows[node])
                for now, frame, value in events:
                    if not frame:
                        relay.grant(now, value)
                        check(relay.current(now) and not relay.current(value), "grant interval")
                        counts["grants"] += 1
                        continue
                    raw = value
                    check(raw[11] in (up, down) and raw[5] == node, "relay neighbour")
                    side = int(raw[11] == down)
                    target = (down, up)[side]
                    check(relay.current(now), "grant at ingress")
                    out = relay.frame(side, now, raw)
                    counts["transit"] += 1
                    # At node 7 the lab deliberately held the tail of a DATA
                    # batch or a reverse ACK. Run the core for these inputs too
                    # but never count its hypothetical output as observed.
                    key = node, target, int.from_bytes(raw[70:78], "big")
                    if _suppressed(node, mode, summary["first"], summary["frontier"], raw):
                        check(key not in next_hops, "held frame on wire")
                        counts["held"] += 1
                        continue
                    check(relay.current(now), "grant before forwarding")
                    check(key in next_hops, "missing onward ingress")
                    at, observed = next_hops.pop(key)
                    check(at >= now, "onward ingress before relay")
                    check(out == observed, "relay output mismatch")
                    counts["matched"] += 1
                    counts["matched_bytes"] += len(out)

    check(not next_hops, "unclaimed onward ingress")
    check(counts["held"] == 8 - audit.PREFIX.get(mode, 7), "unexpected hold count")
    check(counts["instances"] == 12 and counts["grants"] == 6 * summary["grants"],
          "relay coverage")
    check(counts["transit"] == counts["held"] + counts["matched"] and
          counts["transit"] + delivered == counts["ingresses"] ==
          injected + counts["matched"] == summary["samples"] == summary["bulk_frames"],
          "ingress accounting")
    return counts


def replay(case, source, total, mode, libpath, *, alt_hash=None):
    """Use one verified snapshot for the original audit and the alternative port."""
    check(type(total) is int and total == TOTAL, "full short capture required")
    check(Path(libpath).is_absolute(), "absolute relay library path required")
    data = audit.verified_trace(Path(case), source, total, mode, alt_hash=alt_hash)
    return _transit(*data, Path(libpath))


def series(libpath, root=STREAM/"evidence", *, alt_hash=None):
    rows = {}
    totals = Counter()
    for args in audit.SHORT:
        name = audit.name(*args)
        rows[name] = replay(Path(root)/name, *args, libpath, alt_hash=alt_hash)
        totals.update(rows[name])
    return dict(cases=rows, totals=dict(totals))


if __name__ == "__main__":
    check(len(sys.argv) in (2, 4), "usage: replay.py ABSOLUTE_LIBRARY [EVIDENCE_DIR ALT_HASH]")
    options = dict(root=Path(sys.argv[2]), alt_hash=sys.argv[3]) if len(sys.argv) == 4 else {}
    print(json.dumps(series(Path(sys.argv[1]), **options), sort_keys=True))
