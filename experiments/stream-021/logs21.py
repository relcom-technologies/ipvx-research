"""Reconcile signed STREAM-021/022 logs, bulk lifetimes and the passive BCP tap."""
from collections import defaultdict
from pathlib import Path
from struct import unpack_from
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from refresh21 import FIRST, STEP, TTL
from profile5 import NOW, PEERS, PEER_LINKS, PROFILE, canonical, check, mac
from topology import path, state
from capture_reader import HEADER, bounded, document
from bcp.core import verify
from bcp.wire import decode_ethernet, digest


DOMAIN = b"IPvX/STREAM-021/report\0"
DOMAIN22 = b"IPvX/STREAM-022/report\0"
FIXTURE = state()
POINT = FIXTURE.packet.checkpoint
LIMIT = 4096
FIELDS = dict(tx=2, rx=2, choose=2, launch=1, ready=0, grant=3,
              killed=0, sent=0, received=0, stop=0, stopped=0)


def _events(case, n, source, total, done, outage):
    data = bounded(case/f"bcp-{n}.json", 512*1024)
    report = document(data)
    events, signature = report.get("events"), report.get("signature")
    check(type(events) is list and 0 < len(events) <= LIMIT
          and type(signature) is str and len(signature) == 128, "participant fields")
    schema = "STREAM-022/node/1" if outage else "STREAM-021/node/1"
    signed = dict(schema=schema, node=n, source=source, total=total,
                  checkpoint=POINT.encode().hex(), events=events)
    sig = bytes.fromhex(signature)
    check(signature == sig.hex() and data == canonical(dict(signed, signature=signature))+b"\n",
          "noncanonical participant or wrong scope")
    verify(FIXTURE.key(n), sig, (DOMAIN22 if outage else DOMAIN)+canonical(signed))
    fields = dict(FIELDS, held=0) if outage else FIELDS
    last = 0
    for event in events:
        check(type(event) is list and len(event) >= 2, "event fields")
        at, op, *args = event
        check(type(at) is int and last <= at <= done, "participant clock")
        last = at
        check(type(op) is str and fields.get(op) == len(args), "event type or arity")
        if op in ("tx", "rx"):
            peer, key = args
            check(type(peer) is int and peer in PEER_LINKS[n] and type(key) is str
                  and len(key) == 64, "control link")
        else:
            check(all(type(v) is int for v in args), "event argument")
    return events


def _links(events, held):
    tx, rx = {}, {}
    sent, received = defaultdict(list), defaultdict(list)
    for n, rows in events.items():
        for at, op, *args in rows:
            if op not in ("tx", "rx"):
                continue
            peer, key = args
            if op == "tx":
                ledger, order, pair = tx, sent, (n, peer)
            else:
                ledger, order, pair = rx, received, (peer, n)
            check(len(ledger) < LIMIT and key not in ledger, "duplicate or excess frame")
            ledger[key] = at
            order[pair].append(key)
    check(tx and received.keys() <= sent.keys(), "control pairing")
    for pair, keys in sent.items():
        seen = received.get(pair, [])
        check(keys[:len(seen)] == seen and all(tx[key] <= rx[key] for key in seen),
              "control pairing, order or time")
        # A stopped speaker cannot report its next ingress. Keep each tap and
        # transmission, including a same-round frame already in flight.
        if len(seen) < len(keys):
            check(held is not None and pair[1] == 7 and
                  all(tx[key] >= FIRST and (tx[key]-FIRST)//STEP >= (held-FIRST)//STEP
                      for key in keys[len(seen):]), "unpaired control transmission")
    return {key: (a, b, tx[key]) for (a, b), keys in sent.items() for key in keys}, sent


def _tap(case, events, done, held):
    tx, order = _links(events, held)
    data = bounded(case/"control.pcap", 8*1024**2)
    check(data.startswith(HEADER), "PCAP header")
    offset = len(HEADER)
    raw, frames = {}, []
    observed, last = defaultdict(list), defaultdict(int)
    while offset < len(data):
        check(len(frames) < LIMIT and offset+16 <= len(data), "PCAP record count or header")
        sec, micros, size, original = unpack_from("<IIII", data, offset)
        offset += 16
        check(micros < 1_000_000 and 14 <= size == original <= 1514
              and offset+size <= len(data), "PCAP timestamp or size")
        wire = data[offset:offset+size]
        offset += size
        key = digest(wire).hex()
        check(key in tx and key not in raw, "unexpected or repeated tap frame")
        a, b, sent = tx[key]
        at = (sec-NOW)*1_000_000+micros
        # The passive observer may run either before or after the receiving speaker.
        check(max(last[a, b], sent) <= at < done, "tap time")
        last[a, b] = at
        dst, src, frame = decode_ethernet(wire, PROFILE)
        check(src == mac(a) and dst == (b"\xff"*6 if frame.kind == 1 else mac(b))
              and frame.fields["checkpoint"] == POINT, "tap Ethernet binding")
        observed[a, b].append(key)
        raw[key] = wire
        frames.append([a, b, size])
    check(observed == order, "tap coverage or link order")
    return raw, frames


def _lifetime(n, events, raw, lanes, row, run, stop_us, pids, outage):
    source = run["source"]
    dead = n == 7 and run["mode"] != "control"
    endpoint = n in (1, 2)
    terminal = ("sent" if n == source else "received") if endpoint else (
        "killed" if dead else "stopped")
    if dead and outage:
        terminal = "held"
    shutdown = {"held": ["held"], "stopped": ["stop", "stopped"]}.get(terminal, ["stop"])
    check([e[1] for e in events[-len(shutdown):]] == shutdown, "events after shutdown")
    phases = [(at, op) for at, op, *_ in events if op not in ("tx", "rx", "choose", "grant")]
    tail = shutdown if terminal in ("held", "stopped") else [terminal, "stop"]
    check([op for _, op in phases] == ["launch", "ready", *tail], "bulk lifecycle")
    times = {op: at for at, op in phases}
    if terminal != "held":
        check(stop_us <= times["stop"], "early participant shutdown")
    check(type(row) is dict and type(row.get("node")) is int and row["node"] == n, "bulk node")
    start, end = row.get("start_us"), row.get("end_us")
    check(type(start) is int and type(end) is int and times["ready"] <= start <= end
          and row.get("status") == ("held" if dead else terminal), "bulk worker lifetime")
    if terminal == "stopped":
        check(times["stop"] <= end <= times["stopped"], "relay shutdown")
    elif terminal == "held":
        check(end <= times["held"] <= run["killed_us"] <= stop_us, "relay snapshot time")
    else:
        check(end <= times[terminal] <= stop_us, "bulk exit")
        if dead:
            check(times[terminal] == run["killed_us"], "relay kill time")

    first = 3 if n == source else 0
    initial = []
    deadlines = {}
    ready = closed = launched = False
    for i, (at, op, *args) in enumerate(events):
        if op == "launch":
            pid, = args
            check(pid > 0 and pid not in pids and 5_100_000 <= at < FIRST, "child launch")
            pids.add(pid)
            # Launch follows the last local IXO3 receipt on the selected path.
            prior = events[i-1]
            check(i > 0 and prior[1] == ("rx" if n == source else "tx"), "launch before receipt")
            receipt = decode_ethernet(raw[prior[3]], PROFILE)[2]
            via = path((3, 23)[lanes[-1]], 0, source)
            check(receipt.kind == 6 and receipt.fields["path"] == via[::-1],
                  "launch receipt path")
            launched = True
        elif op == "ready":
            ready = True
        elif op in ("sent", "received", "killed", "held", "stop"):
            closed = True
        elif op == "grant":
            k, lane, until = args
            origin = FIRST+k*STEP
            check(ready and not closed and lane in lanes and first <= k < 114
                  and origin <= at < origin+1_000_000 and until == origin+TTL <= 190_000_000,
                  "local grant")
            if lane not in deadlines:
                check(k == first and at <= start < until, "initial grant")
                initial.append(lane)
            else:
                check(at < deadlines[lane] < until, "expired or repeated grant")
            deadlines[lane] = until
        elif op in ("tx", "rx", "choose"):
            check(not launched or at >= FIRST, "opening after launch")
            check(not (op == "tx" and dead and closed), "forward after kill")
    check(initial == lanes, "initial grant order")


def logs(case, source, total, rows, run, stop_us, *, outage=False):
    """Return all local events, exact Ethernet bytes by digest and tap-order link lengths."""
    check(type(run) is dict and type(outage) is bool, "trial result")
    done = run.get("done_us")
    check(type(source) is int and source in (1, 2) and type(total) is int
          and total in (706561, 1_000_000_000) and type(run.get("source")) is int
          and type(run.get("total")) is int and (source, total) == (run["source"], run["total"])
          and run.get("mode") in ("control", "prefix7", "ackgroup"), "trial scope")
    check(type(done) is int and type(stop_us) is int and FIRST <= stop_us <= done < 178_000_000
          and (stop_us-FIRST) % STEP >= 1_000_000, "quiet stop interval")
    check(("killed_us" not in run if run["mode"] == "control"
           else type(run.get("killed_us")) is int), "kill fields")
    paths = [path(i, 0, source) for i in (3, 23)]
    check(type(rows) is dict and all(type(n) is int for n in rows)
          and rows.keys() == set().union(*paths), "bulk worker set")
    events = {n: _events(case, n, source, total, done, outage) for n in PEERS}
    held = None
    if outage and run["mode"] != "control":
        check(events[7][-1][1] == "held", "missing final relay snapshot")
        held = events[7][-1][0]
    raw, frames = _tap(case, events, done, held)
    pids = set()
    for n, items in events.items():
        choices = [e[2:] for e in items if e[1] == "choose"]
        expected = [[i, 5 if n == source else 6] for i in (0, 1)] if n <= 2 else []
        check(choices == expected and all(5_100_000 <= e[0] < FIRST for e in items if e[1] == "choose"),
              "opening choices")
        if n in rows:
            lanes = [i for i, p in enumerate(paths) if n in p]
            _lifetime(n, items, raw, lanes, rows[n], run, stop_us, pids, outage)
        else:
            check(items[-1][1] == "stop" and items[-1][0] >= stop_us
                  and all(e[1] in ("tx", "rx") for e in items[:-1]), "unassigned participant")
    return events, raw, frames
