"""Offline capture, interface counter and advertisement checks for the 42-node mesh."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]
from topology import LINKS, PAIRS, PATHS, PROFILE, check, edge, mac, state
from bcp.core import verify
from bcp.wire import decode_ethernet, signing_inputs

HEADER = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
KINDS = {"1": 52, "2": 52, "3": 52, "4": 136, "5": 49, "6": 42}
COUNT = sum(KINDS.values())


def bounded(path, limit):
    check(path.is_file() and not path.is_symlink(), "expected regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    check(0 < len(raw) <= limit, "evidence size")
    return raw


def document(raw):
    def unique(items):
        obj = dict(items)
        check(len(obj) == len(items), "duplicate JSON key")
        return obj

    def invalid(value):
        raise ValueError("nonfinite JSON value")

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
    check(type(obj) is dict, "expected JSON object")
    return obj


def exports(paths):
    # Include the receiving port. A signed suffix alone can have multiple recipients.
    return {p[i:] for p in paths for i in range(len(p)-1)}


def advertisement(frame, sender, receiver, pending, accepted):
    f = frame.fields
    path = f["path"]
    key = (receiver,) + path
    check(key in pending and sender == path[0], "unexpected or repeated export")
    check(f["nodes"] == tuple((n, 1) for n in path) and
          f["edges"] == tuple((edge(a, b), 1) for a, b in zip(path, path[1:])), "route binding")
    if len(path) > 1:
        # This sender must already have received the precise advertised suffix.
        prior = accepted.get(path)
        check(prior is not None and
              all(f[k][1:] == prior[k] for k in ("nodes", "edges", "node_signatures")) and
              all(f[k] == prior[k] for k in ("nonce", "issued", "expires")), "changed route suffix")
    inputs = signing_inputs(frame)
    public = state().key(sender)
    verify(public, f["node_signatures"][0], inputs["route_nodes"][0])
    verify(public, f["signature"], inputs["route_link"])
    accepted[key] = f
    pending.remove(key)


def read_trial(directory: Path, source: int, *, schema: str, kinds: dict, cut: list,
               requests: list[bool]) -> tuple[dict, list[bytes], list[int]]:
    """Read a fixed schedule and return the PCAP tap times relative to the trial anchor."""
    check(type(source) is int and source in (1, 2), "source")
    count = sum(kinds.values())
    check(count == 292+len(requests) and all(type(r) is bool for r in requests), "transfer schedule")
    report = document(bounded(directory/"report.json", 65536))
    raw = bounded(directory/"decisions.json", 1024*1024)
    decisions = document(raw)
    point = state().packet.checkpoint
    check(decisions.get("schema") == schema and type(decisions.get("source")) is int and
          decisions["source"] == source and decisions.get("profile") == PROFILE.hex() and
          decisions.get("checkpoint") == point.encode().hex(), "deployment")
    ledger, observed = decisions.get("frames"), decisions.get("observed_us")
    anchor, wall = decisions.get("anchor_us"), decisions.get("wall_us")
    check(type(anchor) is int and anchor > 0 and type(wall) is list and len(wall) == count and
          all(type(t) is int and t > 0 for t in wall), "tap clock samples")
    check(type(ledger) is list and type(observed) is list and len(ledger) == len(observed) == count,
          "observation count")
    check(all(type(t) is int and 0 <= t <= 120_000_000 for t in observed) and
          all(a < b for a, b in zip(observed, observed[1:])), "monotonic receive clock")

    data = bounded(directory/"transfer.pcap", len(HEADER)+count*(16+1514))
    check(data.startswith(HEADER), "PCAP format")
    offset, last = len(HEADER), 0
    pending = (exports(PATHS), exports(p[::-1] for p in PATHS))
    accepted, setup = {}, {p: 0 for p in LINKS}
    seen, packets, octets = Counter(), Counter(), Counter()
    wires, taps = [], []
    for i, row in enumerate(ledger):
        check(type(row) is list and len(row) == 3 and all(type(n) is int for n in row), "frame row")
        a, b, size = row
        check((a, b) in PAIRS and 14 <= size <= 1514 and offset+16+size <= len(data), "frame bounds")
        sec, us, stored, original = unpack_from("<IIII", data, offset)
        stamp = sec*1_000_000 + us
        check((observed[i-1] if i else 0) <= stamp-anchor <= observed[i], "tap and receive order")
        check(sec > 0 and us < 1_000_000 and last < stamp and stored == original == size, "PCAP record")
        taps.append(stamp-anchor)
        last = stamp
        offset += 16
        wire = data[offset:offset+size]
        offset += size
        dst, src, frame = decode_ethernet(wire, PROFILE)
        kind, f = frame.kind, frame.fields
        check(f["checkpoint"] == point and src == mac(a) and dst == (b"\xff"*6 if kind == 1 else mac(b)),
              "checkpoint or Ethernet direction")
        if i < 156:
            pair = (b, a) if kind == 2 else (a, b)
            check(kind in (1, 2, 3) and pair in setup and setup[pair]+1 == kind, "session order")
            if kind == 1:
                check((f["node"], f["mac"]) == (a, src), "HELLO source")
            else:
                check((f["initiator"], f["responder"]) == pair and
                      (f["initiator_mac"], f["responder_mac"]) == tuple(map(mac, pair)), "peer binding")
            setup[pair] = kind
        elif i < 292:
            check(kind == 4, "advertisement batch")
            advertisement(frame, a, b, pending[(i-156)//68], accepted)
        else:
            request = requests[i-292]
            start = source if request else 3-source
            check((kind, size) == ((5, 1514) if request else (6, 1444)) and
                  (f["source"], f["destination"]) == (start, 3-start) and
                  (f["sender"], f["next"]) == (a, b), "transfer direction or size")
        seen[str(kind)] += 1
        packets[a, b] += 1
        octets[a, b] += size
        wires.append(wire)
    check(offset == len(data) and seen == kinds and not any(pending), "incomplete capture or extra data")

    deltas = {f"r{a}p{b}": [packets[a, b], octets[a, b], packets[b, a], octets[b, a], 0, 0]
              for a, b in PAIRS}
    expected = dict(source=source, sha256=sha256(data).hexdigest(), decisions_sha256=sha256(raw).hexdigest(),
                    frames=count, octets=sum(octets.values()), c99_kinds=kinds, link_deltas=deltas,
                    cut=cut, links_removed=True, no_ip=True)
    # JSON comparison distinguishes integer counts from booleans and floats.
    check(json.dumps(report, sort_keys=True) == json.dumps(expected, sort_keys=True), "fabric report")
    return decisions, wires, taps


def read_capture(directory: Path, source: int) -> tuple[dict, list[bytes]]:
    # One request with its receipt withheld, then six request/receipt pairs.
    requests = [True]*7 + ([True]*7 + [False]*7)*6
    decisions, wires, _ = read_trial(directory, source, schema="ROUTE-003/1", kinds=KINDS,
                                     cut=["r3p1", "r22p2"], requests=requests)
    return decisions, wires
