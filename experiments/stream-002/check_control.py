"""Replay STREAM-002 control captures locally and recover only authenticated lane inputs."""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from struct import unpack_from
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "route-003"))
from capture_reader import HEADER, advertisement, bounded, document, exports
from mesh import elapsed
from topology import NOW, PAIRS, PATHS, PROFILE, check, connection, edge, mac, path, state
from verify_mesh import equal, restore_setup
from bcp import build
from bcp.wire import Reject, decode_ethernet, digest
from select_path import choose


def instant(t):
    check(type(t) is int and 0 <= t <= 180_000_000, "control time")
    return t


def read_control(case, source, *, schema="STREAM-002/control/1", view=None):
    d = document(bounded(case / "control.json", 1024 * 1024))
    check(set(d) == {"schema", "source", "profile", "checkpoint", "frames", "observed_us",
                     "anchor_us", "wall_us", "occupancy", "opens", "renewals"}, "control fields")
    check((view is not None) == (schema == "STREAM-014/control/1"), "control view")
    point = (state() if view is None else view).packet.checkpoint
    check(d["schema"] == schema and type(d["source"]) is int and
          d["source"] == source and d["profile"] == PROFILE.hex() and
          d["checkpoint"] == point.encode().hex(), "control deployment")
    check(type(d["opens"]) is list and len(d["opens"]) == 2 and
          type(d["renewals"]) is list and len(d["renewals"]) <= 300, "control schedule")
    count = 292 + 28 + 14 * len(d["renewals"])
    frames, times, wall = d["frames"], d["observed_us"], d["wall_us"]
    anchor = d["anchor_us"]
    check(all(type(group) is list and len(group) == count for group in (frames, times, wall)),
          "control count")
    check(type(anchor) is int and anchor > 0 and all(type(t) is int and t > 0 for t in wall),
          "wall clock samples")
    check(all(instant(t) > (times[i-1] if i else -1) for i, t in enumerate(times)), "receive order")

    data = bounded(case / "control.pcap", len(HEADER) + count * (16 + 1514))
    check(data.startswith(HEADER), "control PCAP header")
    offset = len(HEADER)
    wires, taps = [], []
    pending = (exports(PATHS), exports(p[::-1] for p in PATHS))
    accepted, sequences = {}, Counter()
    for i, row in enumerate(frames):
        check(type(row) is list and len(row) == 3 and all(type(n) is int for n in row), "frame row")
        a, b, size = row
        check((a, b) in PAIRS and 14 <= size <= 1514 and offset+16+size <= len(data), "frame bounds")
        sec, us, stored, original = unpack_from("<IIII", data, offset)
        tap = sec * 1_000_000 + us - anchor
        previous = times[i-1] if i else 0
        check(sec > 0 and us < 1_000_000 and stored == original == size, "control PCAP record")
        check(previous <= tap <= times[i] and (not taps or tap > taps[-1]), "control tap order")
        offset += 16
        wire = data[offset:offset+size]
        offset += size
        dst, src, frame = decode_ethernet(wire, PROFILE)
        kind, f = frame.kind, frame.fields
        check(f["checkpoint"] == point and src == mac(a) and dst == (b"\xff"*6 if kind == 1 else mac(b)),
              "checkpoint or Ethernet direction")
        if i < 156:
            check(kind == 1 + i % 3, "session schedule")
            if kind == 1:
                check((f["node"], f["mac"]) == (a, src), "HELLO source")
            else:
                pair = (b, a) if kind == 2 else (a, b)
                check((f["initiator"], f["responder"]) == pair and f["expires"] == NOW+200 and
                      (f["initiator_mac"], f["responder_mac"]) == tuple(map(mac, pair)),
                      "control session binding")
        else:
            expected = 5 + (i-292)//7 % 2 if 292 <= i < 320 else 4
            sequences[a, b] += 1
            check(kind == expected and f["sequence"] == sequences[a, b], "control sequence or kind")
            if kind == 4:
                if i < 292:
                    advertisement(frame, a, b, pending[(i-156)//68], accepted)
                if len(f["path"]) == 1:
                    check(elapsed(previous)["now"] <= f["issued"] <= elapsed(tap)["now"] and
                          f["expires"] == f["issued"] + 30, "origin time")
            else:
                check((f["sender"], f["next"]) == (a, b), "packet hop")
        wires.append(wire)
        taps.append(tap)
    check(offset == len(data) and not any(pending), "extra data or missing advertisements")
    return d, wires, taps


def advance(cores, lanes, source, mode, sizes, at):
    """Reconstruct STREAM-010's latest view while pinning the packet checkpoint."""
    if str(HERE.parent/"stream-004") not in sys.path:
        sys.path.insert(0, str(HERE.parent/"stream-004"))
    from policy import synthetic

    view = synthetic(source, mode)
    check(view.packet == state().packet and view.latest.checkpoint.number == 2,
          "revision checkpoint")
    view.check(PROFILE, state().packet.checkpoint, elapsed(at)["now"])
    for core in cores.values():
        check(core.state == state(), "unexpected prior view")
        core.state = view
    for index, lane in enumerate(lanes):
        forward = lane["nodes"]
        for traffic, nodes in enumerate((forward, forward[::-1])):
            rule = connection(nodes[0], nodes[-1]), 1
            edges = tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))
            allowed = mode != ("data", "ack")[traffic]
            for size in (sizes[index][traffic], (1308, 60)[traffic]):
                try:
                    cores[nodes[0]].state.authorize_path(nodes, edges, connection=rule,
                                                         traffic=traffic, size=size, max_hops=7)
                except Reject as err:
                    check(not allowed and err.code == "POLICY_DENIED", "unexpected policy denial")
                else:
                    check(allowed, "withdrawn direction still authorized")


def replay(d, wires, taps, total, checksum, stack, *, ixo3=None, stream10=None, pairing=None):
    source, times = d["source"], d["observed_us"]
    if pairing is not None:
        check(ixo3 is not None and stream10 is None and d["schema"] == "STREAM-014/control/1",
              "incompatible path exercise")
        setup = restore_setup(d, wires, stack, view=pairing.view)
    else:
        setup = restore_setup(d, wires, stack)
    cores, up, receive, fresh = setup

    # Exact BCP ciphertext sizes by lane, then DATA or RECEIPT. The same
    # authorization must still be available at every route renewal.
    sizes = ((140, 154), (140, 154)) if ixo3 is None else ((144, 154), (144, 186))

    def select(index, nodes, at, traffic, *, avoid=None, ranked=False):
        a, b = nodes[0], nodes[-1]
        policy = connection(a, b), 1
        route = choose(cores[a], destination=b, connection=policy, up=up(a, False),
                       size=sizes[index][traffic], traffic=traffic, disjoint_from=avoid,
                       via=None if ranked else nodes, **elapsed(at))
        check(route.nodes == nodes, "opening route selection")
        # The opening packet and the granted bulk ciphertext have different sizes.
        cores[a].state.authorize_path(nodes, route.edges, connection=policy, traffic=traffic,
                                     size=(1308, 60)[traffic], max_hops=7)
        return route

    def deliver(index, start, route, kind, issued):
        nodes = route.nodes
        sessions = []
        for hop, (a, b) in enumerate(zip(nodes, nodes[1:])):
            decision = receive(start+hop, a, b, kind, "FORWARD" if hop < 6 else "DELIVER")
            f = decision.frame.fields
            check(f["path"] == nodes and f["edges"] == route.edges and f["hop_index"] == hop and
                  f["issued"] == issued and f["expires"] == issued+60, "opening packet binding")
            if ixo3 is not None:
                check(len(f["ciphertext"]) == sizes[index][kind-5] and
                      (f["rule"], f["version"]) == (connection(nodes[0], nodes[-1]), 1) and
                      f["immutable_hash"] == digest(f["immutable"]), "IXO3 packet binding")
            if hop == 0:
                fresh(f["packet"])
                fresh(f["enc"])
                immutable = f["immutable"]
                check(f["session"] == route.session, "selected opening session")
            check(f["immutable"] == immutable, "changed opening packet")
            if hop < 6:
                check(decision.plaintext is None, "plaintext at transit")
            sessions.append(f["session"])
        check(decision.disposition == ("NEW" if kind == 5 else "RECEIPT"), "opening delivery")
        return decision, sessions

    lanes, opens, receipts = [], [], []
    for index, item in enumerate(d["opens"]):
        check(type(item) is dict and set(item) == {"index", "context", "picked_us", "return_us"},
              "opening fields")
        start = 292 + 14*index
        picked, returning = instant(item["picked_us"]), instant(item["return_us"])
        check(times[start-1] <= picked <= taps[start] and
              times[start+6] <= returning <= taps[start+7], "opening timing")
        if pairing is None:
            nodes = path((3, 23)[index], 0, source)
            route = select(index, nodes, picked, 0, avoid=lanes[0]["nodes"] if index else None, ranked=True)
        else:
            # Reconstruct the local choice from the admitted advertisements
            # before comparing it with the path in the first request.
            route = pairing.opening(cores, up, index, picked)
            nodes = route.nodes
        issued = elapsed(picked)["now"]
        opened, sessions = deliver(index, start, route, 5, issued)
        plain, f = opened.plaintext, opened.frame.fields
        if index == 0:
            stream = plain[4:20]
            fresh(stream)
        if ixo3 is None:
            check(len(plain) == 124 and plain[:60] == b"IXO2"+stream+total.to_bytes(8, "big")+checksum,
                  "stream manifest")
            data, ack = plain[60:92], plain[92:]
            message, rh = digest(b"IPvX/STREAM-002/open\0"+plain), digest(plain)
        else:
            manifest = ixo3.parse(plain, index)
            check((manifest.stream, manifest.total, manifest.digest) == (stream, total, checksum),
                  "IXO3 file manifest")
            data, ack = manifest.data, manifest.ack
            message, rh = ixo3.identity(plain)
            opens.append(plain)
        fresh(data)
        fresh(ack)
        context = digest(f["immutable"])
        check((f["message"], f["request_hash"]) == (message, rh), "OPEN identity")
        equal(item, dict(index=index, context=context.hex(), picked_us=picked, return_us=returning),
              "opening ledger")
        cores[source].journal.remember_request(source, 3-source, message, rh, plain)
        reverse = select(index, nodes[::-1], returning, 1)
        if pairing is not None:
            pairing.remember(index, reverse)
        receipt, return_sessions = deliver(index, start+7, reverse, 6, issued)
        check(return_sessions == sessions[::-1], "opening receipt")
        if ixo3 is None:
            check(receipt.plaintext == build.receipt_plaintext(source, message, rh, 1), "opening receipt")
        else:
            receipts.append(receipt.plaintext)
        lanes.append(dict(nodes=nodes, context=context, data=data, ack=ack, sessions=sessions))

    if ixo3 is not None:
        contexts = tuple(lane["context"] for lane in lanes)
        ixo3.validate(source, tuple(opens), contexts, tuple(receipts))
    if pairing is not None:
        pairing.after_loss(cores, up, times[319])

    if stream10 is not None:
        check(len(d["renewals"]) == (4 if stream10 == "keep" else 2), "revision grant count")
    last = times[319]
    for j, item in enumerate(d["renewals"]):
        check(type(item) is dict and set(item) == {"index", "start_us", "end_us"}, "renewal fields")
        index = item["index"]
        check(type(index) is int and index in (0, 1), "renewal path")
        if stream10 is not None:
            check(index == j % 2, "revision grant order")
        start = 320 + j*14
        begin, end = instant(item["start_us"]), instant(item["end_us"])
        check(last <= begin <= taps[start] and times[start+13] <= end, "renewal order")
        nodes = lanes[index]["nodes"]
        for direction, sending in enumerate((nodes[::-1], nodes)):
            pending, accepted = exports([sending[::-1]]), {}
            for hop, (a, b) in enumerate(zip(sending, sending[1:])):
                i = start + direction*7 + hop
                frame = receive(i, a, b, 4, "CACHE_ROUTE").frame
                advertisement(frame, a, b, pending, accepted)
                if hop == 0:
                    fresh(frame.fields["nonce"])
                    if direction == 0:
                        check(frame.fields["issued"] >= elapsed(begin)["now"], "renewal origin")
            check(not pending, "missing renewal suffix")
        forward = select(index, nodes, end, 0)
        reverse = select(index, nodes[::-1], end, 1)
        if pairing is not None:
            pairing.refresh(index, forward, reverse)
        if stream10 is not None and j == 1:
            advance(cores, lanes, source, stream10, sizes, end)
        last = end

    phases = cores[source].journal.db.execute("SELECT phase FROM receipts ORDER BY phase").fetchall()
    expected = [(1,), (1,)] if ixo3 is None else [(1,), (2,)]
    check(phases == expected and
          cores[3-source].journal.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()
          == (2,), "opening counts")
    return lanes


def verify_control(case: Path, source: int, total: int, checksum: bytes, *,
                   ixo3=None, stream10=None) -> tuple[dict, list[dict]]:
    """Check both grants and all renewals before returning any lane material."""
    check(type(source) is int and source in (1, 2) and type(total) is int and
          1 <= total <= 1_000_000_000 and type(checksum) is bytes and len(checksum) == 32,
          "stream parameters")
    schema = "STREAM-002/control/1" if ixo3 is None else "STREAM-007/control/1"
    if stream10 is not None:
        check(ixo3 is not None and stream10 in ("keep", "data", "ack") and total == 40961,
              "STREAM-010 control profile")
        schema = "STREAM-010/control/1"
    d, wires, taps = read_control(case, source, schema=schema)
    with ExitStack() as stack:
        lanes = replay(d, wires, taps, total, checksum, stack, ixo3=ixo3, stream10=stream10)
    return d, lanes
