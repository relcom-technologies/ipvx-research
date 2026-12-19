"""Replay the two STREAM-015 ROUTE waves from the authenticated opening."""
from collections import Counter
from contextlib import closing
from copy import copy
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"stream-014"))
from audit_bulk import EXTENDED, GRANT, PACKET, PCAP, TOTAL
from audit_time import SLACK
from sites import expected, initial
from bcp.journal import Journal
from bcp.wire import decode_ethernet, uint
from mesh import elapsed
from topology import PROFILE, check, connection, edge, mac


BASE = 2_040_320
# Transmissions, local decisions and committed grants.
PLAN = {"pass": (14, 15, 8), "outbound": (4, 4, 0), "inbound": (11, 11, 4)}


def rules(nodes):
    return tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))


def scope(view, lanes):
    """Serialize only authenticated inputs. No field comes from the waves."""
    nodes = lanes[1]["nodes"]
    data = bytearray(PROFILE + view.packet.checkpoint.encode() + view.latest.checkpoint.encode())
    data.extend(lanes[0]["context"] + lanes[1]["context"] + uint(nodes[0], 32))
    data.extend(pack(">QQQBBB", TOTAL, GRANT, EXTENDED, 1, 1, len(nodes)))
    for n in nodes:
        data.extend(uint(n, 32) + uint(1, 8))
    for path in (nodes, nodes[::-1]):
        data.extend(connection(path[0], path[-1]) + uint(1, 8))
        for rule, version in rules(path):
            data.extend(rule + uint(version, 8))
    data.extend(b"".join(lanes[1]["sessions"]))
    check(len(data) == 1499, "renewal scope length")
    return sha256(data).digest()


def history(setup_wires, lanes, view):
    """Recover the last sequence per sender and session, including OPENs."""
    check(len(setup_wires) == 320, "setup length")
    seq, nonces = Counter(), set()
    for i, raw in enumerate(setup_wires[156:], 156):
        dst, src, packet = decode_ethernet(raw, PROFILE)
        f = packet.fields
        sender = src[-1]
        key = f["session"], sender
        seq[key] += 1
        check(f["sequence"] == seq[key] and f["checkpoint"] == view.packet.checkpoint,
              "setup sequence or checkpoint")
        if i < 292:
            check(packet.kind == 4, "setup advertisement")
            nonces.add(f["nonce"])
            continue
        lane = lanes[(i-292)//14]
        hop = (i-292) % 7
        reverse = (i-292) % 14 >= 7
        path = lane["nodes"][::-1] if reverse else lane["nodes"]
        check(packet.kind == (6 if reverse else 5) and f["path"] == path and f["edges"] == rules(path)
              and (src, dst) == (mac(path[hop]), mac(path[hop+1]))
              and f["session"] == lane["sessions"][6-hop if reverse else hop]
              and (reverse or f["immutable_hash"] == lane["context"]), "original path binding")
    return seq, nonces


def authorize(core, view, nodes, sessions, index, at):
    """Recheck the original local links and both end-to-end permissions."""
    node = nodes[index]
    check(core.local_nft == node and core.local_mac == mac(node)
          and core.profile == PROFILE and core.state == view, "local control view")
    clock = elapsed(BASE+at)
    view.check(PROFILE, view.packet.checkpoint, clock["now"])
    for peer_index in (index-1, index+1):
        if not 0 <= peer_index < len(nodes):
            continue
        peer = nodes[peer_index]
        sid = sessions[min(index, peer_index)]
        link = core._sessions.get(sid)
        check(link is not None and link.identity == sid and {link.initiator, link.responder} == {node, peer}
              and link.mac(node) == mac(node) and link.mac(peer) == mac(peer)
              and link.epoch(node) == link.epoch(peer) == 1
              and clock["now"] < link.expires and clock["monotonic"] < link.monotonic_deadline,
              "original neighbour session")
        view.neighbors(node, peer)
    for traffic, path in enumerate((nodes, nodes[::-1])):
        view.node(path[0], 1, role=1)
        for size in ((144, 1308), (186, 60))[traffic]:
            view.authorize_path(path, rules(path), epochs=(1,)*8,
                                connection=(connection(path[0], path[-1]), 1),
                                traffic=traffic, size=size, max_hops=7)


def schedule(row, nodes):
    """Use the verified endpoint observations to bound each local action."""
    variant = row["variant"]
    _, count, grants = PLAN[variant]
    waves, timing = row.get("waves"), row["timing"]
    check(type(waves) is dict and waves.keys() == {"origins", "actions"}, "wave fields")
    origins, actions = waves["origins"], waves["actions"]
    check(type(origins) is list and len(origins) == 8
          and all(type(t) is int and 0 <= t <= SLACK for t in origins), "actor origins")
    check(type(actions) is list and len(actions) == count, "actor count")
    request, = (e for e in timing["events"] if e["op"] == "renew")
    begin = previous = request["seen"]
    last = [0]*8
    for i, action in enumerate(actions):
        k = min(i, 14-i)
        check(type(action) is list and len(action) == 5, "actor action")
        node, sent, local, grant, seen = action
        check(all(type(t) is int for t in (node, sent, local, seen)) and node == nodes[k]
              and previous <= sent <= seen < begin+500_000, "actor order")
        start = sent-origins[k]-1
        check(last[k] <= local < GRANT and start <= local <= seen-origins[k]+1, "actor clock")
        if i >= 7:
            check(type(grant) is int and max(start, last[k]) <= grant <= local
                  and EXTENDED-grant <= 4_500_000, "local grant")
        else:
            check(grant is None, "grant before answer")
        previous, last[k] = seen, local

    if grants:
        sent, seen, _ = next(r for r in row["receiver"] if r[2].get("op") == "granted")
        check(origins[7]+actions[7][3] == sent == timing["renewed"]
              and actions[7][4] <= seen <= actions[8][1], "receiver grant order")
    else:
        check(timing["renewed"] is None, "unearned receiver grant")
    if variant == "pass":
        event, = (e for e in timing["events"] if e["op"] == "granted")
        offset = min(e["seen"]-e["at"] for e in timing["events"])+1
        check(origins[0]+actions[-1][3] <= event["at"]+offset
              and previous <= event["seen"] < begin+500_000, "sender grant order")
    return origins, actions, previous-begin


def record(stream, seen):
    prefix = stream.read(PACKET.size)
    check(len(prefix) == PACKET.size, "missing renewal packet")
    sec, us, stored, original = PACKET.unpack(prefix)
    check(us < 1_000_000 and sec*1_000_000+us == seen
          and 14 <= stored == original <= 1514, "renewal PCAP record")
    wire = stream.read(stored)
    check(len(wire) == stored, "truncated renewal")
    return wire


def dropped(receiver, wire, clock):
    # Check even the discarded submission through BCP. Never insert it into
    # the receiver's journal, route cache or sequence floors.
    shadow = copy(receiver)
    shadow._floors = receiver._floors.copy()
    shadow._routes = receiver._routes.copy()
    with closing(Journal()) as journal:
        receiver.journal.db.backup(journal.db)
        shadow.journal = journal
        return shadow.receive(wire, **clock)


def verify(row, raw, lanes, cores, setup_wires):
    """Verify one trial after setup and delivery replay, using live replay cores."""
    variant, source = row["variant"], row["source"]
    check(type(variant) is str and variant in PLAN and row["fault"] == "final", "wave variant")
    count, _, grants = PLAN[variant]
    check(type(raw) is bytes and len(raw) <= len(PCAP)+count*(PACKET.size+1514), "wave size")
    stream = BytesIO(raw)
    check(stream.read(len(PCAP)) == PCAP, "renewal PCAP header")
    view = initial(source, "final")
    check(tuple(l["nodes"] for l in lanes) == expected(source, "final")
          and all(len(l["sessions"]) == 7 for l in lanes), "opening paths")
    nodes, sessions = lanes[1]["nodes"], lanes[1]["sessions"]
    origins, actions, duration = schedule(row, nodes)
    seq, old_nonces = history(setup_wires, lanes, view)
    binding = scope(view, lanes)
    request = bytes(32)
    previous = None
    for i, (_, sent, local, grant, seen) in enumerate(actions):
        k = min(i, 14-i)
        sender = nodes[k]
        authorize(cores[sender], view, nodes, sessions, k, local)
        if i == count:
            break  # Only the final sender grant has no corresponding export.
        phase = int(i >= 7)
        target = k-1 if phase else k+1
        peer = nodes[target]
        wire = record(stream, seen)
        dst, src, frame = decode_ethernet(wire, PROFILE)
        check(frame.kind == 4 and (src, dst) == (mac(sender), mac(peer)), "ROUTE neighbour")
        f = frame.fields
        sid = sessions[min(k, target)]
        path = nodes[k:] if phase else nodes[k::-1]
        check(f["session"] == sid and f["sequence"] == seq[sid, sender]+1
              and f["checkpoint"] == view.packet.checkpoint, "ROUTE binding")
        check(f["nodes"] == tuple((n, 1) for n in path) and f["edges"] == rules(path),
              "ROUTE suffix")
        if i in (0, 7):
            nonce = f["nonce"]
            random = nonce[:16]
            tag = sha256(b"IPvX/STREAM-015/route\0"+binding+bytes([phase])+request+random).digest()[:16]
            check(nonce[16:] == tag and nonce not in old_nonces
                  and (not phase or random != request[:16]), "renewal nonce")
            if not phase:
                request = nonce
            low = elapsed(BASE+sent-origins[k]-1)["now"]
            check(low <= f["issued"] <= elapsed(BASE+local)["now"] and f["expires"] == f["issued"]+2,
                  "origin lifetime")
        else:
            check(all(f[key] == previous[key] for key in ("nonce", "issued", "expires"))
                  and f["node_signatures"][1:] == previous["node_signatures"], "changed signed suffix")
        receiver = cores[peer]
        if i+1 == len(actions):
            decision = dropped(receiver, wire, elapsed(BASE+seen-origins[target]))
        else:
            # At the latest, acceptance must precede the local grant or response.
            _, _, done, committed, _ = actions[i+1]
            decision = receiver.receive(wire, **elapsed(BASE+(done if committed is None else committed)))
        check(decision.action == "CACHE_ROUTE", "ROUTE admission")
        previous = f
    check(not stream.read(1), "trailing renewal bytes")
    return dict(renewal_frames=count, local_grants=grants, refresh_us=duration)
