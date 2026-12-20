"""Replay the captured links, signed local observations and final endpoint outcomes."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from local16 import CASES
import audit_delivery
import audit_waves
import candidate
import check_policy
import partial
import sites
import verify14
import verify15
from audit_bulk import EXTENDED, GRANT, PACKET, PCAP
from bcp.core import verify as authenticate
from capture_reader import bounded, document
from mesh import elapsed
from topology import check

# Zero-based ingress indices in the two different PCAPs.
INDEX = {"request": 3, "answer": 10, "data": 269, "ack": 283}
COMMON = {"ready", "decision", "sent", "begin", "dispatch", "seen",
          "base", "issued", "observed", "states"}


def digest(raw):
    return sha256(raw).hexdigest()


def decode(value):
    check(type(value) is str, "expected hex")
    raw = bytes.fromhex(value)
    check(raw.hex() == value, "noncanonical hex")
    return raw


def timed(raw):
    """Call only after full packet and chronology verification."""
    offset = len(PCAP)
    for packet in verify14.packets(raw):
        sec, us, stored, _ = PACKET.unpack_from(raw, offset)
        offset += PACKET.size+stored
        yield sec*1_000_000+us, packet


def signed(cores, base, record, node, event, **expected):
    check(type(record) is dict and type(record.get("at")) is int, "missing local time")
    fields = dict(node=node, event=event, at=record["at"], **expected)
    check(record.keys() == fields.keys() | {"signature"}
          and all(type(record[k]) is type(v) and record[k] == v for k, v in fields.items()),
          "local event mismatch")
    if "rights" in fields:
        check(all(type(v) is bool for v in record["rights"]), "permission type")
    body = json.dumps(fields, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii")
    authenticate(cores[node].state.key(node), decode(record["signature"]),
                 b"IPvX/STREAM-016/event\0"+sha256(base).digest()+body)
    return record["at"]


def window(entry, earliest, origin):
    check(type(entry) is list and len(entry) == 3, "report envelope")
    start, end, record = entry
    check(type(start) is int and type(end) is int and earliest <= start <= end < 20_000_000
          and type(record) is dict and type(record.get("at")) is int
          and start <= origin+record["at"] <= end, "report time")
    return end, record


def audit(row, paths, lanes, cores, raw, renew, cuts, waves):
    hold, mode, note = row["hold"], row["mode"], row["notice"]
    route = hold in ("request", "answer")
    refused = mode not in ("same", "missed")
    second = refused and hold == "data"
    check(type(note) is dict and note.keys() == COMMON | ({"again"} if second else set()),
          "notice fields")
    nodes = paths[1]["nodes"]
    index = 4 if hold in ("request", "data") else 3
    node = nodes[index]
    actions, origins = row["waves"]["actions"], row["waves"]["origins"]
    origin = origins[index]
    packets = list(timed(renew if route else raw))
    i = INDEX[hold]
    ingress, frame = packets[i]
    egress = None if route else candidate.derive(paths, hold, frame)
    base, issued, observed = (decode(note[k]) for k in ("base", "issued", "observed"))
    ready = signed(cores, base, note["ready"], node, "hold", input=digest(frame),
                   candidate=None if route else digest(egress))
    report = note["decision"]
    check(type(report) is dict, "missing decision")
    local = report.get("observed")
    rev, decision, rights = check_policy.verify(row["source"], tuple(p["context"] for p in paths),
                                                base, issued, observed, mode, local)
    check((decision != "RELEASE") == refused, "unexpected disposition")
    fields = dict(revision=rev, decision=decision, rights=rights)
    at = signed(cores, base, report, node, "decision", input=digest(frame),
                projection=digest(observed), observed=local, **fields)
    sent, begin, dispatch, seen = (note[k] for k in ("sent", "begin", "dispatch", "seen"))
    check(all(type(t) is int for t in (sent, begin, dispatch, seen))
          and ingress <= sent <= ready+origin <= begin <= dispatch <= local+origin
          <= at+origin <= seen < begin+500_000
          and 0 <= ready <= at < (GRANT if route else EXTENDED), "barrier chronology")
    initial = sites.initial(row["source"], "final")
    for t in (ready, at):
        audit_waves.authorize(cores[node], initial, tuple(nodes), lanes[1]["sessions"], index, t)

    if route:
        request, = (e for e in row["timing"]["events"] if e["op"] == "renew")
        check(seen < request["seen"]+500_000, "late renewal response")
        if refused:
            # STREAM-015 checks the last undelivered wire against a shadow.
            # Here the holding node consumed it, so also commit it on this core.
            result = cores[node].receive(frame, **elapsed(audit_waves.BASE+ready))
            check(len(actions) == i+1 and result.action == "CACHE_ROUTE", "missing ROUTE admission")
            waves["refresh_us"] = seen-request["seen"]
        else:
            actor, start, end, grant, finish = actions[i+1]
            check(actor == node and start <= sent <= seen <= finish and at <= end
                  and (grant is None or at <= grant), "export before local decision")
    elif not refused:
        onward, wire = packets[i+1]
        check(seen <= onward and wire == egress, "wrong or premature egress")
    else:
        check(cuts == [[t, p.hex()] for t, p in packets[i::4]] and len(cuts) == 1+int(second),
              "refusal position")
        if second:
            check(seen <= packets[i+1][0], "early next retry")
            last, other = window(note["again"], cuts[1][0], origin)
            again = signed(cores, base, other, node, "again", input=digest(packets[i+4][1]), **fields)
            check(at <= again < EXTENDED and last <= row["timing"]["events"][-1]["seen"],
                  "second refusal time")
        check(seen <= row["timing"]["events"][-1]["seen"], "decision after timeout")

    # With no completed retry the observer waits for the sender's exit
    # before reading the receiver's autonomous close. These are observer
    # samples, independent of when the receiver sampled its own expiry.
    if refused and hold != "ack":
        check(row["timing"]["finished"] <= row["receiver"][-2][1], "close read before sender exit")
    states = note["states"]
    check(type(states) is list and len(states) == 8, "missing participant")
    grants = {n: grant for n, _, _, grant, _ in actions if grant is not None}
    previous = max(row["timing"]["finished"], row["exit_us"])
    for k, n in enumerate(nodes):
        previous, event = window(states[k], previous, origins[k])
        signed(cores, base, event, n, "stop", held=k == index, grant=grants.get(n),
               revision=rev if k == index else 1, projection=digest(observed if k == index else base))
    return dict(holder=node, revision=rev, decision=decision, rights=rights,
                refusals=int(refused)+int(second), issued_change=issued != base,
                observation_us=local+origin-begin, decision_us=at-local, barrier_us=seen-begin,
                sender="confirmed" if not refused else ("expired" if route else "unconfirmed"))


def read(directory_root, source, hold, mode, *, seen=None):
    root = Path(directory_root)
    check(type(source) is int and (source, hold, mode) in CASES and not root.is_symlink(), "case")
    case = root/f"{source}-{hold}-{mode}"
    verify14.directory(case, verify14.CONTENTS | {"renew.pcap"})
    payload = verify14.public_file(root, source)
    variant = "pass"
    if mode not in ("same", "missed"):
        variant = {"request": "outbound", "answer": "inbound"}.get(hold, "pass")
    try:
        row = document(bounded(case/"trial.json", 128*1024))
        check(type(row) is dict and row.keys() == verify14.TRIAL | {"hold", "mode", "notice", "variant", "waves"}
              and (row["source"], row["hold"], row["mode"]) == (source, hold, mode)
              and row["variant"] == variant and row["fault"] == "final", "trial binding")
        with ExitStack() as stack:
            lanes, cores, wires = verify15.opening(case, source, payload, stack)
            paths, ends = sites.material(lanes)
            raw = bounded(case/"bulk.pcap", 499_999)
            renew = bounded(case/"renew.pcap", 24+14*(16+1514))
            cut = hold in ("data", "ack") and mode not in ("same", "missed")
            bulk = (partial if cut else audit_delivery).verify(row, raw, paths, ends, payload)
            waves = audit_waves.verify(row, renew, lanes, cores, wires)
            local = audit(row, paths, lanes, cores, raw, renew, bulk.pop("cuts", []), waves)
    except RecursionError as exc:
        raise ValueError("JSON nesting") from exc
    if seen is not None:
        verify14.freshness(case, paths, ends, seen)
    return dict(source=source, hold=hold, mode=mode, variant=variant, sha256=row["sha256"],
                control_frames=len(wires), paths=[p["nodes"] for p in paths], **local, **bulk, **waves)


def verify(directory_root):
    root = Path(directory_root)
    verify14.directory(root, {"input-1", "input-2"} | {f"{s}-{h}-{m}" for s, h, m in CASES})
    seen = set()
    rows = [read(root, *case, seen=seen) for case in CASES]
    check(len({r["sha256"] for r in rows}) == 2, "indistinguishable inputs")
    return rows


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        sys.exit("usage: verify16.py ABSOLUTE_SERIES_DIRECTORY")
    try:
        print(json.dumps(verify(sys.argv[1]), sort_keys=True))
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f"invalid STREAM-016 evidence: {error}")
