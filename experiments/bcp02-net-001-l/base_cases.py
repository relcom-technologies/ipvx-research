"""Judge the ten cases that need no registry change, by the rules of NET-001-F.

Stimuli and outcome conditions come from the pinned F scenarios. The counts and
journal checks repeat its verifier, which only accepts a whole F run with nodes
1, 3 and 2. The input is the retained case file, so a reviewer gets the same
answer later. It holds what the nodes reported and what both link captures saw.
A node's own report of a frame counts only if the frame was captured.
"""
from collections import Counter
from hashlib import sha256
import json

from bcp.core import verify
from bcp.wire import Reject, decode_ethernet, digest, signing_inputs, uint
from outage_evidence import checkpoint
from review import need, unique
from runners.bcp02.scenarios import SCRIPTS, observed

BASE = tuple(case for case in SCRIPTS if case[:3] not in ("N06", "N07", "N08"))
# F's own counts per case: original requests at A, NEW deliveries at B, finished worker rows.
COUNTS = {case: (1, 1, 1) for case in BASE} | dict(P01=(10, 10, 10), N01=(0, 0, 0), N02=(10, 0, 0), N11=(1, 1, 0))
REQUESTS = sum(originals for originals, _, _ in COUNTS.values())
FORMAT, STATE_MODE = "ipvx-net-001-l-case-2", "sepolia-finalized-snapshot"
CASE_MS, UNKNOWN_SECONDS, ATTEMPTS_PER_ID = 90_000, 20, 3
INJECTED = dict(N03=("hop-signature-final-byte", "AUTH_FAILED"), N04=("identical-replay", "SESSION_REPLAY"))
FIELDS = {"format", "case", "run_id", "state_mode", "journal", "nodes", "checkpoints", "started_ms",
          "finished_ms", "closed_ms", "events", "journals", "relay_stopped", "captures", "started_utc", "closed_utc",
          "profile", "signing_keys"}
CAPTURE = {"ready", "packets", "drops", "unfiltered", "frames"}
TABLES = {"requests", "deliveries", "receipts", "worker"}


def portable(tables):
    """SQLite rows of one node as JSON values."""
    return {name: [[v.hex() if type(v) is bytes else v for v in row] for row in rows]
            for name, rows in tables.items()}


def check_captures(record, check):
    """F's capture rules: complete, only BCP, every reported frame seen, every signature valid."""
    captures, events = record["captures"], record["events"]
    check(type(captures) is dict and set(captures) == {"L1", "L2"}
          and all(set(c) == CAPTURE for c in captures.values()), "missing capture")
    links, raws = {}, {}
    for link, c in captures.items():
        check(c["drops"] == 0 and c["unfiltered"] is True and c["packets"] == len(c["frames"]), "capture coverage")
        check(c["ready"] * 1000 < record["started_ms"] + 1, "late capture")
        for at, data in c["frames"]:
            raw = bytes.fromhex(data)
            check(raw[12:14] == b"\x88\xb5", "unexpected EtherType")
            check(record["started_utc"] <= at < record["closed_utc"] + 1, "capture time")
            name = sha256(raw).hexdigest()
            raws[name] = raw
            links.setdefault(name, set()).add(link)
    injected = {e["frame_sha256"] for e in events if e.get("injection") == "hop-signature-final-byte"}
    check(not injected or record["case"] == "N03", "undeclared corruption")
    keys = {record["nodes"][role]: bytes.fromhex(key) for role, key in record["signing_keys"].items()}
    immutable = {}
    for name, raw in raws.items():
        try:
            frame = decode_ethernet(raw, bytes.fromhex(record["profile"]))[2]
            f = frame.fields
            if "immutable" in f:
                immutable.setdefault(sha256(f["immutable"]).hexdigest(), set()).update(links[name])
            check_signatures(frame, keys)
            check(name not in injected, "intact injection")
        except (Reject, KeyError):
            # Only the one declared corruption may fail, and its intact twin must be there.
            check(name in injected and sha256(raw[:-1] + bytes([raw[-1] ^ 1])).hexdigest() in raws, "invalid frame")
    for e in events:
        check(not e.get("frame_sha256") or e["frame_sha256"] in raws, "event without capture")
        if e["decision"] == "COMPLETED" or e["decision"] == "DELIVER" and e.get("disposition") == "NEW":
            check(immutable.get(e["immutable_sha256"]) == {"L1", "L2"}, "not captured on both links")


def check_signatures(frame, keys):
    f, signed = frame.fields, signing_inputs(frame)
    if frame.kind == 1:
        verify(keys[f["node"]], f["signature"], signed["hello"])
    elif frame.kind in (2, 3):
        name, signer = ("challenge", "responder") if frame.kind == 2 else ("confirm", "initiator")
        verify(keys[f[signer]], f["signature"], signed[name])
    elif frame.kind == 4:
        verify(keys[f["path"][0]], f["signature"], signed["route_link"])
        for nft, signature, part in zip(f["path"], f["node_signatures"], signed["route_nodes"], strict=True):
            verify(keys[nft], signature, part)
    else:
        verify(keys[f["sender"]], f["signature"], signed["hop"])
        verify(keys[f["source"]], f["source_signature"], signed["source"])
        if digest(f["immutable"]) != f["immutable_hash"]:
            raise Reject("AUTH_FAILED")


def review_case(raw):
    """Counts of a case that met every F criterion. Raise ValueError on any other outcome."""
    record = json.loads(raw, object_pairs_hook=unique)
    need(set(record) == FIELDS and record["format"] == FORMAT and record["state_mode"] == STATE_MODE
         and record["case"] in BASE, "case record")
    case, events, journals = record["case"], record["events"], record["journals"]

    def check(ok, reason):
        need(ok, f"{case}: {reason}")

    started, finished, closed = (record[k] for k in ("started_ms", "finished_ms", "closed_ms"))
    check(type(finished) is int and started <= finished <= closed and finished - started <= CASE_MS,
          "unfinished or too long")
    check(type(events) is list and set(journals or ()) == {"A", "R", "B"}
          and all(set(tables) == TABLES for tables in journals.values()), "missing evidence")
    points = set(record["checkpoints"])
    check(points and all(checkpoint(p).encode().hex() == p for p in points), "checkpoints")
    check({e["node"] for e in events if e["decision"] == "READY"} == {"A", "R", "B"}, "missing process evidence")
    for e in events:
        check(e["run_id"] == record["run_id"] and e["case_id"] == case, "event scope")
        check(started <= e["monotonic"] * 1000 < closed + 1, "event time")
        check(all(e[k] is None or e[k] in points for k in ("checkpoint_C", "latest_L")), "foreign checkpoint")
        check(e["decision"] != "FORWARD" or e["node"] == "R", "wrong relay node")

    check(not {"FAIL_ISOLATION", "CHILD_ERROR", "ABORTED"} & {e["decision"] for e in events}, "failed process")
    check_captures(record, check)

    def found(node, decision, **fields):
        return [e for e in events if e["node"] == node and e["decision"] == decision
                and all(e.get(k) == v for k, v in fields.items())]

    # A's outbox, B's deliveries and worker, and A's receipts must describe the same originals.
    a, b = (uint(record["nodes"][n], 32).hex() for n in "AB")
    requests = {row[2]: row for row in journals["A"]["requests"]}
    deliveries, receipts, worker = journals["B"]["deliveries"], journals["A"]["receipts"], journals["B"]["worker"]
    answer = {m: digest(bytes.fromhex(row[4])) for m, row in requests.items()}
    check(all(row[:2] == [a, b] and answer[m].hex() == row[3] for m, row in requests.items())
          and all(row[0] == a and row[1] in requests and row[2] == requests[row[1]][3] for row in deliveries)
          and all(row[0] == a and row[1] in requests
                  and (row[2] != 2 or row[3] == digest(answer[row[1]]).hex()) for row in receipts)
          and all(row[0] == a and row[1] in requests and row[2] == requests[row[1]][3]
                  and (row[3] != "DONE" or row[4] == answer[row[1]].hex()) for row in worker), "journal linkage")
    check(not journals["R"]["deliveries"] and not journals["R"]["worker"], "relay executed a request")
    check(len(deliveries) == len({e["message_id"] for e in found("B", "DELIVER", disposition="NEW")})
          and len(worker) == len({e["message_id"] for e in found("B", "WORKER_DONE")}), "journal differs from events")

    counts = len(requests), len(deliveries), len(worker)
    check(counts == COUNTS[case], f"counts {counts}")
    check(observed(events, case), "outcome")
    if counts[2]:
        check(all(row[3] == "DONE" for row in worker) and len(receipts) == counts[0]
              and all(row[2] == 2 for row in receipts), "unfinished request")
    sent = found("A", "TX", kind=5)
    attempts = Counter(e["message_id"] for e in sent)
    check(set(attempts) <= set(requests), "replacement message ID")
    check(all(n <= ATTEMPTS_PER_ID for n in attempts.values()), "attempts per ID")
    if case in INJECTED:
        # At start R also refuses an early ROUTE with AUTH_FAILED, which alone satisfies F's N03 condition.
        # F's protocol names the injected frame, so tie the refusal to that frame.
        label, code = INJECTED[case]
        injected = [e["frame_sha256"] for e in found("A", "TX", kind=5, injection=label)]
        check(len(injected) == 1 and found("R", "REJECT", reject_code=code, frame_sha256=injected[0]),
              "injected frame was not refused")
    if case == "N09":
        check(found("B", "REJECT", reject_code="AUTH_FAILED", kind=5), "retry before the handshake was not refused")
    if case == "P02":
        check([e["ethernet_bytes"] for e in sent] == [1514], "frame size")
    if case == "N11":
        check(not receipts, "claimed completion")
    if case == "N02":
        barrier = record["relay_stopped"]
        issued = {e["message_id_override"]: e["monotonic"] for e in found("A", "ISSUED")}
        unknown = {e["message_id_override"]: e for e in found("A", "UNKNOWN")}
        check(type(barrier) is float and set(issued) == set(unknown) == set(requests)
              and all(at > barrier for at in issued.values()), "relay barrier")
        check(all(1 <= e["attempts"] <= ATTEMPTS_PER_ID and 0 <= e["monotonic"] - issued[m] <= UNKNOWN_SECONDS
                  for m, e in unknown.items()), "bounded unknown outcome")
    return dict(case=case, originals=counts[0], deliveries=counts[1], worker_rows=counts[2], data_attempts=len(sent))
