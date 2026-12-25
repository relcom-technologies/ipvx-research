"""Judge the ten cases that need no registry change, by the rules of NET-001-F.

Stimuli and outcome conditions come from the pinned F scenarios. The counts and
journal checks repeat its verifier, which only accepts a whole F run with nodes
1, 3 and 2. The input is the retained case file, so a reviewer gets the same
answer later. It holds what the nodes reported. Captures are checked separately.
"""
from collections import Counter
import json

from bcp.wire import digest, uint
from outage_evidence import checkpoint
from review import need, unique
from runners.bcp02.scenarios import SCRIPTS, observed

BASE = tuple(case for case in SCRIPTS if case[:3] not in ("N06", "N07", "N08"))
# F's own counts per case: original requests at A, NEW deliveries at B, finished worker rows.
COUNTS = {case: (1, 1, 1) for case in BASE} | dict(P01=(10, 10, 10), N01=(0, 0, 0), N02=(10, 0, 0), N11=(1, 1, 0))
REQUESTS = sum(originals for originals, _, _ in COUNTS.values())
FORMAT, STATE_MODE = "ipvx-net-001-l-case-1", "sepolia-finalized-snapshot"
CASE_MS, UNKNOWN_SECONDS, ATTEMPTS_PER_ID = 90_000, 20, 3
INJECTED = dict(N03=("hop-signature-final-byte", "AUTH_FAILED"), N04=("identical-replay", "SESSION_REPLAY"))
FIELDS = {"format", "case", "run_id", "state_mode", "journal", "nodes", "checkpoints", "started_ms",
          "finished_ms", "closed_ms", "events", "journals", "relay_stopped"}
TABLES = {"requests", "deliveries", "receipts", "worker"}


def portable(tables):
    """SQLite rows of one node as JSON values."""
    return {name: [[v.hex() if type(v) is bytes else v for v in row] for row in rows]
            for name, rows in tables.items()}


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
