"""Reconcile the two raw JSONL streams of a NET-001-L bundle diagnostic offline.

The stdout hash is in stderr. Keep the returned stderr hash for comparison
with an independent capture. There are no raw Beacon replies, bootstrap
header bytes or contract values here. This checks consistency of a record,
not its origin, consensus, the binding preimage or a deployment.
"""
from collections import deque
from hashlib import sha256
import json

import cadence
from cadence import check
from preflight import bundle_contract, launch


CONTRACT = "065d17a6634428f3cf7a1d76c8c753f624f00894b0f3b7f7dc1c35798496fc41"
GENESIS = 1655733600
LOOKUP = ("eth_getBlockByNumber", 1)
HEAD = [("eth_chainId", 1), ("web3_clientVersion", 1), ("eth_syncing", 1),
        LOOKUP, ("eth_getBlockByHash", 1)]
DEPLOYMENT = [("eth_getCode", 3), ("eth_call", 3)]
ADVANCE = HEAD + [LOOKUP] + DEPLOYMENT
REPEAT = HEAD + DEPLOYMENT


def _rows(raw, maximum):
    check(type(raw) is bytes and 0 < len(raw) < 100000 and raw.endswith(b"\n")
          and raw.count(b"\n") <= maximum, "JSONL framing or size")
    rows = []
    for line in raw[:-1].split(b"\n"):
        try:
            row = json.loads(line, object_pairs_hook=cadence.unique)
            canonical = json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (ValueError, RecursionError):
            raise ValueError("invalid JSONL record") from None
        check(type(row) is dict and canonical.encode() == line, "noncanonical JSONL record")
        rows.append(row)
    return rows


def _take(queue, stage, *extra, **fixed):
    check(queue and queue[0].get("stage") == stage, "missing or unexpected stage")
    row = queue.popleft()
    check(set(row) == {"stage", "utc", *extra, *fixed}, "unexpected stage fields")
    check(all(type(row[k]) is type(v) and row[k] == v for k, v in fixed.items()),
          "stage value mismatch")
    return row


def _prefix(queue, start):
    try:
        protocol, record = launch.references()
        contract_id = bundle_contract.verify(CONTRACT, protocol)
    except launch.Refused:
        raise ValueError("local reference mismatch") from None
    _take(queue, "checkpoint_contract", contract_id=contract_id,
          contract_sha256=CONTRACT, protocol_sha256=launch.REG_DIGEST)
    binary = record["helios_binary_sha256"]
    executable = _take(queue, "executable_checked", "version", binary_sha256=binary)
    check(executable["version"] in ("helios 0.12.0", "helios-cli 0.12.0")
          and start["binary"] == binary, "unexpected executable")
    for source in (0, 1):
        _take(queue, "checkpoint_lookup", source=source)
    point = _take(queue, "checkpoint_agreement", "slot", "epoch", root=start["checkpoint"])
    slot, epoch = point["slot"], point["epoch"]
    check(cadence.positive(slot, epoch) and slot == epoch*32 < 2**64
          and 0 <= point["utc"] - (GENESIS + 12*slot) <= 14*86400
          and point["root"] != record["checkpoint"], "invalid checkpoint")
    check(_take(queue, "helios_started")["utc"] <= start["utc"], "observer before launch")
    return point


def _phase(queue, number, probe, end, *, bootstrap=False):
    event = "bootstrap_start" if bootstrap else "read_start"
    start = _take(queue, "observer", event=event, window=number, elapsed_ms=probe["elapsed_ms"])
    check(probe["utc"] <= start["utc"] <= end["utc"], "phase outside opening")
    rpc = []
    elapsed = operations = over_budget = 0
    # Work in half milliseconds. Each batch duration and timeout is rounded,
    # UTC timestamps are floored. Keep lower bounds rather than adding an
    # arbitrary grace period for each request.
    earliest = 0
    wall = start["utc"] * 2000
    budget = 3000
    while queue and queue[0].get("event") == "rpc":
        row = _take(queue, "observer", "operation", "count", "elapsed_ms", "budget_ms",
                    "outcome", event="rpc")
        duration, allowance = row["elapsed_ms"], row["budget_ms"]
        check(type(duration) is int and duration >= 0 and cadence.positive(row["count"], allowance)
              and row["utc"] <= end["utc"], "invalid RPC counters or time")
        check(allowance <= budget and (not bootstrap or allowance == 3000), "invalid RPC budget")
        budget = allowance
        if not bootstrap:
            # _budget clamps 30 s minus time spent to [1 ms, 3 s].
            # A reduced allowance must consume at least the missing time.
            if budget < 3000:
                earliest = max(earliest, 60000-2*budget-1)
            latest = 60000 if budget == 1 else 60000-2*budget+1
            check(earliest <= latest, "impossible remaining budget")
        check(row["outcome"] in ("reply", "transport_or_http_or_json", "invalid_batch",
                                 "rpc_error", "null_result")
              or (row["operation"] == "eth_syncing" and row["outcome"] == "not_ready"),
              "unknown RPC outcome")
        check(not rpc or rpc[-1]["outcome"] == "reply", "RPC after rejection")
        # A timeout can be observed just after its deadline. Record actual
        # overruns, including transport/decoding time, without clipping them.
        over_budget += duration > budget
        operations += row["count"]
        elapsed += duration
        rpc.append(row)
        duration_min = max(0, 2*duration-1)
        earliest += duration_min
        wall = max(wall + duration_min, start["utc"]*2000 + earliest, row["utc"]*2000)
        check(wall < 2000*(row["utc"]+1),
              "RPC durations exceed phase time")
    check(rpc, "missing RPC evidence")
    validation = None
    if not bootstrap:
        row = _take(queue, "observer", "outcome", event="validation")
        validation = row["outcome"]
        check(row["utc"] <= end["utc"] and validation in ("accepted", "STATE_UNAVAILABLE"),
              "invalid validation")
        if validation == "accepted":
            check(earliest <= 60000, "accepted after aggregate deadline")
    return dict(batches=len(rpc), operations=operations, rpc_elapsed_ms=elapsed,
                over_budget_batches=over_budget, validation=validation, rpc=rpc), earliest


def _path(phase, paths, complete):
    calls = [(r["operation"], r["count"]) for r in phase["rpc"]]
    if complete:
        check(calls in paths and phase["rpc"][-1]["outcome"] == "reply", "incomplete RPC path")
    else:
        check(any(calls == path[:len(calls)] for path in paths), "invalid failed RPC path")


def _openings(queue, rows, summary):
    active = False
    probes, verified = [], []
    for row in rows:
        if row["event"] == "probe":
            if row["ready"] and not active:
                probes.append(row)
            active = row["ready"]
        elif row["event"] == "verified":
            verified.append(row)

    result, bootstrap = [], None
    closed = summary["windows"]
    for i, probe in enumerate(probes):
        number = i+1
        success = i < len(verified)
        end = verified[i] if success else rows[-1]
        failed = not success and summary["failed_opening"] is not None
        initial = 0
        if not i:
            bootstrap, initial = _phase(queue, number, probe, end, bootstrap=True)
            continued = queue and queue[0].get("event") == "read_start"
            _path(bootstrap, [[LOOKUP, LOOKUP]], continued or not failed)

        read = None
        if success or (queue and queue[0].get("event") == "read_start"):
            check(success or failed, "read without verification or rejection")
            read, minimum = _phase(queue, number, probe, end)
            check(read["validation"] == ("accepted" if success else "STATE_UNAVAILABLE"),
                  "validation does not match trace")
            if success:
                repeated = i and end["block"] == verified[i-1]["block"]
                paths = [REPEAT if repeated else ADVANCE]
            else:
                paths = [ADVANCE, REPEAT] if i else [ADVANCE]
            _path(read, paths, success)
        else:
            check(not failed or not i, "missing failed read")

        if success:
            # TimedLoopback rounds each batch to the nearest millisecond.
            # The opening and verified timestamps are individually floored.
            check(initial + minimum < 2*(end["elapsed_ms"]-probe["elapsed_ms"]+1),
                  "RPC durations exceed opening")
        result.append(dict(window=number, first_ready_ms=probe["elapsed_ms"],
                           verified_ms=end["elapsed_ms"] if success else None,
                           first_busy_ms=closed[i]["first_busy_ms"] if i < len(closed) else None,
                           read=read))
    return bootstrap, result, verified


def audit(trace: bytes, stages: bytes) -> dict:
    """Return a paired record summary or raise ValueError on inconsistency."""
    rows = _rows(trace, 500)
    summary = cadence.summarize(rows)
    # Six launch records, one bootstrap of three records, up to four
    # deployments of ten records each, cleanup and the terminal hash.
    queue = deque(_rows(stages, 51))
    previous = 0
    for row in queue:
        check(cadence.positive(row.get("utc")) and row["utc"] >= previous, "stage clock")
        previous = row["utc"]
    point = _prefix(queue, rows[0])
    bootstrap, openings, verified = _openings(queue, rows, summary)
    check(_take(queue, "cleanup_checked")["utc"] >= rows[-1]["utc"], "premature cleanup")
    digest = sha256(trace).hexdigest()
    count = len(summary["windows"])
    _take(queue, "series_result", trace_sha256=digest, outcome=summary["outcome"], closed_windows=count)
    check(not queue, "trailing stages")
    return dict(outcome=summary["outcome"], closed_windows=count, verified_windows=len(verified),
                checkpoint=point["root"], slot=point["slot"], epoch=point["epoch"],
                contract_sha256=CONTRACT, binary_sha256=rows[0]["binary"],
                binding=verified[0]["binding"] if verified else None, bootstrap=bootstrap,
                openings=openings, cadence=summary, trace_sha256=digest,
                stages_sha256=sha256(stages).hexdigest())


def report(trace: bytes, stages: bytes) -> dict:
    """Keep raw RPC rows in the stage stream. Report measured spans separately.

    The first probe through verification includes the outer readiness
    exchange, startup binding (once), local work and all adapter operations.
    A gap between ready samples says nothing about unobserved instants.
    """
    result = audit(trace, stages)
    samples = [row for row in _rows(trace, 500) if row["event"] == "probe"]
    gaps = []
    last_ready = first_busy = None
    for row in samples:
        tick = row["elapsed_ms"]
        if row["ready"]:
            if first_busy is not None:
                gaps.append(dict(last_ready_ms=last_ready, first_busy_ms=first_busy,
                                 next_ready_ms=tick, between_ready_ms=tick-last_ready))
                first_busy = None
            last_ready = tick
        elif last_ready is not None and first_busy is None:
            first_busy = tick
    result["sampled_gaps"] = gaps

    def compact(phase):
        if phase is not None:
            last = phase.pop("rpc")[-1]
            phase.update(last_operation=last["operation"], last_outcome=last["outcome"])

    compact(result["bootstrap"])
    for opening in result["openings"]:
        compact(opening["read"])
        start, end = opening["first_ready_ms"], opening["verified_ms"]
        following = next((p["elapsed_ms"] for p in samples if p["elapsed_ms"] > start), None)
        opening["probe_to_verified_ms"] = None if end is None else end-start
        opening["verified_to_next_probe_ms"] = (
            None if end is None or following is None else following-end)
    return result
