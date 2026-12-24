"""Audit an observe.py trace offline. This checks a measurement record, not chain proofs."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
REG = HERE.parent / "bcp02-reg-001-lc"
PIN = json.loads((REG / "result.json").read_bytes())
BEHIND = json.loads((REG / "protocol.json").read_bytes())["helios"]["bootstrap_blocks_behind_head"]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def fields(row, *names):
    check(type(row) is dict and set(row) == {"event", "utc", *names}, "unexpected event fields")
    check(type(row["utc"]) is int and row["utc"] > 0, "invalid UTC time")


def word(value):
    return type(value) is str and re.fullmatch("0x[0-9a-f]{64}", value) and int(value, 16) != 0


def positive(*values):
    return all(type(i) is int and i > 0 for i in values)


def unique(pairs):
    check(len(dict(pairs)) == len(pairs), "duplicate key")
    return dict(pairs)


def summarize(rows):
    check(2 <= len(rows) <= 500, "record count")
    start, *samples, end = rows
    fields(start, "checkpoint", "binary", "mode", "transactions")
    check(start["event"] == "start" and start["mode"] == "read-only-preflight"
          and type(start["transactions"]) is int and start["transactions"] == 0
          and word(start["checkpoint"]) and start["checkpoint"] != PIN["checkpoint"]
          and start["binary"] == PIN["helios_binary_sha256"], "unexpected startup")
    check(type(end) is dict, "terminal event type")
    stopped = end.get("event") == "stopped"
    cutoff = end.get("event") == "cutoff"
    if stopped:
        fields(end, "reason")
        check(end["reason"] == "STATE_UNAVAILABLE", "unclassified failure")
    elif cutoff:
        fields(end, "closed_windows")
        check(type(end["closed_windows"]) is int and 0 <= end["closed_windows"] < 4,
              "cutoff count")
    else:
        fields(end, "verified_windows")
        check(end["event"] == "end" and end["verified_windows"] == 4
              and type(end["verified_windows"]) is int, "incomplete run")
    elapsed = -1
    utc = start["utc"]
    previous_tick = previous_read = None
    opened = pending = failed_probe = None
    windows, periods, gaps, margins, deltas = [], [], [], [], []
    probes = startups = 0
    for row in samples:
        check(failed_probe is None, "sample after failed probe")
        check(isinstance(row, dict) and "event" in row, "event type")
        kind = row["event"]
        if kind == "verified":
            fields(row, "elapsed_ms", "window", "block", "block_hash", "state_root", "header_time",
                   "age", "profile", "binding", "bootstrap_block")
        elif kind == "probe":
            fields(row, "elapsed_ms", "ready")
        elif kind == "probe_failed":
            fields(row, "elapsed_ms", "cause")
        else:
            check(kind == "starting", "unexpected event")
            fields(row, "elapsed_ms")
        t = row["elapsed_ms"]
        check(type(t) is int and elapsed <= t <= 2130000 and t >= 0 and utc <= row["utc"]
              and abs(t - 1000*(row["utc"] - start["utc"])) <= 5000, "clock mismatch")
        elapsed, utc = t, row["utc"]
        if kind == "verified":
            check(pending is not None and row["window"] == len(windows)+1
                  and positive(row["block"], row["header_time"], row["bootstrap_block"], row["window"])
                  and all(word(row[n]) for n in ("block_hash", "state_root", "binding"))
                  and row["profile"] == PIN["profile"], "unexpected verification")
            check(type(row["age"]) is int and -5 <= row["age"] == utc-row["header_time"] <= 1800,
                  "bad header age")
            if previous_read is None:
                check(row["block"] >= row["bootstrap_block"] + BEHIND, "bootstrap distance")
            else:
                last = previous_read
                check(row["binding"] == last["binding"] and row["bootstrap_block"] == last["bootstrap_block"],
                      "changed binding")
                equal = all(row[k] == last[k] for k in ("block", "block_hash", "state_root", "header_time"))
                check(equal or (row["block"] > last["block"] and row["header_time"] > last["header_time"]
                                and row["block_hash"] != last["block_hash"]), "header conflict")
                periods.append(pending - windows[-1]["first_ready_ms"])
                deltas.append(row["header_time"] - last["header_time"])
                margins.append(1800 - (utc - last["header_time"]))
            previous_read = row
            opened = dict(first_ready_ms=pending, verified_ms=t, block=row["block"], age_s=row["age"])
            pending = None
            continue
        # A verification already in flight can finish after the observation
        # budget. A new probe cannot establish closure outside that budget.
        check(pending is None and len(windows) < 4 and t < 2100000, "missing, late or extra sample")
        if previous_tick is not None:
            gaps.append(t-previous_tick)
            check(t - previous_tick >= 4999, "probe interval")
        else:
            check(t < 1000, "missing initial probe")
        previous_tick = t
        if kind == "starting":
            check(probes == 0 and t < 120000, "startup after contact")
            startups += 1
            continue
        if kind == "probe_failed":
            check(stopped and row["cause"] in ("rpc", "invalid_status"),
                  "probe failure must terminate the series")
            check(row["cause"] != "rpc" or probes > 0 or t >= 120000, "early startup failure")
            failed_probe = dict(elapsed_ms=t, cause=row["cause"], stopped_utc=end["utc"])
            continue
        probes += 1
        check(type(row["ready"]) is bool, "probe type")
        if row["ready"] and opened is None:
            pending = t
        if opened is not None and not row["ready"]:
            opened.update(first_busy_ms=t, sampled_duration_ms=t-opened["first_ready_ms"])
            windows.append(opened)
            opened = None

    # A rejected opening has no verified block, duration or closing probe.
    # Keep it separate from successes. A truncated file is never a failure report.
    failed = None
    if stopped:
        # A ready probe is timestamped before its 3 s exchange. The first
        # opening also spends up to 2 x 3 s on bootstrap before the shared
        # 30 s adapter clock. Retain the existing whole-second UTC margin.
        limit = 31
        if pending is not None:
            limit += 3 if previous_read is not None else 9
        # Even a late read must start before 2100 s. Keep the same absolute
        # horizon as cutoff (2100 + 30 s in flight + 5 s clock tolerance).
        check(0 <= end["utc"]-utc <= limit and end["utc"]-start["utc"] <= 2135, "stop time")
        if failed_probe is None:
            check(pending is not None, "missing failed opening")
            if windows:
                periods.append(pending - windows[-1]["first_ready_ms"])
            failed = dict(first_ready_ms=pending, reason=end["reason"], stopped_utc=end["utc"])
    elif cutoff:
        # A cutoff is an explicit, incomplete 35-minute observation.
        # Never infer one from a missing terminal record.
        check(len(windows) == end["closed_windows"]
              and 2095 <= end["utc"]-start["utc"] <= 2135
              and 0 <= end["utc"]-utc <= 31, "incomplete cutoff")
    else:
        check(len(windows) == 4 and utc <= end["utc"] <= utc+5, "incomplete windows")
    outcome = "STOPPED" if stopped else "CUTOFF" if cutoff else "COMPLETED"
    summary = dict(outcome=outcome, failed_opening=failed,
                   windows=windows, ready_intervals_ms=periods, header_intervals_s=deltas,
                   previous_header_margin_s=margins, startup_samples=startups, probes=probes,
                   max_probe_interval_ms=max(gaps, default=None),
                   max_read_ms=max((w["verified_ms"]-w["first_ready_ms"] for w in windows), default=None),
                   last_sample_ms=elapsed)
    if cutoff:
        summary["unclosed_window"] = opened
        summary["unverified_opening_ms"] = pending
    if failed_probe is not None:
        summary["failed_probe"] = failed_probe
        summary["unclosed_window"] = opened
    return summary


def audit(path):
    raw = Path(path).read_bytes()
    check(len(raw) < 100000, "trace size")
    rows = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
    return {"trace_sha256": sha256(raw).hexdigest(), **summarize(rows)}


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2))
