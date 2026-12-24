"""Verify one scheduled policy change from the saved evidence, entirely offline."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-002")]
from schedule import BATCH, CASES, NODES, TOTAL, steps, expected, name
from policy import Gate, issue, rights, PUBLIC
from verify import fields, numbers
from check_control import verify_control
from check_wire import verify_wire
from layout import checksum_for
from topology import check, state
from capture_reader import bounded, document
from verify_mesh import equal


def envelope(case, source, profile):
    limits = {"control.json": 1 << 20, "control.pcap": 8_000_000, "run.json": 65536,
              **{f"node-{n}.json": 262144 for n in NODES}}
    report = document(bounded(case/"report.json", 65536))
    fields(report, "schema source total all_carrier no_ip links_removed files links "
                   "elapsed_us user_us system_us peak_child_kib")
    numbers(report, "elapsed_us user_us system_us peak_child_kib source total")
    check(report["schema"] == profile+"/supervisor/1" and report["source"] == source and
          report["total"] == TOTAL and report["elapsed_us"] < 75_000_000 and
          all(report[k] is True for k in ("all_carrier", "no_ip", "links_removed")), "supervision")
    files = {p: bounded(case/p, cap) for p, cap in limits.items()}
    equal(report["files"], {p: sha256(v).hexdigest() for p, v in files.items()}, "file hashes")
    rows = {n: document(files[f"node-{n}.json"]) for n in NODES}
    return report, document(files["run.json"]), rows


def records(case, source, active, hold, mode, *, file_bytes=None):
    profile = "STREAM-004" if file_bytes is None else "STREAM-010"
    report, run, rows = envelope(case, source, profile)
    extra = "" if file_bytes is None else " renewal_us decided_us new_deadline"
    fields(run, "schema source active hold mode initial deadline calls issued_us ready_us "
                "revision size reopened complete done_us"+extra)
    numbers(run, "source active deadline issued_us ready_us size done_us"+extra)
    check(run["schema"] == profile+"/run/1" and run["complete"] is True and
          (run["source"], run["active"], run["hold"], run["mode"]) == (source, active, hold, mode)
          and run["done_us"] <= report["elapsed_us"], "trial identity")
    size = TOTAL if mode == "keep" else (2 if hold == "data" else 3)*BATCH
    obj = bytes(i % 251 for i in range(TOTAL)) if file_bytes is None else file_bytes
    check(run["size"] == size and run["reopened"] == sha256(obj[:size]).hexdigest(),
          "reopened object")
    digest = sha256(obj).hexdigest()
    for n, r in rows.items():
        full = mode == "keep" and n <= 2
        fields(r, "node status start_us end_us bytes duplicates events ports samples "
                  "user_us system_us rss_kib" + (" digest" if full else ""))
        numbers(r, "node start_us end_us bytes duplicates user_us system_us rss_kib")
        check(r["node"] == n and r["status"] == ("complete" if mode == "keep" else "revoked")
              and not r["duplicates"] and (not full or r["digest"] == digest),
              "worker outcome")
        keys = "observed refused" if n == (7, 27)[active] and mode != "keep" else "observed"
        fields(r["events"], keys)
        numbers(r["events"], keys)
    return report, run, rows


def admission(source, mode, control, lanes, run):
    grants = control["renewals"]
    check([g["index"] for g in grants] == [0, 1], "grant schedule")
    deadline = min(g["start_us"] for g in grants)+4_500_000
    last = max(g["end_us"] for g in grants)
    check(last < deadline-4_000_000 and deadline == run["deadline"], "grant time")
    base = state().packet.checkpoint.encode()
    pair = tuple(lane["context"] for lane in lanes)
    initial, revision = (issue(source, pair, label) for label in ("base", mode))
    check(run["initial"] == initial.hex() and run["revision"] == revision.hex(), "signed projection")
    check(all(rights(source, "base")) and rights(source, mode) == (mode != "data", mode != "ack")*2,
          "path admission")
    gates = {n: Gate(source, pair, base, PUBLIC) for n in NODES}
    for gate in gates.values():
        check(gate.install(initial) == "base" and gate.allowed, "initial admission")
    return initial, revision, gates, last, deadline


def replay(args, control, lanes, run, rows, *, stream10=None):
    source, active, hold, mode = args
    # STREAM-010 keeps the original deadline as a bound even after regrant.
    original = control if stream10 is None else dict(control, renewals=control["renewals"][:2])
    initial, revision, gates, last, deadline = admission(source, mode, original, lanes, run)
    schedule, response = (steps, expected) if stream10 is None else (stream10.steps, stream10.expected)
    position = {n: 0 for n in NODES}
    origin = run["issued_us"]
    times = {}
    check(type(run["calls"]) is list, "command ledger")
    for (n, step), item in zip(schedule(*args), run["calls"], strict=True):
        check(type(item) is list and len(item) == 5, "command shape")
        equal(item[:2], [n, step], "command order")
        before, reply, after = item[2:]
        fields(reply, "status us revision bytes")
        numbers(reply, "us revision bytes")
        now, op = reply["us"], step["Op"]
        check(type(before) is type(after) is int and last <= before <= now <= after < deadline,
              "command time")
        row, gate = rows[n], gates[n]
        updated = gate.revision == 2
        status = response(step, mode, updated)
        check(reply["status"] == status, "unexpected response")
        if op == "start":
            check(before <= row["start_us"] <= now, "worker start")
        elif op in ("install", "update"):
            if op == "install":
                check(last <= origin <= run["ready_us"] <= before, "issuance order")
            if not updated:
                check(gate.install(revision) == mode and before <= row["events"]["observed"] <= now,
                      "update time")
            else:
                check(n == 3-source and op == "update", "unexpected duplicate")
        elif op in ("stale", "regrant"):
            check(updated and (op != "regrant" or gate.allowed), "grant revision")
        elif op == "probe":
            try:
                gate.install(initial)
            except ValueError:
                pass
            else:
                raise ValueError("accepted old revision")
            check(gate.revision == 2 and gate.allowed == (status == "allowed"), "rollback decision")
            if not gate.allowed:
                times.setdefault("first_denial_us", now-origin)
        elif op == "release" and not gate.allowed:
            refusal = row["events"]["refused"]
            check(before <= refusal <= now and status == "denied", "held refusal")
            times["held_refusal_us"] = refusal-origin
        elif op in ("deliver", "receipt"):
            check(gate.allowed and position[n] == step["First"], "unexpected object progress")
            position[n] = min(position[n]+BATCH, TOTAL)
        elif op == "finish":
            check(before <= row["end_us"] <= now and row["bytes"] == position[n], "worker finish")
        check(reply["bytes"] == position[n] and reply["revision"] == gate.revision, "worker progress")
        if op in ("probe", "release") or (op == "send" and not gate.allowed):
            check(0 <= after-origin <= 500_000, "decision bound")
            times["challenges_us"] = after-origin
        last = after
    check(last <= run["done_us"] and position[3-source] == run["size"] and
          position[source] == (TOTAL if mode == "keep" else 2*BATCH), "completion")
    observed = [r["events"]["observed"]-origin for r in rows.values()]
    times.update(first_observed_us=min(observed), all_observed_us=max(observed),
                 issuance_us=run["ready_us"]-origin, remaining_us=deadline-last)
    return revision, times


def audit(case, source, active, hold, mode):
    args = source, active, hold, mode
    check(type(source) is type(active) is int and args in CASES, "trial selection")
    report, run, rows = records(case, *args)
    control, lanes = verify_control(case, source, TOTAL, checksum_for(TOTAL))
    revision, times = replay(args, control, lanes, run, rows)
    received = verify_wire(source, lanes, control, rows, run["calls"], revision, report)
    check(len(received) == run["size"] and sha256(received).hexdigest() == run["reopened"],
          "wire and file disagree")
    return dict(case=name(*args), confirmed=rows[source]["bytes"], received=len(received),
                frames=sum(len(r["samples"]) for r in rows.values()), **times)


if __name__ == "__main__":
    check(len(sys.argv) == 6, "usage: audit.py CASE_DIR SOURCE ACTIVE HOLD MODE")
    print(json.dumps(audit(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), *sys.argv[4:]),
                     sort_keys=True))
