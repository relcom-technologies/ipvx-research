"""Audit one STREAM-005 trial offline from the controller, workers and wire."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from sequence import BATCH, CASES, LIMIT, NODES, TOTAL, steps, expected, name
from audit import envelope, admission, fields, numbers, check, equal, checksum_for, verify_control
from wire_check import verify_wire


def records(case, args):
    source, active, hold, mode, loss = args
    report, run, rows = envelope(case, source, "STREAM-005")
    fields(run, "schema source active hold mode loss initial deadline calls issued_us ready_us "
                "revision size reopened complete done_us settled_us")
    numbers(run, "source active deadline issued_us ready_us size done_us settled_us")
    check(run["schema"] == "STREAM-005/run/1" and run["complete"] is True and
          tuple(run[k] for k in ("source", "active", "hold", "mode", "loss")) == args
          and run["done_us"] <= report["elapsed_us"], "trial identity")
    complete = mode == "keep" and loss == "one"
    size = TOTAL if complete else (2 if hold == "data" else 3)*BATCH
    check(run["size"] == size and run["reopened"] == sha256(bytes(i % 251 for i in range(size))).hexdigest(),
          "reopened object")
    for n, r in rows.items():
        full = n <= 2 and complete
        fields(r, "node status start_us end_us bytes duplicates events ports samples "
                  "user_us system_us rss_kib" + (" digest" if full else ""))
        numbers(r, "node start_us end_us bytes duplicates user_us system_us rss_kib")
        check(r["node"] == n and r["status"] == expected(args, n, dict(Op="finish"), True)
              and not r["duplicates"] and (not full or r["digest"] == checksum_for(TOTAL).hex()),
              "worker outcome")
        keys = "observed"
        if n == (7, 27)[active]:
            keys = "queued expired" if loss == "both" else "queued observed "+(
                "released" if complete else "refused")
        fields(r["events"], keys)
        numbers(r["events"], keys)
    return report, run, rows


def replay(args, control, lanes, run, rows):
    source, active, hold, mode, loss = args
    holder = (7, 27)[active]
    events = rows[holder]["events"]
    queued, origin = events["queued"], run["issued_us"]
    initial, revision, gates, last, deadline = admission(source, mode, control, lanes, run)
    position = {n: 0 for n in NODES}
    times = {}
    check(type(run["calls"]) is list, "command ledger")
    for (n, step), item in zip(steps(*args), run["calls"], strict=True):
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
        status = expected(args, n, step, updated)
        check(reply["status"] == status, "unexpected response")
        if op == "start":
            check(before <= row["start_us"] <= now, "worker start")
        elif op == "hold":
            check(n == holder and before <= queued <= now, "queue origin")
        elif op in ("install", "update", "back", "omit"):
            if op == "install":
                check(last <= origin <= run["ready_us"] <= before, "issuance order")
            if not updated:
                check(gate.install(revision) == mode and before <= row["events"]["observed"] <= now,
                      "update time")
            else:
                check(op == "back" and status == "duplicate", "unexpected second notice")
        elif op == "collect":
            settled = run["settled_us"]
            decision = events[status]
            check(n == holder and not updated and last <= settled <= before and
                  origin <= decision <= settled, "autonomous decision")
            if status == "expired":
                check(decision >= queued+LIMIT and gate.revision == 1, "premature expiry")
            else:
                check(gate.install(revision) == mode and gate.allowed == (status == "released")
                      and origin <= events["observed"] <= decision < queued+LIMIT, "late decision")
            times.update(decision=status, queue_us=decision-queued, decision_us=decision-origin,
                         signal_us=settled-origin)
        elif op == "probe":
            try:
                gate.install(initial)
            except ValueError:
                pass
            else:
                raise ValueError("accepted stale revision")
            if status == "expired":
                check(n == holder and not updated and gate.allowed and times["decision"] == "expired",
                      "expiry confused with withdrawal")
            else:
                check(updated and gate.allowed == (status == "allowed"), "rollback decision")
        elif op in ("deliver", "receipt"):
            check(gate.allowed and position[n] == step["First"], "unexpected object progress")
            position[n] = min(position[n]+BATCH, TOTAL)
        elif op == "finish":
            check(before <= row["end_us"] <= now and row["bytes"] == position[n], "worker finish")
        check(reply["bytes"] == position[n] and reply["revision"] == gate.revision, "worker progress")
        if op in ("probe", "collect") or (op == "send" and not gate.allowed):
            check(0 <= after-origin <= 500_000, "decision bound")
            times["challenges_us"] = after-origin
        last = after
    check(last <= run["done_us"] and position[3-source] == run["size"] and
          position[source] == (TOTAL if run["size"] == TOTAL else 2*BATCH), "completion")
    observed = [r["events"]["observed"]-origin for r in rows.values() if "observed" in r["events"]]
    check(len(observed) == (13 if loss == "both" else 14), "installations")
    times.update(installed=len(observed), last_install_us=max(observed),
                 issuance_us=run["ready_us"]-origin, remaining_us=deadline-last)
    return revision, times


def audit(case, source, active, hold, mode, loss):
    args = source, active, hold, mode, loss
    check(type(source) is type(active) is int and args in CASES, "trial selection")
    report, run, rows = records(case, args)
    control, lanes = verify_control(case, source, TOTAL, checksum_for(TOTAL))
    revision, times = replay(args, control, lanes, run, rows)
    received = verify_wire(source, lanes, control, rows, run["calls"], revision, report)
    check(len(received) == run["size"] and sha256(received).hexdigest() == run["reopened"],
          "wire and file disagree")
    return dict(case=name(*args), confirmed=rows[source]["bytes"], received=len(received),
                frames=sum(len(r["samples"]) for r in rows.values()), **times)


if __name__ == "__main__":
    check(len(sys.argv) == 7, "usage: audit5.py CASE_DIR SOURCE ACTIVE HOLD MODE LOSS")
    print(json.dumps(audit(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), *sys.argv[4:]),
                     sort_keys=True))
