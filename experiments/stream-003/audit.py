"""Audit mixed-language endpoints, the recovery schedule and the retained wire evidence."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from trace import BATCH, CHUNK, PREFIX, check, samples, trace
from verify import check_grants, records, verify_control
from layout import checksum_for

MODES = (*PREFIX, "ack", "final")
SHORT = [(s, 40961, mode) for mode in MODES for s in (1, 2)]
LARGE = [(1, 1_000_000_000, "prefix7"), (2, 1_000_000_000, "final")]


def name(source, total, mode):
    return f"{'ab'[source-1]}-{total}-{mode}"


def timing(rows, lanes, control, run, cut, frontier):
    source, mode = run["source"], run["mode"]
    sender, receiver, middle = rows[source], rows[3-source], rows[7]
    loss = sender["events"]
    halt, switch = middle["events"], receiver["events"]
    sent, retry, ack = (loss[k] for k in ("attempt", "retry", "recovered"))
    killed = run["killed_us"]
    final = mode == "final"
    timeout = 5_000_000 if final else 1_000_000
    max_ack = 7_000_000 if final else 2_000_000
    check(loss["offset"] == switch["first"] == cut and switch["frontier"] == frontier,
          "inconsistent prefix or switch")
    check(sender["start_us"] <= sent <= halt["hold"] <= halt["held"] <= middle["end_us"]
          <= killed <= retry <= switch["switch_us"] <= ack <= sender["end_us"], "event order")
    check(timeout <= retry-sent and ack-sent <= max_ack, "recovery deadline")
    ready, deadlines = check_grants(control, rows, killed)
    check(deadlines[1] > ack, "retry without fresh backup")
    contexts = {lane["context"]: i for i, lane in enumerate(lanes)}
    held, backup, complete = [], [], []
    for n, r in rows.items():
        check(all(r["start_us"] >= ready[i] for i, lane in enumerate(lanes) if n in lane["nodes"]),
              "start before route grant")
        for us, raw in samples(r, n):
            i = contexts[raw[22:54]]
            check(ready[i] <= us < deadlines[i], "inactive grant")
            kind = raw[18]
            first, pos = (int.from_bytes(raw[j:j+8], "big") for j in (54, 62))
            if i == 0 and first == cut:
                # A forwarded prefix can reach the destination after the relay
                # has been reaped. The retransmission must still come later.
                check(sent <= us <= retry, "primary attempt")
                if n == 7 and (kind == 2 or (mode in PREFIX and pos >= frontier)):
                    held.append(us)
            elif i == 0:
                check(first < cut and us <= sent, "late primary traffic")
            elif first == cut:
                check(retry <= us <= ack, "backup attempt")
                if n == 3-source:
                    backup.append(us)
                if n == source:
                    complete.append(us)
            else:
                check(first > cut and us >= ack, "progress before recovery")
    check(len(held) == (8-PREFIX[mode] if mode in PREFIX else 1) and
          held[0] <= halt["hold"] and held[-1] <= halt["held"] and
          all(us >= halt["hold"] for us in held[1:]), "held frames")
    check(len(complete) == 1 and backup[0] <= switch["switch_us"] <= complete[0] and
          (len(backup) == 1 or switch["switch_us"] <= backup[1]), "receiver switch time")
    return dict(wait_us=retry-sent, retry_us=ack-retry, receipt_us=ack-sent,
                primary_expired_at_retry=deadlines[0] <= retry,
                transfer_us=sender["end_us"]-sender["start_us"])


def verify(case, source, total, mode):
    check(mode in MODES and type(total) is int, "trial")
    checksum = checksum_for(total)
    cut = (total-1)//BATCH*BATCH if mode == "final" else total//(2*BATCH)*BATCH
    compared = PREFIX.get(mode, min(8, (total-cut+CHUNK-1)//CHUNK))
    frontier = min(total, cut+compared*CHUNK)
    report, run, rows = records(case, source, total, checksum, mode=mode, compared=compared)
    control, lanes = verify_control(case, source, total, checksum)
    traffic = trace(rows, lanes, control, report, total, mode)
    clocks = timing(rows, lanes, control, run, cut, frontier)
    return dict(case=name(source, total, mode), source=source, mode=mode, total=total,
                first=cut, frontier=frontier, duplicates=compared, compared_bytes=frontier-cut,
                control_frames=len(control["frames"]), grants=len(control["renewals"]),
                elapsed_us=report["elapsed_us"], **clocks, **traffic)


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("usage: audit.py CASE SOURCE TOTAL MODE")
    print(json.dumps(verify(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]),
                     sort_keys=True))
