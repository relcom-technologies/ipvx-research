"""Replay both exits and distinguish tapped arrivals from confirmed reads."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stream-021"))
from verify21 import (FIRST, STEP, bounded, check, document, equal, fields, matrix, numbers,
                      verify)
from unpack21 import extract


def validate_exit(record, run, rows, events):
    if run["mode"] == "control":
        check(record is None and "killed_us" not in run, "unexpected outage")
        return
    names = "leader worker armed_us signal_us leader_us worker_us"
    fields(record, names+" leader_exit worker_exit")
    numbers(record, names)
    check(all(type(record[k]) is int and record[k] == -9 for k in ("leader_exit", "worker_exit")),
          "two SIGKILL exits required")
    launches = {n: e[2] for n, log in events.items() for e in log if e[1] == "launch"}
    check(1 < record["worker"] == launches[7] <= 4_194_304 and
          1 < record["leader"] <= 4_194_304 and record["leader"] not in launches.values(),
          "outage PID binding")
    last = events[7][-1]
    check(last[1:] == ["held"] and
          rows[7]["end_us"] <= last[0] <= record["armed_us"] <= record["signal_us"] <=
          record["leader_us"] <= record["worker_us"] == run["killed_us"] <
          rows[run["source"]]["events"]["attempt"]+1_000_000, "outage chronology")


def outcome(setup, run, rows, events, grants, rounds):
    # Earlier replay checked all local events, exact tap contents, the
    # per-link prefix and both signed directions of each renewal.
    record = setup["outage"]
    validate_exit(record, run, rows, events)
    sent = {e[3]: (n, e[0]) for n, log in events.items() for e in log
            if e[1] == "tx" and e[2] == 7}
    received = {e[3] for e in events[7] if e[1] == "rx"}
    unmatched = [v for k, v in sent.items() if k not in received]
    if record is None:
        check(not unmatched, "control gap")
        return dict(unmatched=0)
    end = run["killed_us"]
    full = [k for k in range(rounds) if FIRST+k*STEP > end]
    check(full, "no complete round after both exits")
    for k in full:
        neighbors = [n for n, t in unmatched if (t-FIRST)//STEP == k]
        check(sorted(neighbors) == [4, 13], "missing observation on either half")
    sender = rows[run["source"]]
    last_primary = max(periods[-1][1] for (_, i), periods in grants.items() if i == 0)
    late = [g for g in sender["groups"] if g[3] >= last_primary]
    check(all(g[0] == 1 and g[6] >= g[3] for g in late), "late alternate")
    return dict(unmatched=len(unmatched), signal_to_wait_us=end-record["signal_us"],
                wait_to_ack_us=sender["events"]["recovered"]-end,
                bytes_after_primary_expiry=sum(g[2]-g[1] for g in late))


if __name__ == "__main__":
    if len(sys.argv) == 2:
        root = Path(sys.argv[1])
        result = matrix(root, outage_check=outcome)
        equal(document(bounded(root/"observed.json", 65536)), result, "recorded results")
    elif len(sys.argv) == 4 and sys.argv[1] == "--unpack":
        extract(Path(sys.argv[2]), Path(sys.argv[3]), experiment="STREAM-022")
        sys.exit(0)
    elif len(sys.argv) == 5:
        result = verify(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4],
                        outage_check=outcome)
    else:
        sys.exit("usage: verify22.py ARCHIVE SOURCE TOTAL MODE | EVIDENCE | --unpack EVIDENCE NEW")
    print(json.dumps(result, sort_keys=True))
