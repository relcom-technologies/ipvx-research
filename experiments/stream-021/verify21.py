"""Verify the STREAM-021 trial entirely offline, including each local authorization."""
from base64 import b64decode
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-020")]
from logs21 import logs, FIRST, STEP
from replay21 import replay
from waves21 import waves
from verify20 import (DIGEST, INPUT_LIMIT, LARGE, LIMITS, PLAN, SHORT, bounded, check, document,
                      equal, fields, numbers, records, socket_stats, timing, trace, unpack)

FILES = {**LIMITS, **{f"bcp-{n}.json": 512*1024 for n in range(1, 43)}}


def start(case):
    setup = document(bounded(case/"control.json", 65536))
    return barrier(setup, "STREAM-021")


def barrier(setup, experiment):
    extension = " outage" if experiment == "STREAM-022" else ""
    fields(setup, "schema distinct_pids ready_us stop_us frames"+extension)
    numbers(setup, "distinct_pids stop_us frames")
    ready = setup["ready_us"]
    check(setup["schema"] == experiment+"/setup/1" and setup["distinct_pids"] == 42 and
          type(ready) is list and len(ready) == 42 and
          all(type(t) is int and -2_000_000 <= t < 0 for t in ready) and ready == sorted(ready),
          "startup barrier")
    stop = setup["stop_us"]
    check(stop >= FIRST+4*STEP and 1_100_000 <= (stop-FIRST)%STEP < 1_300_000, "stop command")
    return stop, setup["frames"]


def coverage(source, total, mode, lanes, grants, rows):
    # Local grants must overlap. Otherwise a final deadline cannot prove
    # coverage at the intermediate samples or at the last accepted reply.
    contexts = {l["context"]: i for i, l in enumerate(lanes)}
    counts = [0, 0]
    for (n, i), periods in grants.items():
        check(periods and periods[0][0] <= rows[n]["start_us"] < periods[0][1] and
              all(a < c < b < d for (a, b), (c, d) in zip(periods, periods[1:])), "grant gap")
        counts[i] += len(periods)
    for n, row in rows.items():
        for sample in row["samples"]:
            context = b64decode(sample["raw"], validate=True)[22:54]
            periods = grants[n, contexts[context]]
            check(periods[0][0] <= sample["us"] < periods[-1][1], "unauthorized sample")
    sender = rows[source]
    begins, ends = [], []
    for i, lane in enumerate(lanes):
        begins.append(max(grants[n, i][0][0] for n in lane["nodes"]))
        ends.append(min(grants[n, i][-1][1] for n in lane["nodes"]))
    for i, _, _, at, sent, _, last in sender["groups"]:
        check(begins[i] <= at and max(sent, last) < ends[i], "group outside joint grant")
    primary_end = max(periods[-1][1] for (n, i), periods in grants.items() if not i)
    late = sum(g[0] == 1 and g[3] >= primary_end for g in sender["groups"])
    if total == LARGE:
        for i in (0, 1):
            check(all(sum(sender["groups"][0][3] < t < sender["groups"][-1][6]
                          for t, _ in grants[n, i]) >= 2 for n in lanes[i]["nodes"]),
                  "multiple local extensions required")
        if mode != "control":
            check(late > 0, "no alternate after all primary grants expired")
    return counts, late


def audit(case, source, total, mode, *, outage_check=None):
    check(type(source) is int and source in (1, 2) and type(total) is int and
          type(mode) is str and (total, mode) in PLAN, "case")
    outage = outage_check is not None
    experiment = "STREAM-022" if outage else "STREAM-021"
    report, run, rows = records(case, source, total, mode, limits=FILES, experiment=experiment)
    setup = document(bounded(case/"control.json", 65536))
    stop, count = barrier(setup, experiment)
    events, raw, frames = logs(case, source, total, rows, run, stop, outage=outage)
    check(count == len(raw) == len(frames), "control frame count")
    startup = {n: [e for e in log if e[0] < FIRST and e[1] in ("tx", "rx", "choose")]
               for n, log in events.items()}
    with ExitStack() as stack:
        cores, lanes, seq = replay(startup, raw, source, total, DIGEST[total], stack)
        grants = waves(events, raw, cores, lanes, seq, source, rows, run, outage=outage)
    control = dict(source=source, frames=frames)
    account = trace(rows, lanes, control, report, total, mode)
    check((account["bulk_frames"], account["bulk_octets"], account["samples"]) ==
          PLAN[total, mode][source-1] and account["direct_bytes"] ==
          (total if total == SHORT else 53760), "predeclared traffic")
    elapsed = timing(rows, run, source, total, mode)
    local, late = coverage(source, total, mode, lanes, grants, rows)
    rounds = 1+(stop-FIRST)//STEP
    if mode != "control":
        event = rows[source]["events"]
        replayed = next(g for g in rows[source]["groups"] if g[:2] == [1, event["offset"]])
        elapsed["retry_complete_us"] = replayed[6]-event["attempt"]
        elapsed["stop_to_retry_us"] = event["retry"]-run["killed_us"]
        elapsed["post_stop_rounds"] = sum(FIRST+k*STEP > run["killed_us"] for k in range(rounds))
    if outage:
        elapsed.update(outage_check(setup, run, rows, events, grants, rounds))
    return dict(source=source, total=total, mode=mode, sha256=run["reopened"],
                attempts=len(rows[source]["groups"]), repeated_bytes=1280*rows[3-source]["duplicates"],
                local_grants=local, rounds=rounds, groups_after_primary_expiry=late,
                control_frames=count, control_octets=sum(n for a, b, n in frames),
                rcvbuf=socket_stats(rows, report["sockets"]), elapsed_us=report["elapsed_us"],
                user_us=report["user_us"], system_us=report["system_us"],
                peak_child_kib=report["peak_child_kib"], **elapsed, **account)


def verify(archive, source, total, mode, *, outage_check=None):
    with TemporaryDirectory() as root:
        unpack(archive, Path(root), limits=FILES)
        result = audit(Path(root), source, total, mode, outage_check=outage_check)
        result["archive_sha256"] = sha256(bounded(archive, INPUT_LIMIT)).hexdigest()
        return result


def matrix(folder, *, outage_check=None):
    results = []
    for total, mode in PLAN:
        for source in (1, 2):
            name = f"{source}-{total}-{mode}.tar.xz"
            results.append(verify(folder/name, source, total, mode, outage_check=outage_check))
    experiment = "STREAM-021" if outage_check is None else "STREAM-022"
    return dict(schema=experiment+"/results/1", trials=results)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        root = Path(sys.argv[1])
        result = matrix(root)
        equal(document(bounded(root/"observed.json", 65536)), result, "recorded results")
    elif len(sys.argv) == 5:
        result = verify(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
    else:
        sys.exit("usage: verify21.py ARCHIVE SOURCE TOTAL MODE | EVIDENCE_DIR")
    print(json.dumps(result, sort_keys=True))
