"""Reproduce the fixed STREAM-020 checks from local records only."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-006"), str(HERE.parent/"stream-002")]
import opening
from evidence20 import INPUT_LIMIT, LIMITS, NODES, unpack
from trace20 import DIGEST, SHORT, LARGE, trace
from timing20 import timing
from verify import bounded, check, check_grants, document, equal, fields, numbers, verify_control

# Frames and octets per direction from plan.md, plus retained ingress counts.
PLAN = {
    (SHORT, "control"): ((4361, 5547969, 4361), (4361, 5547969, 4361)),
    (SHORT, "prefix7"): ((5157, 6676697, 5157), (5406, 7029779, 5406)),
    (SHORT, "ackgroup"): ((6281, 8106689, 6281), (6249, 8102273, 6249)),
    (LARGE, "control"): ((6152349, 7849024386, 336), (6152349, 7849024386, 336)),
    (LARGE, "prefix7"): ((6153145, 7850153114, 412), (6153394, 7850506196, 421)),
    (LARGE, "ackgroup"): ((6154269, 7851583106, 456), (6154237, 7851578690, 454)),
}


def records(case, source, total, mode, *, limits=LIMITS, experiment="STREAM-020"):
    files = {name: bounded(case/name, cap) for name, cap in limits.items()}
    report = document(files.pop("report.json"))
    fields(report, "schema source total all_carrier no_ip links_removed files links "
                   "elapsed_us user_us system_us peak_child_kib exit_code sockets loopback")
    numbers(report, "source total elapsed_us user_us system_us peak_child_kib exit_code")
    check(report["schema"] == experiment+"/supervisor/1" and report["source"] == source and
          report["total"] == total and report["exit_code"] == 0 and
          0 < report["elapsed_us"] < 220_000_000 and
          all(report[k] is True for k in ("all_carrier", "no_ip", "links_removed")), "supervision")
    equal(report["loopback"], [0]*4, "loopback counters")
    equal(report["files"], {p: sha256(v).hexdigest() for p, v in files.items()}, "file hashes")
    run = document(files["run.json"])
    numbers(run, "done_us" + ("" if mode == "control" else " killed_us"))
    fault = {} if mode == "control" else dict(killed=7, signal="SIGKILL", killed_us=run["killed_us"])
    equal(run, dict(schema=experiment+"/run/1", mode=mode, source=source, total=total,
                    python=2, go=1, complete=True, size=total, reopened=DIGEST[total].hex(),
                    done_us=run["done_us"], **fault), "trial result")
    check(0 < run["done_us"] < min(report["elapsed_us"], 178_000_000), "driver deadline")
    rows = {n: document(files[f"node-{n}.json"]) for n in NODES}
    for n, r in rows.items():
        fields(r, "node status start_us end_us bytes duplicates events ports samples "
                  "user_us system_us rss_kib" + (" digest" if n <= 2 else "") +
                  (" groups" if n == source else ""))
        numbers(r, "node start_us end_us bytes duplicates user_us system_us rss_kib")
        status = {source: "sent", 3-source: "received"}.get(n, "stopped")
        if n == 7 and fault:
            status = "held"
        check(r["node"] == n and r["status"] == status and r["end_us"] <= run["done_us"] and
              r["bytes"] == (total if n <= 2 else 0) and
              (n > 2 or r["digest"] == DIGEST[total].hex()), "worker result")
    return report, run, rows


def socket_stats(rows, sockets):
    expected = {f'r{n}p{p["peer"]}': p["rx"] for n, r in rows.items() for p in r["ports"]}
    check(type(sockets) is dict and len(sockets) == 28 and sockets.keys() == expected.keys(),
          "bulk sockets")
    for name, entry in sockets.items():
        check(type(entry) is list and len(entry) == 3 and all(type(v) is int for v in entry) and
              0 < entry[0] <= 4*1024**2 and entry[1:] == [expected[name], 0], "socket counters")
    return sorted({v[0] for v in sockets.values()})


def permissions(rows, lanes, control, run):
    # Both paths have to remain live through the last endpoint in the control.
    end = max(rows[n]["end_us"] for n in (1, 2))
    stop = run.get("killed_us", end)
    ready, deadlines = check_grants(control, rows, stop)
    contexts = {lane["context"]: i for i, lane in enumerate(lanes)}
    for n, row in rows.items():
        check(all(row["start_us"] >= ready[i] for i, lane in enumerate(lanes)
                  if n in lane["nodes"]), "worker before grant")
        for sample in row["samples"]:
            lane = contexts[b64decode(sample["raw"], validate=True)[22:54]]
            check(ready[lane] <= sample["us"] < deadlines[lane], "inactive route")
    counts = [sum(g["index"] == lane for g in control["renewals"]) for lane in (0, 1)]
    if run["total"] == LARGE:
        check(min(counts) > 1, "missing grant extensions")
    return counts


def audit(case, source, total, mode):
    check(type(source) is int and source in (1, 2) and type(total) is int and
          type(mode) is str and (total, mode) in PLAN, "case")
    report, run, rows = records(case, source, total, mode)
    control, lanes = verify_control(case, source, total, DIGEST[total], ixo3=opening)
    account = trace(rows, lanes, control, report, total, mode)
    check((account["bulk_frames"], account["bulk_octets"], account["samples"]) ==
          PLAN[total, mode][source-1] and account["direct_bytes"] ==
          (total if total == SHORT else 53760), "predeclared traffic")
    elapsed = timing(rows, run, source, total, mode)
    if mode != "control":
        event = rows[source]["events"]
        replay = next(g for g in rows[source]["groups"] if g[:2] == [1, event["offset"]])
        elapsed["retry_complete_us"] = replay[6] - event["attempt"]
        elapsed["stop_to_retry_us"] = event["retry"] - run["killed_us"]
    return dict(source=source, total=total, mode=mode, sha256=run["reopened"],
                attempts=len(rows[source]["groups"]), repeated_bytes=1280*rows[3-source]["duplicates"],
                grants=permissions(rows, lanes, control, run), control_frames=len(control["frames"]),
                rcvbuf=socket_stats(rows, report["sockets"]), elapsed_us=report["elapsed_us"],
                user_us=report["user_us"], system_us=report["system_us"],
                peak_child_kib=report["peak_child_kib"], **elapsed, **account)


def verify(archive, source, total, mode):
    with TemporaryDirectory() as root:
        unpack(archive, Path(root))
        result = audit(Path(root), source, total, mode)
        result["archive_sha256"] = sha256(bounded(archive, INPUT_LIMIT)).hexdigest()
        return result


def matrix(folder):
    results = []
    for total, mode in PLAN:
        for source in (1, 2):
            name = f"{source}-{total}-{mode}.tar.xz"
            results.append(verify(folder/name, source, total, mode))
    return dict(schema="STREAM-020/results/1", trials=results)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        root = Path(sys.argv[1])
        result = matrix(root)
        equal(document(bounded(root/"observed.json", 65536)), result, "recorded results")
    elif len(sys.argv) == 5:
        result = verify(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
    else:
        sys.exit("usage: verify20.py ARCHIVE SOURCE TOTAL MODE | EVIDENCE_DIR")
    print(json.dumps(result, sort_keys=True))
