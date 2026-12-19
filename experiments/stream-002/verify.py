"""Audit one STREAM-002 lab record without opening any live interface."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_control import verify_control
from check_samples import BATCH, CHUNK, OVERHEAD, check_samples, samples
from layout import assigned, binding, checksum_for
from capture_reader import bounded, document
from topology import check, PAIRS
from verify_mesh import equal


def fields(obj, names):
    check(type(obj) is dict and set(obj) == set(names.split()), "unexpected fields")


def numbers(obj, names, limit=1 << 52):
    for k in names.split():
        check(type(obj[k]) is int and 0 <= obj[k] < limit, f"invalid {k}")


def records(case, source, total, checksum, *, mode=None, compared=0, alt_hash=None, stream7=False):
    check(type(source) is int and source in (1, 2), "source")
    experiment = "STREAM-002" if mode is None else "STREAM-003"
    if stream7:
        check(mode in ("prefix7", "final") and alt_hash is None, "STREAM-007 trial")
        experiment = "STREAM-007"
    if alt_hash is not None:
        check(mode is not None and type(alt_hash) is str and
              re.fullmatch("[0-9a-f]{64}", alt_hash), "missing transit build")
        experiment = "INTEROP-007"
    nodes = set(a for a, _ in assigned(source))
    limits = {"control.json": 1 << 20, "control.pcap": 8_000_000, "run.json": 65536,
              **{f"node-{n}.json": 262144 for n in nodes}}
    report = document(bounded(case/"report.json", 65536))
    fields(report, "schema source total all_carrier no_ip links_removed files links "
                   "elapsed_us user_us system_us peak_child_kib")
    numbers(report, "elapsed_us user_us system_us peak_child_kib source total")
    check(report["schema"] == experiment+"/supervisor/1" and report["source"] == source and
          report["total"] == total and report["elapsed_us"] < 220_000_000 and
          all(report[k] is True for k in ("all_carrier", "no_ip", "links_removed")), "supervision")
    files = {name: bounded(case/name, cap) for name, cap in limits.items()}
    equal(report["files"], {p: sha256(v).hexdigest() for p, v in files.items()}, "file hashes")
    run = document(files["run.json"])
    numbers(run, "done_us killed_us")
    role = {} if mode is None else dict(python=2, go=1, mode=mode)
    if alt_hash is not None:
        role.update(transit=[4, 27], library=alt_hash)
    equal(run, dict(schema=experiment+"/run/1", source=source, total=total, complete=True, **role,
                    reopened=checksum.hex(), size=total, done_us=run["done_us"],
                    killed_us=run["killed_us"], killed=7, signal="SIGKILL"), "completion")
    check(run["killed_us"] < run["done_us"] <= report["elapsed_us"], "run time")
    rows = {n: document(files[f"node-{n}.json"]) for n in nodes}
    for n, r in rows.items():
        changed = alt_hash is not None and n in (4, 27)
        fields(r, "node status start_us end_us bytes duplicates events ports samples "
                  "user_us system_us rss_kib" + (" digest" if n <= 2 else "") +
                  (" transit" if changed else ""))
        if changed:
            fields(r["transit"], "library grants")
            check(r["transit"]["library"] == alt_hash, "wrong relay library")
        numbers(r, "node start_us end_us bytes duplicates user_us system_us rss_kib")
        status = {source: "sent", 3-source: "received", 7: "held"}.get(n, "stopped")
        check(r["node"] == n and r["status"] == status and r["end_us"] <= run["done_us"] and
              r["duplicates"] == (compared if n == 3-source else 0) and
              r["bytes"] == (total if n <= 2 else 0) and
              (n > 2 or r["digest"] == checksum.hex()), "worker result")
        keys = {source: "attempt offset retry recovered", 7: "hold held"}.get(n, "")
        if mode is not None and n == 3-source:
            keys = "switch_us frontier first"
        fields(r["events"], keys)
        numbers(r["events"], keys)
    return report, run, rows


def timing(rows, lanes, control, run, cut):
    source = run["source"]
    src, killed = rows[source], run["killed_us"]
    event, halt = src["events"], rows[7]["events"]
    start, retry, recovered = (event[k] for k in ("attempt", "retry", "recovered"))
    check(event["offset"] == cut and src["start_us"] <= start <= halt["hold"] <=
          halt["held"] <= rows[7]["end_us"] <= killed <= retry <= recovered <= src["end_us"]
          and retry-start >= 1_000_000 and recovered-start < 2_000_000, "fault timing")
    ready, deadlines = check_grants(control, rows, killed)
    return primary_trace(rows, lanes, source, event, halt, cut, ready, deadlines)


def check_grants(control, rows, killed):
    grants = control["renewals"]
    deadlines = {}
    ready = {}
    for j, g in enumerate(grants):
        lane, begin, end = g["index"], g["start_us"], g["end_us"]
        expected = 0 if begin < killed and (not j or grants[j-1]["index"] == 1) else 1
        check(lane == expected and end-begin < 500_000 and begin+4_500_000 <= 190_000_000,
              "renewal schedule")
        if j and grants[j-1]["index"] == 1:
            check(begin >= grants[j-1]["end_us"]+1_500_000, "early renewal")
        if lane in deadlines:
            check(end < deadlines[lane], "grant gap")
        ready.setdefault(lane, end)
        deadlines[lane] = begin+4_500_000
    check(set(deadlines) == {0, 1} and grants[-1]["index"] == 1 and
          killed < deadlines[0] and max(rows[n]["end_us"] for n in (1, 2)) < deadlines[1],
          "missing or expired grant")
    return ready, deadlines


def primary_trace(rows, lanes, source, event, halt, cut, ready, deadlines):
    start, retry, recovered = (event[k] for k in ("attempt", "retry", "recovered"))
    by_context = {lane["context"]: i for i, lane in enumerate(lanes)}
    hashes = {p: sha256() for p in assigned(source)}
    for n, r in rows.items():
        check(all(r["start_us"] >= ready[i] for i, l in enumerate(lanes) if n in l["nodes"]),
              "worker before grant")
        for at, raw in samples(r, n):
            i = by_context[raw[22:54]]
            check(ready[i] <= at < deadlines[i], "sample outside grants")
            first = int.from_bytes(raw[54:62], "big")
            if i == 0 and first == cut:
                check(start <= at <= halt["held"], "failed batch timing")
                if n == 7:
                    offset = int.from_bytes(raw[62:70], "big")
                    check((at <= halt["hold"] if offset == cut else at >= halt["hold"]), "hold time")
            if i == 0 and first < cut:
                check(at <= start, "late primary traffic")
            if i == 1:
                check((retry <= at <= recovered if first == cut else at >= recovered),
                      "backup timing")
            hashes[raw[11], n].update(len(raw).to_bytes(2, "big")+raw)
    return hashes


def accounting(rows, lanes, control, report, cut, total, hashes):
    # Derive the counts from the transfer schedule before reading any port totals.
    planned = {}
    for i, lane in enumerate(lanes):
        path = lane["nodes"]
        for hop, (a, b) in enumerate(zip(path, path[1:])):
            payload = total-cut if i else cut + BATCH*(hop < path.index(7))
            chunks = (payload+CHUNK-1)//CHUNK
            receipts = (total-cut+BATCH-1)//BATCH if i else cut//BATCH
            planned[a, b] = chunks, payload+chunks*OVERHEAD
            planned[b, a] = receipts, receipts*OVERHEAD + i*32

    ports = {}
    for n, row in rows.items():
        check(type(row["ports"]) is list and len(row["ports"]) == 2, "port count")
        for p in row["ports"]:
            fields(p, "peer tx rx tx_bytes rx_bytes tx_sha256 rx_sha256")
            numbers(p, "peer tx rx tx_bytes rx_bytes")
            key = n, p["peer"]
            check(key not in ports and key in planned, "unexpected port")
            ports[key] = p

    frames, octets = Counter(), Counter()
    for (a, b), (count, size) in planned.items():
        tx, rx = ports[a, b], ports[b, a]
        digest = tx["tx_sha256"]
        check(count == tx["tx"] == rx["rx"] and size == tx["tx_bytes"] == rx["rx_bytes"] and
              type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest) and
              digest != "0"*64 and digest == rx["rx_sha256"], "directed link")
        if total == 40961:
            check(hashes[a, b].hexdigest() == digest, "full small trace digest")
        frames[a, b], octets[a, b] = count, size
    bulk = sum(frames.values()), sum(octets.values())
    for a, b, size in control["frames"]:
        frames[a, b] += 1
        octets[a, b] += size
    links = {f"r{a}p{b}": [frames[a, b], octets[a, b], frames[b, a], octets[b, a], 0, 0]
             for a, b in PAIRS}
    equal(report["links"], links, "kernel counters")
    return bulk


def verify(case: Path, source: int, total: int) -> dict:
    check(type(total) is int, "length")
    checksum = checksum_for(total)
    report, run, rows = records(case, source, total, checksum)
    control, lanes = verify_control(case, source, total, checksum)
    count = check_samples(rows, lanes, total, checksum, lambda i, a, b: binding(lanes, i, a, b))
    cut = total//(2*BATCH)*BATCH
    hashes = timing(rows, lanes, control, run, cut)
    frames, octets = accounting(rows, lanes, control, report, cut, total, hashes)
    check(total != 40961 or count == frames, "incomplete small trace")
    src = rows[source]
    event = src["events"]
    duration = src["end_us"]-src["start_us"]
    return dict(source=source, total=total, transfer_us=duration, useful_mbps=round(8*total/duration, 3),
                receipt_us=event["recovered"]-event["attempt"], timeout_us=event["retry"]-event["attempt"],
                samples=count, bulk_frames=frames, bulk_octets=octets, control_frames=len(control["frames"]),
                renewals=len(control["renewals"]), elapsed_us=report["elapsed_us"],
                child_cpu_us=report["user_us"]+report["system_us"], peak_child_kib=report["peak_child_kib"])


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: verify.py CASE SOURCE TOTAL")
    print(json.dumps(verify(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])), sort_keys=True))
