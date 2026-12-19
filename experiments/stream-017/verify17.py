"""Reconstruct the aged registry, signed route refreshes, file and local decisions."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import registry17 as registry
import sites
import verify14
import check_bulk17
import check_workers17
from bcp.wire import decode_ethernet
from capture_reader import bounded, document
from topology import NOW, PROFILE, check

REFRESH = (1_500_000, 3_000_000, 4_500_000, 6_000_000, 7_500_000)
FIELDS = {"mode", "source", "sha256", "hard_until", "base", "withheld", "events", "exits",
          "grants", "boundary", "held", "lost", "file_sha256"}


def same(actual, expected, label):
    # Reject integer/Boolean substitutions and noncanonical numeric types.
    check(json.dumps(actual, sort_keys=True, allow_nan=False)
          == json.dumps(expected, sort_keys=True, allow_nan=False), label)


def control(case, source, mode, payload, seen):
    policy = sites.Replay(source, "final")
    policy.view = view = registry.state(source, mode)
    d, wires, taps = sites.read_control(case, source, schema=sites.SCHEMA, view=view)
    verify14.control_clock(dict(d, renewals=[]), dict(renewed=None))
    origin = taps[319]
    check(origin == 2_040_320 and d["anchor_us"] == NOW*1_000_000 and d["observed_us"] == taps
          and d["wall_us"] == [d["anchor_us"]+at for at in taps], "simulated control clocks")
    same(d["renewals"], [dict(index=1, start_us=origin+t, end_us=origin+t+14)
                         for t in REFRESH], "signed renewal intervals")
    check(taps[320:] == [origin+t+i for t in REFRESH for i in range(1, 15)], "renewal taps")
    check(all(sites.surviving(a, b) for a, b, _ in d["frames"][320:]), "alternate only")
    with ExitStack() as stack:
        lanes = sites.replay(d, wires, taps, sites.TOTAL, sha256(payload).digest(), stack,
                             ixo3=sites.opening, pairing=policy)
    paths, ends = sites.material(lanes)
    fresh = [decode_ethernet(wires[i], PROFILE)[2].fields["session"] for i in range(2, 156, 3)]
    for path, end in zip(paths, ends, strict=True):
        fresh.extend([path["context"], end["data"], end["ack"]])
    check(len(set(fresh)) == 58 and seen.isdisjoint(fresh), "reused session, context or key")
    seen.update(fresh)
    early = min(view.packet.checkpoint.timestamp, view.latest.checkpoint.timestamp)
    hard = min(190_000_000, (early+1801-NOW)*1_000_000-origin)
    check(hard == (9_959_680 if mode == "younger" else 8_959_680), "header age")
    return view, paths, ends, hard


def decisions(row, hard, bulk):
    mode = row["mode"]
    over = mode == "over"
    grants = [[start, start+14, min(start+4_000_000, hard), [True]*8] for start in REFRESH[:4]]
    grants.append([7_500_000, 7_500_014, hard+1 if over else None, [False]*8 if over else []])
    same(row["grants"], grants, "grant decisions")
    same(row["boundary"], [[hard-1, ["current"]*2, [not over]*6],
                            [hard, ["STATE_STALE"]*2, [False]*6]], "exclusive deadline")
    candidate = bulk["pending"]
    held = None if candidate is None else [hard+int(mode == "after"), candidate, False]
    same(row["held"], held, "release after a relay hold")
    confirmed = mode in ("before", "younger")
    completed = mode in ("before", "ack", "accept", "younger")
    same(row["exits"], dict(tx=int(not confirmed), rx=int(not completed)), "worker outcomes")
    return confirmed, completed


def read(root, source, mode, *, seen=None):
    root = Path(root)
    check(type(source) is int and (source, mode) in registry.CASES and not root.is_symlink(), "case")
    case = root/f"{source}-{mode}"
    verify14.directory(case, verify14.CONTENTS)
    payload = verify14.public_file(root, source)
    digest = sha256(payload).hexdigest()
    try:
        row = document(bounded(case/"trial.json", 64*1024))
        check(row.keys() == FIELDS and type(row["source"]) is int and row["source"] == source
              and row["mode"] == mode and row["sha256"] == digest == row["file_sha256"], "trial fields")
        view, paths, ends, hard = control(case, source, mode, payload, set() if seen is None else seen)
        same(row["hard_until"], hard, "worker limit")
        contexts = tuple(p["context"] for p in paths)
        registry.authenticate(row["base"], view, source, contexts)
        if mode == "younger":
            check(row["withheld"] is None, "control withdrawal")
        else:
            update = registry.withdrawal(view, source)
            update.check(PROFILE, view.packet.checkpoint, NOW+5)
            registry.authenticate(row["withheld"], update, source, contexts)
        raw = bounded(case/"bulk.pcap", 400_000)
        bulk = check_bulk17.verify(mode, raw, paths, ends, payload, row["lost"])
        events = check_workers17.expected(mode, source, paths, ends, payload, bulk, row["lost"])
        same(row["events"], events, "worker commands or replies")
        confirmed, completed = decisions(row, hard, bulk)
    except RecursionError as exc:
        raise ValueError("JSON nesting") from exc
    return dict(source=source, mode=mode, sha256=digest, hard_until_us=hard,
                withheld=row["withheld"] is not None, control_frames=390, refreshes=len(REFRESH),
                extensions=sum(g[3] == [True]*8 for g in row["grants"]),
                refused_grants=sum(g[3].count(False) for g in row["grants"]),
                file_bytes=len(payload), compared_bytes=bulk["compared_bytes"],
                edges=bulk["edges"], octets=bulk["octets"], worker_events=len(events),
                held=bulk["pending"] is not None, confirmed=confirmed, receiver_done=completed)


def verify(root):
    root = Path(root)
    verify14.directory(root, {"input-1", "input-2"} | {f"{s}-{m}" for s, m in registry.CASES})
    seen = set()
    rows = [read(root, s, m, seen=seen) for s, m in registry.CASES]
    check(len({r["sha256"] for r in rows}) == 2, "indistinguishable inputs")
    return rows


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        sys.exit("usage: verify17.py ABSOLUTE_SERIES_DIRECTORY")
    print(json.dumps(verify(sys.argv[1]), sort_keys=True, indent=2))
