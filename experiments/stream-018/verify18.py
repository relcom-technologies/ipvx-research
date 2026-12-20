"""Audit mixed local release decisions from the public files and wire captures."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import local18
import registry17
import verify17
import verify14
import check_bulk17
import check_workers17
import audit_native18
from capture_reader import bounded, document
from topology import check, NOW, PROFILE
from verify17 import same


FIELDS = {"source", "mode", "sha256", "hard_until", "base", "withheld", "events", "exits",
          "grants", "lost", "file_sha256", "logs", "reads"}
# STREAM-017 capture shapes. A refused endpoint queue here withholds
# the whole frame from its file worker, so finish replaces late input.
SHAPES = {"steady": "before", "last": "before", "read-ack": "ack", "notice-ack": "ack",
          "read-rx": "receive", "read-tx": "accept"}
RESULT = {0: "OK", 3: "TIME_UNTRUSTED", 4: "STATE_UNAVAILABLE", 5: "POLICY_DENIED", 6: "STATE_STALE"}


def file_events(shape, source, paths, ends, payload, bulk, lost, hard):
    result = check_workers17.expected(shape, source, paths, ends, payload, bulk, lost)
    if shape in ("receive", "accept"):
        refused = "rx" if shape == "receive" else "tx"
        pair = result[-2:]
        check(pair[0][:3] == [refused, hard, "data" if refused == "rx" else "ack"]
              and pair[1][2] == "finish", "base terminal schedule")
        stop = [refused, hard, "finish", check_workers17.fingerprint(dict(op="finish", now=hard)),
                check_workers17.fingerprint(dict(error="STOP"))]
        result[-2:] = [pair[1], stop] if refused == "rx" else [stop, pair[1]]
    return result


def read(root, source, mode, *, seen=None):
    root = Path(root)
    check(type(source) is int and (source, mode) in local18.CASES and not root.is_symlink(), "case")
    case = root/f"{source}-{mode}"
    verify14.directory(case, verify14.CONTENTS)
    payload = verify14.public_file(root, source)
    digest = sha256(payload).hexdigest()
    try:
        row = document(bounded(case/"trial.json", 128*1024))
        check(row.keys() == FIELDS and row["mode"] == mode and type(row["source"]) is int
              and row["source"] == source and row["sha256"] == digest == row["file_sha256"],
              "trial fields")
        view, paths, ends, hard = verify17.control(case, source, "before", payload,
                                                   set() if seen is None else seen)
        same(row["hard_until"], hard, "initial ceiling")
        contexts = tuple(p["context"] for p in paths)
        registry17.authenticate(row["base"], view, source, contexts)
        update = registry17.withdrawal(view, source)
        update.check(PROFILE, view.packet.checkpoint, NOW+5)
        registry17.authenticate(row["withheld"], update, source, contexts)
        grants = [[t, t+14, min(t+4_000_000, hard), [True]*8] for t in verify17.REFRESH[:4]]
        same(row["grants"], grants+[[7_500_000, 7_500_014, None, []]], "grant times")
        raw = bounded(case/"bulk.pcap", 400_000)
        shape = SHAPES.get(mode, "data")
        bulk = check_bulk17.verify(shape, raw, paths, ends, payload, row["lost"])
        transcript = audit_native18.verify(source, mode, paths, bulk, raw, row["logs"])
        code = transcript["refusal"]
        target = audit_native18.CASES[mode][1]
        reads = [[i, 0, "OK"] for i in range(8)] + [[target, 8_600_000, RESULT[code]]]
        same(row["reads"], reads, "local reader outcome")
        events = file_events(shape, source, paths, ends, payload, bulk, row["lost"], hard)
        same(row["events"], events, "worker transcript")
        same(row["exits"], dict(tx=int(shape != "before"), rx=int(shape in ("receive", "data"))),
             "file worker outcomes")
    except RecursionError as exc:
        raise ValueError("JSON nesting") from exc
    return dict(source=source, mode=mode, target=target, read=RESULT[code], confirmed=code == 0,
                receiver_done=row["exits"]["rx"] == 0, sha256=digest, file_bytes=len(payload),
                worker_events=len(events), control_frames=390, edges=bulk["edges"],
                octets=bulk["octets"], compared_bytes=bulk["compared_bytes"], **transcript)


def verify(root):
    root = Path(root)
    verify14.directory(root, {"input-1", "input-2"} | {f"{s}-{m}" for s, m in local18.CASES})
    seen = set()
    rows = [read(root, s, m, seen=seen) for s, m in local18.CASES]
    check(len({r["sha256"] for r in rows}) == 2, "indistinguishable inputs")
    return rows


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        sys.exit("usage: verify18.py ABSOLUTE_SERIES_DIRECTORY")
    print(json.dumps(verify(sys.argv[1]), sort_keys=True, indent=2))
