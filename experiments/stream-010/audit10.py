"""Verify an IXO3 transfer across a signed change of both routes' permissions."""
from hashlib import sha256, shake_256
from importlib import import_module
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent/"stream-007"), str(HERE.parent/"stream-006")]
from objects import SEED, checksum_for
import opening

# INTEROP-005 and STREAM-003 also have modules named matrix and audit.
matrix = import_module("stream-010.matrix")
withdrawal = import_module("stream-004.audit")
BATCH, CASES, TOTAL, name = matrix.BATCH, matrix.CASES, matrix.TOTAL, matrix.name
from check_control import verify_control
from check_wire import verify_wire
from topology import check


def object_bytes():
    data = b"".join(shake_256(SEED+first.to_bytes(4, "big")).digest(min(BATCH, TOTAL-first))
                    for first in range(0, TOTAL, BATCH))
    check(sha256(data).digest() == checksum_for(TOTAL), "STREAM-007 file digest")
    return data


def check_renewals(run, control):
    """Bracket the two controller decisions between verified worker commands."""
    grants = control["renewals"]
    keep = run["mode"] == "keep"
    check([g["index"] for g in grants] == [0, 1] * (2 if keep else 1), "renewal schedule")
    stale = [row for row in run["calls"] if row[1]["Op"] == "stale"][-1]
    following = min(row[2] for row in run["calls"] if row[1]["Op"] in ("regrant", "probe"))
    begin, end = run["renewal_us"], run["decided_us"]
    check(stale[-1] <= begin <= end <= following < run["deadline"] and
          0 <= end-run["issued_us"] <= 500_000, "renewal decision time")
    if keep:
        first, second = grants[2:]
        check(begin <= first["start_us"] <= first["end_us"] <= second["start_us"]
              <= second["end_us"] <= end and second["end_us"]-first["start_us"] < 500_000,
              "renewal outside decision")
        check(run["deadline"] < run["new_deadline"] == first["start_us"]+4_500_000,
              "second grant deadline")
    else:
        check(run["new_deadline"] == 0, "renewed withdrawn permission")
    release = next(row for row in run["calls"] if row[1]["Op"] == "release")
    origin = run["issued_us"]
    return dict(stale_us=stale[3]["us"]-origin, decided_us=end-origin,
                release_us=release[3]["us"]-origin)


def audit(case, source, active, hold, mode):
    args = source, active, hold, mode
    check(type(source) is type(active) is int and args in CASES, "STREAM-010 trial selection")
    data = object_bytes()
    report, run, rows = withdrawal.records(case, *args, file_bytes=data)
    control, lanes = verify_control(case, source, TOTAL, checksum_for(TOTAL),
                                    ixo3=opening, stream10=mode)
    revision, times = withdrawal.replay(args, control, lanes, run, rows, stream10=matrix)
    times.update(check_renewals(run, control))
    received = verify_wire(source, lanes, control, rows, run["calls"], revision, report,
                           file_bytes=data)
    check(len(received) == run["size"] and sha256(received).hexdigest() == run["reopened"],
          "wire and file disagree")
    frames = sum(len(r["samples"]) for r in rows.values())
    octets = sum(p["tx_bytes"] for r in rows.values() for p in r["ports"])
    check((frames, octets) == matrix.wire_totals(source, hold, mode), "predicted traffic")
    return dict(case=name(*args), confirmed=rows[source]["bytes"], received=len(received),
                frames=frames, control_frames=len(control["frames"]), worker_octets=octets, **times)


if __name__ == "__main__":
    check(len(sys.argv) == 6, "usage: audit10.py CASE_DIR SOURCE ACTIVE HOLD MODE")
    print(json.dumps(audit(Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), *sys.argv[4:]),
                     sort_keys=True))
