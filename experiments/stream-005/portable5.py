"""Build the public STREAM-005 replay inputs for one source and active lane."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from sequence import CASES, NODES, TOTAL, name
from policy import PUBLIC, Gate
from capture_reader import bounded, document
from topology import check, path, state


def trial(source, active, hold, mode, loss):
    case = HERE/"evidence"/name(source, active, hold, mode, loss)
    report = document(bounded(case/"report.json", 65536))
    check(report["schema"] == "STREAM-005/supervisor/1" and report["source"] == source
          and report["total"] == TOTAL, "wrong supervisor record")

    def read(filename, limit):
        raw = bounded(case/filename, limit)
        check(sha256(raw).hexdigest() == report["files"][filename], "changed trial input")
        return raw

    control = document(read("control.json", 1 << 20))
    run = document(read("run.json", 1 << 16))
    check(run["schema"] == "STREAM-005/run/1" and run["complete"] is True and
          (run["source"], run["active"], run["hold"], run["mode"], run["loss"]) ==
          (source, active, hold, mode, loss), "incomplete or misplaced trial")
    workers = {n: document(read(f"node-{n}.json", 1 << 18)) for n in NODES}
    holder = (7, 27)[active]
    installed = {str(n): r["events"]["observed"] for n, r in workers.items()
                 if "observed" in r["events"]}
    check(set(installed) == {str(n) for n in NODES if loss == "one" or n != holder},
          "unexpected observations")
    # Bind both signatures to the same provisioned key, checkpoint and OPENs.
    # The successor appears only inside the recorded ingress frames in the kit.
    pair = tuple(bytes.fromhex(row["context"]) for row in control["opens"])
    gate = Gate(source, pair, state().packet.checkpoint.encode(), PUBLIC)
    gate.install(bytes.fromhex(run["initial"]))
    notices = [b[14:-32] for r in workers.values() for s in r["samples"]
               if (b := b64decode(s["raw"], validate=True))[14:18] == b"IXR4"]
    check(len(notices) == (14 if loss == "one" else 12)
          and set(notices) == {bytes.fromhex(run["revision"])}, "inconsistent notices")
    gate.install(notices[0])
    calls = [[node, {k: cmd[k] for k in ("Op", "Kind", "First", "Lane") if k in cmd},
              before, reply["us"], after] for node, cmd, before, reply, after in run["calls"]]
    return dict(capture=case.name+"/control.pcap", active=active, hold=hold, loss=loss,
                sha256=sha256(read("control.pcap", 8_000_000)).hexdigest(),
                initial=run["initial"], anchor_us=control["anchor_us"],
                observed_us=control["observed_us"], receiver=[b for a, b, size in control["frames"]],
                opens=[{k: row[k] for k in ("index", "picked_us", "return_us")}
                       for row in control["opens"]],
                renewals=[{k: row[k] for k in ("index", "start_us", "end_us")}
                          for row in control["renewals"]],
                issued_us=run["issued_us"], ready_us=run["ready_us"], deadline_us=run["deadline"],
                calls=calls, installed_us=installed, queued_us=workers[holder]["events"]["queued"],
                settled_us=run["settled_us"],
                samples={str(n): [dict(raw=s["raw"], us=s["us"]) for s in row["samples"]]
                         for n, row in workers.items()})


def encode(source, active):
    check(type(source) is int and source in (1, 2), "stream source")
    check(type(active) is int and active in (0, 1), "active lane")
    fixture = "experiments/route-003/evidence/inputs.json"
    obj = dict(schema="STREAM-005/replay/1", source=source, active=active, total=TOTAL, fixture=fixture,
               fixture_sha256=sha256(bounded(HERE.parents[1]/fixture, 1 << 20)).hexdigest(),
               paths=[path(base, 0, source) for base in (3, 23)], public=PUBLIC.hex(),
               trials=[trial(*case) for case in CASES if case[:2] == (source, active)])
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("1", "2") or sys.argv[2] not in ("0", "1"):
        sys.exit("usage: portable5.py SOURCE (1 or 2) ACTIVE (0 or 1)")
    sys.stdout.buffer.write(encode(int(sys.argv[1]), int(sys.argv[2])))
