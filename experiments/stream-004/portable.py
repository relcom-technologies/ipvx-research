"""Export one direction of STREAM-004 without worker answers or local key material."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from schedule import CASES, NODES, TOTAL, name
from policy import PUBLIC
from capture_reader import bounded, document
from topology import check, path


def trial(source, active, hold, mode):
    case = HERE/"evidence"/name(source, active, hold, mode)
    report = document(bounded(case/"report.json", 65536))
    check(report["schema"] == "STREAM-004/supervisor/1" and report["source"] == source
          and report["total"] == TOTAL, "wrong supervisor record")

    def read(filename, limit):
        raw = bounded(case/filename, limit)
        check(sha256(raw).hexdigest() == report["files"][filename], "changed trial input")
        return raw

    control = document(read("control.json", 1 << 20))
    run = document(read("run.json", 1 << 16))
    check(run["schema"] == "STREAM-004/run/1" and run["complete"] is True and
          (run["source"], run["active"], run["hold"], run["mode"]) == (source, active, hold, mode),
          "incomplete or misplaced trial")
    workers = {n: document(read(f"node-{n}.json", 1 << 18)) for n in NODES}
    # The next signed revision travels in the ingress frames. Keep the command
    # timing and public arguments only, including the time of each worker reply.
    calls = [[node, {k: cmd[k] for k in ("Op", "Kind", "First", "Lane") if k in cmd},
              before, reply["us"], after] for node, cmd, before, reply, after in run["calls"]]
    return dict(capture=case.name+"/control.pcap", active=active, hold=hold,
                sha256=sha256(read("control.pcap", 8_000_000)).hexdigest(),
                initial=run["initial"], anchor_us=control["anchor_us"],
                observed_us=control["observed_us"], receiver=[b for a, b, size in control["frames"]],
                opens=[{k: row[k] for k in ("index", "picked_us", "return_us")}
                       for row in control["opens"]],
                renewals=[{k: row[k] for k in ("index", "start_us", "end_us")}
                          for row in control["renewals"]],
                issued_us=run["issued_us"], ready_us=run["ready_us"], deadline_us=run["deadline"],
                calls=calls, installed_us={str(n): row["events"]["observed"] for n, row in workers.items()},
                samples={str(n): [dict(raw=s["raw"], us=s["us"]) for s in row["samples"]]
                         for n, row in workers.items()})


def encode(source):
    check(type(source) is int and source in (1, 2), "stream source")
    fixture = "experiments/route-003/evidence/inputs.json"
    obj = dict(schema="STREAM-004/replay/1", source=source, total=TOTAL, fixture=fixture,
               fixture_sha256=sha256(bounded(HERE.parents[1]/fixture, 1 << 20)).hexdigest(),
               paths=[path(base, 0, source) for base in (3, 23)], public=PUBLIC.hex(),
               trials=[trial(*case) for case in CASES if case[0] == source])
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("1", "2"):
        sys.exit("usage: portable.py SOURCE (1 or 2)")
    sys.stdout.buffer.write(encode(int(sys.argv[1])))
