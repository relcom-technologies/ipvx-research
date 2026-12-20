"""Export the six verified STREAM-007 schedules and retained Ethernet inputs."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit7
from audit import name
from capture_reader import bounded, document
from layout import assigned


def trial(source, total, mode):
    case = HERE/"evidence"/name(source, total, mode)
    audit7.verify(case, source, total, mode)
    control = document(bounded(case/"control.json", 1 << 20))
    run = document(bounded(case/"run.json", 65536))
    workers = {n: document(bounded(case/f"node-{n}.json", 262144))
               for n in sorted({a for a, _ in assigned(source)})}
    sender = workers[source]["events"]
    # Keep only the clocks and raw inputs needed for replay. Derive the
    # contexts and the common file manifest from the two BCP exchanges.
    return dict(capture=case.name+"/control.pcap", source=source, total=total, mode=mode,
                sha256=sha256(bounded(case/"control.pcap", 8_000_000)).hexdigest(),
                anchor_us=control["anchor_us"], observed_us=control["observed_us"],
                receiver=[b for a, b, size in control["frames"]],
                opens=[{k: row[k] for k in ("index", "picked_us", "return_us")}
                       for row in control["opens"]],
                renewals=[{k: row[k] for k in ("index", "start_us", "end_us")}
                          for row in control["renewals"]],
                kill_confirmed_us=run["killed_us"],
                sender_us={k: sender[k] for k in ("attempt", "retry", "recovered")},
                samples={n: [{"us": s["us"], "raw": s["raw"]} for s in row["samples"]]
                         for n, row in workers.items()})


def encode():
    fixture = "experiments/route-003/evidence/inputs.json"
    obj = dict(schema="STREAM-007/replay/1", fixture=fixture,
               fixture_sha256=sha256(bounded(HERE.parents[1]/fixture, 1 << 20)).hexdigest(),
               trials=[trial(*args) for args in audit7.PLAN])
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii")


if __name__ == "__main__":
    sys.stdout.buffer.write(encode())
