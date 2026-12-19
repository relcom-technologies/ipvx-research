"""Derive the portable input schedule from the four verified STREAM-002 cases."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify import verify
from capture_reader import bounded, document
from layout import assigned


def trial(source, total):
    case = HERE/"evidence"/f"{'ab'[source-1]}-{total}"
    verify(case, source, total)
    log = document(bounded(case/"control.json", 1 << 20))
    run = document(bounded(case/"run.json", 65536))
    frames = {n: document(bounded(case/f"node-{n}.json", 262144))["samples"]
              for n in sorted(set(a for a, _ in assigned(source)))}
    return dict(capture=case.name+"/control.pcap", source=source, total=total,
                sha256=sha256(bounded(case/"control.pcap", 8_000_000)).hexdigest(),
                anchor_us=log["anchor_us"], observed_us=log["observed_us"],
                receiver=[b for a, b, size in log["frames"]],
                opens=[{k: row[k] for k in ("index", "picked_us", "return_us")}
                       for row in log["opens"]],
                renewals=log["renewals"], kill_confirmed_us=run["killed_us"], samples=frames)


def encode():
    fixture = "experiments/route-003/evidence/inputs.json"
    obj = dict(schema="STREAM-002/replay/1", fixture=fixture,
               fixture_sha256=sha256(bounded(HERE.parents[1]/fixture, 1 << 20)).hexdigest(),
               trials=[trial(s, n) for n in (40961, 1_000_000_000) for s in (1, 2)])
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii")


if __name__ == "__main__":
    sys.stdout.buffer.write(encode())
