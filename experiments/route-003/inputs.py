"""Export synthetic registry and clock inputs for standalone ROUTE-003 replay."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from topology import NOW, PEERS, PROFILE, mac, region, state


def table(rows):
    result = []
    for _, record in sorted(rows.items()):
        row = {}
        for k, v in vars(record).items():
            if isinstance(v, bytes):
                v = v.hex()
            elif isinstance(v, frozenset):
                v = sorted(x.hex() for x in v)
            row[k] = v
        result.append(row)
    return result


def inputs():
    snapshot = state().packet
    schedule = []
    for source, label in enumerate(("a", "b"), 1):
        case = HERE/"evidence"/label
        d = json.loads((case/"decisions.json").read_bytes())
        schedule.append(dict(source=source, capture=label+"/transfer.pcap",
                             sha256=sha256((case/"transfer.pcap").read_bytes()).hexdigest(),
                             receiver=[p[1] for p in d["frames"]], observed_us=d["observed_us"],
                             picked_us=[p["picked_us"] for p in d["packets"]],
                             both_down_us=d["both_down_us"], control_us=d["control_us"],
                             update_us=[p["at_us"] for p in d["updates"]]))
    changes = []
    for i in range(1, 7):
        latest, prior = state(i).latest, state(i-1).latest
        delta = {rule: e for rule, e in latest.edges.items() if e != prior.edges[rule]}
        changes.append(dict(checkpoint=latest.checkpoint.encode().hex(), replace_edges=table(delta)))
    return dict(schema="ROUTE-003/replay/1", utc=NOW, profile=PROFILE.hex(),
                checkpoint=snapshot.checkpoint.encode().hex(), nodes=table(snapshot.nodes),
                interfaces=[dict(nft=n, mac=mac(n).hex(), region=region(n)) for n in PEERS],
                edges=table(snapshot.edges), connections=table(snapshot.connections),
                changes=changes, trials=schedule)


if __name__ == "__main__":
    print(json.dumps(inputs(), indent=2, sort_keys=True))
