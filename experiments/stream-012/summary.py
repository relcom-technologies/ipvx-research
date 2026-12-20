"""Recompute both elapsed-time series from public records on disk."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RECEIVER = HERE.parent/"stream-011"
sys.path[:0] = [str(HERE), str(RECEIVER)]
import audit11
import audit12
from fixture import require


def summary():
    receivers, transfers, labels = [], [], set()
    for peer in ("go", "python"):
        for case in ("retry", "quiet", "grant", "partial"):
            row = audit11.read(RECEIVER/"evidence"/f"{peer}-{case}.json")
            require((row["receiver"], row["case"]) == (peer, case), "receiver identity")
            receivers.append(audit11.audit(row))
            labels.add(row["label"])
    for peer in ("python", "go"):
        for case in ("prefix7", "final", "delayed"):
            result = audit12.read(HERE/"evidence", peer, case)
            row = audit12.document((HERE/"evidence"/f"{peer}-{case}.json").read_bytes())
            labels.add(row["label"])
            events = row["timing"]["events"]
            expiry = 4_000_000 if case == "prefix7" else 6_700_000
            result["grant_left_at_final_ack_us"] = expiry-events[-1]["at"]
            result["file_sha256"] = row["file_sha256"]
            transfers.append(result)
    require(len(labels) == 14, "public label reuse")
    totals = dict(data=sum(r["data_frames"] for r in receivers),
                  acks=sum(r["ack_frames"] for r in receivers),
                  edges=sum(r["edges"] for r in transfers),
                  octets=sum(r["octets"] for r in transfers))
    require(tuple(totals.values()) == (278, 42, 1743, 2097116), "series totals")
    return dict(schema="STREAM-012/summary/1", scope="one operator, local pipes, provisioned grants",
                receiver_frames=dict(data=totals["data"], acks=totals["acks"]),
                coupled_frames=dict(edges=totals["edges"], octets=totals["octets"]),
                receiver_trials=receivers, coupled_trials=transfers)


if __name__ == "__main__":
    print(json.dumps(summary(), sort_keys=True, indent=2))
