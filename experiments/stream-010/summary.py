"""Reconstruct the table from raw STREAM-010 records, without a network."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit10 import CASES, audit, name
from topology import check


def summary(root):
    check({d.name for d in root.iterdir() if d.is_dir()} ==
          {name(*case) for case in CASES}, "trial inventory")
    rows = [audit(root/name(*case), *case) for case in CASES]
    totals = {key: sum(row[key] for row in rows)
              for key in ("control_frames", "frames", "worker_octets")}
    check(tuple(totals.values()) == (8576, 5180, 6272896), "series totals")
    groups = {}
    for mode in ("keep", "data", "ack"):
        group = [row for row in rows if row["case"].endswith("-"+mode)]
        check(len(group) == 8, "trial count")
        times = {key: [min(row[key] for row in group), max(row[key] for row in group)]
                 for key in group[0] if key.endswith("_us")}
        check(times["challenges_us"][1] <= 500000 and times["remaining_us"][0] > 0,
              "observation bounds")
        groups[mode] = times
    return dict(schema="STREAM-010/summary/1", scope="scheduled single-host synthetic policy",
                totals=totals, ranges=groups, trials=rows)


if __name__ == "__main__":
    check(len(sys.argv) == 1, "usage: summary.py")
    print(json.dumps(summary(HERE/"evidence"), indent=2, sort_keys=True))
