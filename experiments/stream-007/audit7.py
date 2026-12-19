"""Replay STREAM-007 evidence offline. Never infer the profile from the capture."""
from hashlib import shake_256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-006"), str(HERE.parent/"stream-003")]
import opening as ixo3
from objects import SEED, checksum_for
from audit import check, verified_trace

# Fixed before capture in plan.md, independent of the traffic reconstruction.
PLAN = {
    (1, 40961, "prefix7"): (318, 397395),
    (2, 40961, "prefix7"): (319, 398813),
    (1, 40961, "final"): (277, 325312),
    (2, 40961, "final"): (276, 325142),
    (1, 1_000_000_000, "prefix7"): (6_152_401, 7_849_098_122),
    (2, 1_000_000_000, "prefix7"): (6_152_402, 7_849_099_540),
}


class FileReplay:
    """Bind the IXO3 codec and the published INTEROP-008 object for this trial."""
    opening = ixo3

    def __init__(self, total):
        self.checksum = checksum_for(total)

    @staticmethod
    def batch(first, size):
        # Generate only the retained batches, including any interrupted retry.
        return shake_256(SEED + first.to_bytes(4, "big")).digest(size)


def verify(case, source, total, mode):
    check(type(source) is int and type(total) is int and type(mode) is str and
          (source, total, mode) in PLAN, "STREAM-007 case")
    result, _, _, control = verified_trace(Path(case), source, total, mode, stream7=FileReplay(total))
    check((result["bulk_frames"], result["bulk_octets"]) == PLAN[source, total, mode],
          "STREAM-007 predicted traffic")
    check(result["elapsed_us"] <= 220_000_000, "STREAM-007 time limit")
    if total == 1_000_000_000:
        check(sum(g["index"] == 1 for g in control["renewals"]) > 1, "missing backup extension")
    return result


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit("usage: audit7.py CASE SOURCE TOTAL MODE")
    print(json.dumps(verify(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]),
                     sort_keys=True))
