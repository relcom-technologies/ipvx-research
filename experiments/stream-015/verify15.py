"""Reconcile the signed opening, IXB2 data, endpoint logs and ROUTE submissions."""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit_delivery
import audit_waves
import sites
import verify14
from capture_reader import bounded, document
from topology import check

CASES = tuple((s, v) for s in (2, 1) for v in ("pass", "outbound", "inbound"))


class Review(sites.Replay):
    def after_loss(self, cores, up, at):
        super().after_loss(cores, up, at)
        self.cores = cores


def opening(case, source, payload, stack):
    policy = Review(source, "final")
    control, wires, taps = sites.read_control(case, source, schema=sites.SCHEMA, view=policy.view)
    check(not control["renewals"] and control["anchor_us"] == 2_000_000_000_000_000
          and control["wall_us"] == [control["anchor_us"]+t for t in taps]
          and taps == control["observed_us"], "opening clocks or collective grant")
    verify14.control_clock(control, {"renewed": None})
    lanes = sites.replay(control, wires, taps, sites.TOTAL, sha256(payload).digest(), stack,
                         ixo3=sites.opening, pairing=policy)
    return lanes, policy.cores, wires


def read(directory_root, source, variant, *, seen=None):
    root = Path(directory_root)
    check(type(source) is int and (source, variant) in CASES and not root.is_symlink(), "case")
    case = root/f"{source}-{variant}"
    verify14.directory(case, verify14.CONTENTS | {"renew.pcap"})
    payload = verify14.public_file(root, source)
    try:
        row = document(bounded(case/"trial.json", 128*1024))
        check(type(row) is dict and row.keys() == verify14.TRIAL | {"variant", "waves"}
              and row["source"] == source and row["variant"] == variant and row["fault"] == "final",
              "trial binding")
        with ExitStack() as stack:
            lanes, cores, wires = opening(case, source, payload, stack)
            paths, ends = sites.material(lanes)
            bulk = audit_delivery.verify(row, bounded(case/"bulk.pcap", 499_999), paths, ends, payload)
            waves = audit_waves.verify(row, bounded(case/"renew.pcap", 24+14*(16+1514)),
                                       lanes, cores, wires)
    except RecursionError as exc:
        raise ValueError("JSON nesting") from exc
    if seen is not None:
        verify14.freshness(case, paths, ends, seen)
    return dict(source=source, variant=variant, sha256=row["sha256"],
                control_frames=len(wires), paths=[p["nodes"] for p in paths], **bulk, **waves)


def verify(directory_root):
    root = Path(directory_root)
    verify14.directory(root, {"input-1", "input-2"} | {f"{s}-{v}" for s, v in CASES})
    seen = set()
    rows = [read(root, s, v, seen=seen) for s, v in CASES]
    check(len({r["sha256"] for r in rows}) == 2, "indistinguishable inputs")
    return rows


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        sys.exit("usage: verify15.py ABSOLUTE_SERIES_DIRECTORY")
    try:
        print(json.dumps(verify(sys.argv[1]), sort_keys=True))
    except (OSError, ValueError, struct.error) as error:
        sys.exit(f"invalid STREAM-015 evidence: {error}")
