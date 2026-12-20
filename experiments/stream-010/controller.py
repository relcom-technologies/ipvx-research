"""STREAM-010 driver decisions between scheduled worker commands."""
from hashlib import shake_256
from importlib import import_module
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent/"stream-009")]
# Keep this schedule distinct from INTEROP-005's unrelated matrix module.
matrix = import_module("stream-010.matrix")
from revision import EthernetControl, LEASE_US, checksum_for
from objects import SEED, configure as configure_file
from topology import check


def prepare(lab):
    checksum = checksum_for(matrix.TOTAL)
    lanes, total, digest = lab.prepare(matrix.TOTAL, checksum)
    check((total, digest) == (matrix.TOTAL, checksum) and
          tuple(lane["context"] for lane in lanes) == lab.contexts and
          lab.gate.revision == 1 and lab.gate.allowed, "IXO3 opening")
    return lanes, total, digest


def configure(config):
    configure_file(config)
    config["Profile"] = "STREAM-010"


def grants(lab, revision):
    """The workers share the earlier deadline. Check both actual grants first."""
    deadlines = tuple(lab.renew(i) + LEASE_US for i in (0, 1))
    for i, until in enumerate(deadlines):
        check(lab.permitted(i, revision, until), "missing lane grant")
    return deadlines


def install(lab, raw, mode, old):
    for i, until in enumerate(old):
        check(lab.permitted(i, 1, until), "initial grant unavailable")
    check(lab.install(raw) == mode and lab.gate.revision == 2 and
          lab.gate.allowed == (mode == "keep"), "IXR4 successor")
    for i, until in enumerate(old):
        check(not lab.permitted(i, 1, until) and lab.us() < until, "old grant survived")


def decide(lab, mode, log, now):
    """After every stale probe, try both lanes before issuing any new deadline."""
    log["renewal_us"] = now()
    if mode == "keep":
        deadline = min(grants(lab, 2))
        check(deadline > log["deadline"], "nonextending grant")
    else:
        deadline = 0
        for i in (0, 1):
            before = len(lab.frames), len(lab.report["renewals"])
            try:
                lab.renew(i)
            except ValueError as exc:
                check(str(exc) == "withdrawn connection", "unexpected renewal failure")
            else:
                raise ValueError("renewed a withdrawn connection")
            check(before == (len(lab.frames), len(lab.report["renewals"])),
                  "withdrawal emitted a renewal")
    log.update(decided_us=now(), new_deadline=deadline)
    check(log["decided_us"] < log["deadline"] and
          0 <= log["decided_us"] - log["issued_us"] <= 500_000, "late renewal decision")


def prefix(size):
    """Regenerate the public file prefix independently of the workers."""
    return b"".join(shake_256(SEED + start.to_bytes(4, "big")).digest(min(matrix.BATCH, size-start))
                    for start in range(0, size, matrix.BATCH))
