"""Verify STACK-010 captures against a locally selected BOOTSTRAP-003 file."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"bootstrap-003"), str(HERE.parent/"stack-009")]
from provision import bounded, parse
from verify_timed import assignment, need, review as review_timed, unique

BINARY = "eb0f0127c6048bbdfc90d3aff84b4fc2953ade5dabbc8c3a9f5c182c14b1b4da"


def review(report, boot, data, local):
    pins = parse(local)
    need(report["local_sha256"] == sha256(local).hexdigest(), "local digest")
    result = review_timed(report, boot, data, local=pins, binary=BINARY)
    return dict(result, profile=pins.profile.hex(), start=pins.start.hex(),
                local_sha256=report["local_sha256"])


def verify(directory, reports_only=False, local_path=None):
    """The bundled pins reproduce a lab run. A separate path overrides them."""
    local = bounded(directory/"local.bin" if local_path is None else local_path, 312)
    report = json.loads(bounded(directory/"report.json", 65536), object_pairs_hook=unique)
    assignment(directory, report)
    boot = bounded(directory/"boot.pcap", 28000)
    partial = report["bytes"] == 1000000 and reports_only
    data = None if partial else bounded(directory/"transfer.pcap", 40000000)
    return review(report, boot, data, local)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: verify_local.py TRIAL_DIRECTORY [LOCAL.bin]")
    try:
        result = verify(Path(sys.argv[1]), local_path=sys.argv[2] if len(sys.argv) == 3 else None)
    except (InvalidSignature, ValueError, OSError, KeyError, TypeError, IndexError, RecursionError):
        sys.exit("REJECT")
    print(json.dumps(result, indent=2))
