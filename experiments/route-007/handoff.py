"""Generate separate public and reviewer archives for the five ROUTE-007 cases."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit7 import audit

# Load the shared exporter by filename to distinguish the two handoff.py files.
spec = spec_from_file_location("handoff6", HERE.parent/"route-006/handoff.py")
shared = module_from_spec(spec)
spec.loader.exec_module(shared)

CASES = ("shared", "single", "branch", "passive", "cross")
EXTRA = ("reversals", "held", "stale_rejections", "crossings")


def build():
    return shared.generate(HERE, audit, zip("ABCDE", CASES, strict=True), EXTRA)


if __name__ == "__main__":
    shared.write(build)
