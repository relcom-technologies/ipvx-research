"""Generate separate public and reviewer archives for the five ROUTE-008 cases."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit8 import audit

# Load the shared exporter by filename to distinguish the two handoff.py files.
spec = spec_from_file_location("handoff6", HERE.parent/"route-006/handoff.py")
shared = module_from_spec(spec)
spec.loader.exec_module(shared)

CASES = ("passive", "both", "cross", "single", "answer")
EXTRA = ("crossings", "held", "stale_rejections", "losses", "direct_returns", "ordinary_returns")


def ingress_losses(rows, control):
    """Expose the test fixture's omissions only. Each refers to a captured control frame."""
    lost = set()
    for events in rows.values():
        for i, (_, op, *args) in enumerate(events):
            if op == "loss":
                peer, digest = args
                shared.check(i and events[i-1][1:] == ["rx", peer, digest]
                             and digest in control and digest not in lost, "unbound ingress loss")
                lost.add(digest)
    shared.check(lost, "missing fault record")
    return {"loss": sorted(lost)}


def build():
    return shared.generate(HERE, audit, zip("ABCDE", CASES, strict=True), EXTRA,
                           index_extra=ingress_losses)


if __name__ == "__main__":
    shared.write(build)
