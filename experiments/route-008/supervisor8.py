"""Run a post-tap ingress-loss trial in the isolated local fixture."""
from pathlib import Path
import signal
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile8 import FAIL, HERE8, MODES, check, ingress
from supervisor6 import Exercise, run, timeout


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in MODES, "expected trial mode")
    signal.signal(signal.SIGTERM, timeout)
    run(sys.argv[1], Exercise("ROUTE-008", HERE8/"node8.py", FAIL, ingress))
