"""Launch the same isolated fixture with the two-sided recovery policy."""
from pathlib import Path
import signal
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from profile7 import FAIL, HERE7, MODES, check
from supervisor6 import Exercise, run, timeout


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in MODES, "expected trial mode")
    signal.signal(signal.SIGTERM, timeout)
    run(sys.argv[1], Exercise("ROUTE-007", HERE7/"node7.py", FAIL))
