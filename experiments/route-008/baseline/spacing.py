"""Bound the physical repeat spacing with the unchanged 100 us link simulation."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import copies
from bcp.wire import Reject

# In the fixed fixture the first ROUTE reaches 13 at 21.000400 s.
# First CONFIRM is sent at 20.500700 s. Include earlier and later copies
# as well as both neighbouring microseconds. A tie uses queue insertion order.
for delay in (1, 100_000, 250_000, 499_599, 499_600, 499_601, 600_000, 1_000_000):
    for case in ("single", "passive", "cross"):
        try:
            result = copies.run(case, "first", delay)
        except (ValueError, Reject) as exc:
            status = getattr(exc, "code", str(exc))
            if status not in ("AUTH_FAILED", "new-session rejection"):
                raise
            if delay < 499_600:
                raise
        else:
            assert result["stopped"] is None and len(result["deliveries"]) == 12
            status = "ok"
        print(json.dumps(dict(case=case, spacing_us=delay, outcome=status)), flush=True)
