"""Bound the physical repeat spacing with the unchanged 100 us link simulation."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import copies
from bcp.wire import Reject

# spacing.py stopped at passive 499599 us. In that case the surviving
# router 7 must learn the new session before it sends its ROUTE at
# 21.000300 s. In the other direction the target is reception at
# 21.000400 s. Measure both boundaries and report the tie separately.
for delay in (1, 100_000, 250_000, 499_499, 499_500, 499_501, 499_599, 499_600, 499_601, 600_000, 1_000_000):
    for case in ("single", "passive", "cross"):
        try:
            result = copies.run(case, "first", delay)
        except (ValueError, Reject) as exc:
            status = getattr(exc, "code", str(exc))
            if status not in ("AUTH_FAILED", "new-session rejection"):
                raise
            if delay < (499_500 if case == 'passive' else 499_600):
                raise
        else:
            assert result["stopped"] is None and len(result["deliveries"]) == 12
            status = "ok"
        print(json.dumps(dict(case=case, spacing_us=delay, outcome=status)), flush=True)
