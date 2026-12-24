"""Exhaustive timing model over distinct orderings, not packet measurements."""
from collections import Counter
from itertools import permutations
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify12 import MODES, NO_ROUTE, encode, require, schedule, timeline


def decisions(trace, w, issue, counts):
    outcomes, late, eligible_without_route = [], 0, 0
    for ms, installed, target, guard, last in trace:
        pair = []
        for name in ("selected", "reverse"):
            if ms > last+5000:
                result = NO_ROUTE
            elif guard != "ACTIVE":
                result = guard
            elif name == "selected" and installed >= w:
                result = "POLICY_DENIED"
            else:
                result = "SENT"
            if name == "selected" and ms >= issue and result == "SENT":
                require(target < w, "release after notice")
                late += 1
            if name == "reverse" and guard == "ACTIVE" and result == NO_ROUTE:
                eligible_without_route += 1
            counts[name][result] += 1
            pair.append(result)
        outcomes.append(pair)
    counts["late"] += late
    counts["active_reverse_without_route"] += eligible_without_route
    return outcomes


def matrix():
    summary = {}
    for mode in MODES:
        baseline, updated = (dict(selected=Counter(), reverse=Counter(), late=0,
                                  active_reverse_without_route=0) for _ in range(2))
        changes, paths, improved = Counter(), 0, 0
        for gaps in sorted(set(permutations((1, 2, 2, 3, 4, 5)))):
            times = {1: 0, 2: 3000}
            for h, gap in enumerate(gaps, 3):
                times[h] = times[h-1]+1000*gap
            for w in range(3, 8):
                paths += 1
                events, ticks = timeline(times, w, mode)
                before = decisions(schedule(times, events, ticks, False), w, times[w], baseline)
                after = decisions(schedule(times, events, ticks, True), w, times[w], updated)
                if before != after:
                    improved += 1
                for a, b in zip(before, after, strict=True):
                    for left, right in zip(a, b, strict=True):
                        if left != right:
                            changes[f"{left} to {right}"] += 1
                            require(left == NO_ROUTE and right in ("SENT", "POLICY_DENIED"),
                                    "unexpected change")
        require(paths == 1800 and baseline["late"] == updated["late"], "model invariant")
        summary[mode] = dict(paths=paths, changed_paths=improved, transitions=changes,
                             polling=baseline, with_recovery=updated)
    return dict(model_only=True, weighted_probabilities=False, channel_results=summary)


if __name__ == "__main__":
    sys.stdout.buffer.write(encode(matrix()))
