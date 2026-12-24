"""Limit use of an authenticated BCP view with an independent elapsed clock.

One fence per continuous local time domain, across all views and openings.
It neither establishes trustworthy time nor authenticates a checkpoint.
"""
import math

from bcp.state import StateView
from bcp.wire import Reject, require


SECOND = 1_000_000_000
TOLERANCE = 5 * SECOND
MAX_AGE = 1800


def _ns(seconds):
    require(type(seconds) in (float, int) and 0 <= seconds < 2**64
            and math.isfinite(seconds), "TIME_UNTRUSTED")
    # Avoid rounding a fractional wall reading up to the next UTC second.
    num, den = seconds.as_integer_ratio()
    return (num * SECOND) // den


class ClockFence:
    """A serial reader. Losing time trust permanently closes this instance."""

    def __init__(self):
        self._start = self._last = self._peak = self._tick = self._utc = None
        self._failed = False

    def sample(self, monotonic_seconds, wall_seconds, *, clock_trusted):
        """Read monotonic first, UTC second. Prefer sample_ns for integer clocks."""
        try:
            tick = _ns(monotonic_seconds)
            wall = _ns(wall_seconds)
        except Reject:
            self._failed = True
            raise
        return self.sample_ns(tick, wall, clock_trusted=clock_trusted)

    def sample_ns(self, tick, wall, *, clock_trusted):
        try:
            require(not self._failed and clock_trusted is True
                    and all(type(t) is int and 0 <= t < (2**64)*SECOND for t in (tick, wall)),
                    "TIME_UNTRUSTED")
            offset = wall - tick
            if self._tick is not None:
                require(tick >= self._tick and abs(offset-self._start) <= TOLERANCE
                        and abs(offset-self._last) <= TOLERANCE, "TIME_UNTRUSTED")
            else:
                self._start = self._peak = offset
            self._tick, self._last = tick, offset
            self._peak = max(self._peak, offset)
            self._utc = wall // SECOND
            return tick, self._utc
        except Reject:
            self._failed = True
            raise

    def before(self, deadline):
        """A UTC deadline cannot be extended by a backward clock adjustment."""
        require(not self._failed and self._tick is not None and type(deadline) is int
                and self._tick + self._peak < deadline*SECOND, "TIME_UNTRUSTED")

    def until_ns(self, view):
        """Exclusive local deadline for the supplied already verified C and L.

        The clock high-water mark persists across reads, grants and changes
        of view. A later positive clock correction can only shorten an existing
        header's lifetime. Raising STATE_STALE does not disable a newer view.
        """
        require(not self._failed and self._tick is not None, "TIME_UNTRUSTED")
        require(isinstance(view, StateView), "STATE_UNAVAILABLE")
        times = (view.packet.checkpoint.timestamp, view.latest.checkpoint.timestamp)
        require(all(type(s) is int and 0 <= s < 2**64 for s in times), "STATE_UNAVAILABLE")
        require(max(times) <= self._utc+5, "TIME_UNTRUSTED")
        end = (min(times)+MAX_AGE+1)*SECOND - self._peak
        require(self._tick < end, "STATE_STALE")
        return end

    def worker_limit_us(self, view, origin_ns):
        """Bound a local worker at its fixed origin, rounding expiry down."""
        end = self.until_ns(view)
        require(type(origin_ns) is int and 0 <= origin_ns <= self._tick, "TIME_UNTRUSTED")
        limit = min(190_000_000, (end-origin_ns)//1000)
        require(self._tick < origin_ns + limit*1000, "STATE_STALE")
        return limit
