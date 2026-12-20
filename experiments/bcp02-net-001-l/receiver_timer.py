"""Local event-loop timer for one of the three NET-001-L receivers.

One owner calls service before processing input and caps its next wait for
packet input at timeout_ms(). A timeout dispatches service even on a quiet
link. Do not register the pipe as a permanent level-triggered wakeup. All
record bytes can precede the common publication marker.
"""
import select
import time

from bcp.wire import Reject, require
from freshness import SECOND, _ns
from integration.bcp02.runtime import AdapterCore
from state_pipe import PipePort


class ReceiverTimer:
    """Schedule local validation without a thread, RPC, shared cache or new key."""

    def __init__(self, core, *, monotonic=time.monotonic, wall=time.time):
        require(isinstance(core, AdapterCore) and type(core.adapter) is PipePort
                and core.adapter.publication is not None, "STATE_UNAVAILABLE")
        self.core, self.port = core, core.adapter
        self.monotonic, self.wall = monotonic, wall
        self._poll = select.poll()
        self._poll.register(self.port.fd, select.POLLIN)
        self._due = self._last = 0
        self._pending = False
        self._lost_time = False

    def _time(self):
        try:
            now = self.monotonic()
            tick = _ns(now)
            require(not self._lost_time and tick >= self._last, "TIME_UNTRUSTED")
            self._last = tick
            return now, tick
        except Reject:
            self._lost_time = True
            raise

    def timeout_ms(self):
        """Upper bound on a blocking wait. Recheck after unrelated wakeups."""
        _, tick = self._time()
        return (max(0, self._due-tick) + 999_999)//1_000_000

    def service(self, *, clock_trusted):
        """A returned checkpoint is diagnostic only. Always revalidate at use.

        No work or a quiet descriptor returns None. A refusal propagates to
        the caller, including a race with a pending marker. No request goes
        back to the publisher. A future dispatch can recheck local state
        after a race, never resubmit a failed registry read.
        """
        if clock_trusted is not True:
            self._lost_time = True
            raise Reject("TIME_UNTRUSTED")
        mono, tick = self._time()
        require(self.core.adapter is self.port, "STATE_UNAVAILABLE")
        if tick < self._due:
            return None
        # A long suspension cannot create a burst of synthetic catch-up reads.
        self._due = tick + SECOND
        try:
            if not self._pending and not self._poll.poll(0):
                return None
        except OSError as err:
            raise Reject("STATE_UNAVAILABLE") from err
        # If the marker changed during validation the pipe may already have
        # been drained. Retain the need to check it, never a usable view.
        self._pending = True
        try:
            result = self.core.state(now=_ns(self.wall())//SECOND, monotonic=mono,
                                     clock_trusted=clock_trusted)
        except Reject as err:
            if err.code == "TIME_UNTRUSTED":
                self._lost_time = True
            raise
        self._pending = False
        return result.view.latest.checkpoint
