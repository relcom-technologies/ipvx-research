"""Optional local LC operation counters. No payloads, endpoints or error text."""
import time

from adapters.bcp02.rpc import RPC_METHODS
from bcp.wire import Reject
from lightclient.bcp02.light import LoopbackHTTP


class TimedLoopback(LoopbackHTTP):
    """Observe the existing validator and preserve its exceptions and deadlines."""

    def __init__(self, endpoint, emit, *, monotonic=time.monotonic):
        super().__init__(endpoint)
        self._emit = emit
        self._clock = monotonic

    def _exchange(self, *args):
        self._status = "transport_or_http_or_json"
        reply = super()._exchange(*args)
        self._status = "invalid_batch"
        if type(reply) is list and any(type(item) is dict and "error" in item for item in reply):
            self._status = "rpc_error"
        return reply

    def batch(self, calls, timeout):
        start = self._clock()
        self._status = "invalid_request"
        names = {name for name, _ in calls}
        label = next(iter(names)) if len(names) == 1 and names <= RPC_METHODS else "mixed_or_unknown"
        try:
            values = super().batch(calls, timeout)
            self._status = "reply"
            if any(value is None for value in values):
                self._status = "null_result"
            elif label == "eth_syncing" and values != [False]:
                self._status = "not_ready"
            return values
        finally:
            elapsed = round(1000 * (self._clock() - start))
            self._emit(dict(event="rpc", operation=label, count=len(calls),
                            budget_ms=round(timeout*1000), elapsed_ms=elapsed, outcome=self._status))


def checked(adapter, selection, emit, **kwargs):
    """No alternate source. The transport remains the binding's pinned loopback."""
    adapter.el = TimedLoopback(adapter.binding.endpoint, emit)
    try:
        bundle = adapter.read(selection, **kwargs)
    except Reject as err:
        emit(dict(event="validation", outcome=err.code))
        raise
    emit(dict(event="validation", outcome="accepted"))
    return bundle
