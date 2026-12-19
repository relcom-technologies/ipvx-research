"""ROUTE-009 candidate for the next request after a confirmed disjoint retry."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"route-004"))
from retry import Flow


class FreshReturn(Flow):
    """Remember one destination's signed time under the existing flow lock.

    The minimum hold, eligible routes, permissions and retry limits remain
    those of Flow. This candidate may narrow the next choice, never admit
    another route. A fresh announcement alone does not establish delivery.
    """

    confirmed_issue = None

    def finish(self, at, received):
        pending = self.pending
        on_time = super().finish(at, received)
        if on_time and pending.retry and received.frame.fields["path"] == pending.retry[::-1]:
            self.confirmed_issue = received.frame.fields["issued"]
        return on_time

    def initial(self, at, size, *, up, now, clock_trusted):
        choice = super().initial(at, size, up=up, now=now, clock_trusted=clock_trusted)
        if choice.nodes != self.avoid or self.confirmed_issue is None:
            return choice
        # The endpoint at the end of the signed suffix is also the
        # source of the authenticated receipt. Compare its clock with itself.
        for frame in self.core.routes(now=now, monotonic=at/1e6, clock_trusted=clock_trusted):
            fields = frame.fields
            if (fields["session"] == choice.session and fields["path"] == choice.nodes[1:]
                    and fields["edges"] == choice.edges[1:]
                    and fields["issued"] > self.confirmed_issue):
                return choice
        return self._pick(at, size, self.avoid, up, now, clock_trusted)
