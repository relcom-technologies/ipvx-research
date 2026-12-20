"""Two local reports sharing a single ROUTE-009 transmission slot."""
from dataclasses import dataclass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"route-004"))
from retry import LIMIT
from bcp.wire import require, uint


@dataclass
class Report:
    request: bytes
    deadline: int
    state: str = "WAIT"
    first: str = "-"
    completion: str = "-"


class Reports:
    """One serialized flow, two retained IDs, one clock domain, no restart.

    Hold the endpoint lock across core verification, the journal commit,
    this call and publishing the resulting status. Drive tick before a
    scheduled operation, including when no packet arrives. Use only a
    successful local Core.receive decision for receipt(). This adapter
    has no send path. The trial reserves both records before either send.
    """

    def __init__(self, flow):
        self.flow = flow
        self.records = {}

    def tick(self, at):
        flow = self.flow
        flow._time(at)
        p = flow.pending
        if p is not None and at > p.sent + LIMIT:
            report = self.records[p.message]
            require(report.state == "WAIT", "INVALID_PAYLOAD")
            report.state = "UNKNOWN"
            flow.pending = None

    def started(self):
        """Called immediately after a successful outbox start, never on retry."""
        p = self.flow.pending
        require(p is not None and not p.retry and p.message not in self.records
                and len(self.records) < 2, "POLICY_DENIED")
        self.records[p.message] = Report(p.digest, p.sent + LIMIT)

    def receipt(self, at, received):
        self.tick(at)
        flow, core = self.flow, self.flow.core
        require(received.action == "DELIVER" and received.disposition == "RECEIPT"
                and received.frame.kind == 6, "INVALID_PAYLOAD")
        f = received.frame.fields
        msg = f["message"]
        report = self.records.get(msg)
        require(report is not None, "UNKNOWN")
        require((f["source"], f["destination"], f["request_hash"]) ==
                (flow.destination, core.local_nft, report.request), "INVALID_PAYLOAD")
        row = core.journal.db.execute(
            "SELECT phase FROM receipts WHERE source=? AND message=?",
            (uint(core.local_nft, 32), msg)).fetchone()
        require(row in ((1,), (2,)), "INVALID_PAYLOAD")
        # Only the first timely reply to the active ID affects path choice.
        if flow.pending is not None and flow.pending.message == msg:
            require(flow.finish(at, received), "EXPIRED")
        timing = "ok" if at <= report.deadline else "late"
        if report.first == "-":
            report.first = timing
        # The journal retains the strongest verified phase for this ID.
        if row[0] == 2 and report.completion == "-":
            report.state = "COMPLETED"
            report.completion = timing
        elif row[0] == 1 and report.completion == "-":
            report.state = "ACCEPTED"

    def snapshot(self):
        """Return the active message ID and immutable summaries in start order."""
        pending = self.flow.pending
        return (None if pending is None else pending.message,
                tuple((r.state, r.first, r.completion) for r in self.records.values()))
