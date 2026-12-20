"""Join the one-use journal, signed local publication and the relay's first decision.

One caller controls the clock and the three ports in this offline harness.
The log covers calls through this driver, not independent Ethernet captures.
No RPC, transaction submission, retry or authority to run an experiment.
"""
from functools import wraps
from hashlib import sha256
import os

from audit import STAGES
from bcp.state import StateView
from bcp.wire import Reject, decode_ethernet
from decision import check_copy
from review import encode, need
from state_pipe import ATTESTED, body
from timeline import CHANGES, Timeline


def terminal(fn):
    @wraps(fn)
    def checked(self, *args, **kwargs):
        try:
            need(not self.failed, "stopped delivery")
            return fn(self, *args, **kwargs)
        except BaseException:
            self.failed = True
            self.slot.close()
            raise
    return checked


def check_frame(stage, selection, previous, packet):
    """Reject off-plan inputs before interpreting a policy or epoch error."""
    a, r, b = selection.nfts
    ar, ra, rb, br = selection.edges
    ab, ba = selection.connections
    path, edges, rule = ((b, r, a), (br, ra), ba) if stage == "N07b" else ((a, r, b), (ar, rb), ab)
    f = packet.fields
    need(packet.kind == CHANGES[stage][0] and f["checkpoint"] == previous.checkpoint
         and f["path"] == path and f["hop_index"] == 0
         and f["edges"] == tuple((e, previous.edges[e].version) for e in edges)
         and (f["rule"], f["version"]) == (rule, previous.connections[rule].version)
         and (f["source_epoch"], f["destination_epoch"]) ==
         tuple(previous.nodes[n].epoch for n in (path[0], path[-1])), "unexpected probe")
    # Prove that the unchanged packet was eligible under the previous policy.
    # N06 intentionally probes a route already closed in N07a.
    old = StateView(previous, previous, ATTESTED)
    for name in ("source", "destination"):
        old.node(f[name], f[name+"_epoch"], f[name+"_owner"], role=1)
    if stage != "N06":
        old.authorize_path(path, f["edges"], connection=(rule, f["version"]),
                           traffic=f["traffic"], size=len(f["ciphertext"]), max_hops=f["max_hops"])


class DeliveryEvidence:
    """A successful read closes setup only. Each change needs a timed rejection."""

    def __init__(self, slot, *, publisher, window_ms, now_ms, utc):
        self.publisher = publisher
        self.slot = slot
        self.timeline = Timeline(window_ms)
        self.now_ms, self.utc = now_ms, utc
        self.reports = []
        self.pending = self.previous = None
        self.failed = False

    @property
    def observations(self):
        return [(point, sha256(record).digest()) for point, record in self.reports]

    @terminal
    def transition(self, raw, *, block, point, epoch):
        """Replay the recorded synthetic reservation and inclusion on the test clock.

        Only the fixture equates reservation and submission and models a fixed
        UTC origin for monotonic time. Neither assumption is valid for live L1.
        """
        need(self.pending is None and self.previous is not None, "unfinished change")
        reserved, included = check_copy(raw, self.slot.tip)[-2:]
        need(reserved["event"] == "reserve" and included["event"] == "included",
             "missing inclusion")
        self.timeline.submitted((reserved["utc"]-epoch)*1000, reserved["stage"],
                                bytes.fromhex(reserved["transaction"]))
        self.timeline.included((included["utc"]-epoch)*1000,
                               bytes.fromhex(included["transaction"]), block)
        self.timeline.finalized(self.now_ms(), point)

    @terminal
    def read(self, raw, *, stage, point, selection, ports):
        """Called immediately after publication. Read R first, before A and B."""
        need(self.pending is None and len(self.reports) < len(STAGES)
             and stage == STAGES[len(self.reports)], "report order")
        tip = self.slot.tip
        rows = check_copy(raw, tip)
        reserve, included = rows[-2:]
        tx = reserve["transaction"]
        need(reserve["event"] == "reserve" and reserve["stage"] == stage
             and reserve["call"] == 21 + len(self.reports) and included["event"] == "included"
             and tx == included["transaction"], "pending transaction")
        stats = [os.fstat(p.fd) for p in ports.values()]
        need(set(ports) == {"A", "R", "B"}
             and len({(s.st_dev, s.st_ino) for s in stats}) == 3
             and all(p.follows(self.publisher) for p in ports.values()), "three receivers")
        sequence = self.publisher.publication_number
        # A fresh signature and sequence can still describe a point R already read.
        need(all(p.publication_number < sequence and not p.has_seen(point)
                 for p in ports.values()), "already observed")
        if stage != "setup":
            self.timeline.accepted(self.now_ms(), point)
        views, numbers = [], []
        for name in ("R", "A", "B"):
            port = ports[name]
            latest = port.read(selection, now=self.utc(), clock_trusted=True).view.latest
            if name == "R" and stage != "setup":
                self.timeline.observed(self.now_ms(), latest.checkpoint)
            views.append(latest)
            numbers.append(port.publication_number)
        need(views[0].checkpoint == point and views[0] == views[1] == views[2]
             and numbers == [sequence]*3 and self.publisher.publication_number == sequence,
             "unequal publication")
        data = dict(format="ipvx-local-delivery-1", stage=stage, transaction=tx, tip=tip.hex(),
                    checkpoint=point.encode().hex(), publication=sequence,
                    publisher=self.publisher.public.hex(),
                    snapshot_sha256=sha256(body(views[0], selection)).hexdigest())
        self.pending = data, views[0], selection, ports["R"]
        if stage == "setup":
            self._commit()
        return views[0]

    @terminal
    def refuse(self, relay, frame, *, clock, emitted):
        """The relay must actually process the Ethernet frame. Never accept a supplied code."""
        need(self.pending is not None, "no pending change")
        data, state, selection, port = self.pending
        need(relay.adapter is port and relay.selection == selection
             and relay.journal.local_nft == selection.nfts[1]
             and relay.journal.saved_checkpoint() == self.previous.checkpoint, "wrong relay")
        _, _, packet = decode_ethernet(frame, state.profile)
        check_frame(data["stage"], selection, self.previous, packet)
        # Keep clock and preparation errors outside the exception boundary.
        instant = clock()
        try:
            relay.receive(frame, **instant)
        except Reject as err:
            rejected, reason = self.now_ms(), err.code
        else:
            raise ValueError("relay accepted probe")
        m = self.timeline.rejected(rejected, node="R", kind=packet.kind, reason=reason,
                                   checkpoint=relay.journal.saved_checkpoint())
        need(m.case == data["stage"] and m.transaction.hex() == data["transaction"]
             and m.checkpoint == state.checkpoint, "wrong measurement")
        count = emitted()
        closed = self.now_ms()
        self.timeline.close_case(closed, forbidden_frames=count)
        data.update(frame_sha256=sha256(frame).hexdigest(), relay=selection.nfts[1],
                    kind=packet.kind, reason=reason, forbidden_frames=count,
                    submitted_ms=m.submitted, included_ms=m.included, finalized_ms=m.finalized,
                    accepted_ms=m.accepted, observed_ms=m.observed, rejected_ms=m.rejected,
                    closed_ms=closed, l1_ms=m.l1_ms)
        self._commit()
        return reason

    def _commit(self):
        data, state, _, _ = self.pending
        need(data["tip"] == self.slot.tip.hex(), "changed journal")
        now = self.utc()
        record = encode(dict(data, utc=now))
        self.slot.observed(now, stage=data["stage"], point=state.checkpoint,
                           evidence=sha256(record).digest())
        self.reports.append((state.checkpoint, record))
        self.previous, self.pending = state, None
