"""Drive one NET-001-L run: setup, ten unchanged-state cases, N07b, N07a, N06, then the N08 outage.

One use, one thread, no retry. This file opens no socket, holds no key and
changes no firewall. The operator's Stand signs, sends, reads receipts, builds
the probes and owns the N08 barrier. The reviewed permit is checked by the
modules below; constructing this class authorizes nothing.

Any exception closes the journal, so no later call can be reserved or sent.
Files already written stay, and a second start in that directory is refused.
"""
from contextlib import suppress
from hashlib import sha256
import json
import os
from pathlib import Path

from adapters.bcp02.binding import Selection
from adapters.bcp02.codec import execution_header
from audit import STAGES
from base_cases import BASE, CASE_MS, FORMAT, REQUESTS, STATE_MODE, review_case
from bcp.wire import Reject, require
from decision import _create
from delivery_evidence import DeliveryEvidence
from outage_evidence import OutageEvidence
from reader import HERE, PROBE_SECONDS, READY_SECONDS
from registry_scope import RegistryRun
from review import encode, need
from runners.bcp02.common import run_id
from witness import WitnessHTTP, collect_stage, prefetch
from writer import RegistryWriter

STEP_SECONDS = 0.25
PREFETCH_SECONDS = 4
COLLECT_SECONDS = 20
# A probe expires 60 s after issue. Replace it early enough to survive proof collection.
PROBE_REUSE_MS = 20_000
LIMITS = json.loads((HERE / "protocol.json").read_bytes())["limits"]
# The base cases take their requests first. Every probe is one more request and at most one DATA attempt.
PROBES_MAX = LIMITS["logical_requests_max"] - REQUESTS
ATTEMPTS_MAX = LIMITS["data_attempts_max"] - PROBES_MAX


class Stand:
    """What the operator supplies. Every call is bounded and makes one attempt."""

    def recheck(self):
        """Finalized Checkpoint at which the three runtimes were just verified."""
        raise NotImplementedError

    def sign(self, call):
        """(signed type 2 bytes, independently obtained nonce) for these public fields."""
        raise NotImplementedError

    def send(self, signed):
        """Submit once and return the 32-byte hash acknowledged by the transport."""
        raise NotImplementedError

    def receipt(self, transaction):
        """JSON bytes of the receipt, or None while there is none."""
        raise NotImplementedError

    def publish(self, run):
        """(Publisher, {A, R, B} ports, a second LightAdapter with its own store)."""
        raise NotImplementedError

    def start_case(self, case):
        """Start A, R and B with empty journals and play the pinned F scenario of this case."""
        raise NotImplementedError

    def case_finished(self):
        """True once the scenario has ended and late frames have drained. Never waits."""
        raise NotImplementedError

    def stop_case(self):
        """Stop all nodes, also after a partial start. Return their closed evidence:
        (F events of A, R and B, {node: portable journal tables}, monotonic stop of R or None,
        {link: what its capture saw since the previous case}). See case_processes.py."""
        raise NotImplementedError

    def probe(self, stage, state):
        """Fresh Ethernet frame, allowed in this state, that the stage must refuse."""
        raise NotImplementedError

    def relay(self):
        """The AdapterCore of R, reading port R."""
        raise NotImplementedError

    def emitted(self):
        """Cumulative number of frames R has sent."""
        raise NotImplementedError

    def clock_trusted(self):
        raise NotImplementedError

    def rules(self):
        """SHA-256 of the canonical firewall rules, without counters."""
        raise NotImplementedError

    def raise_barrier(self):
        raise NotImplementedError

    def counters(self):
        """blocked_packets, emitted_frames and replacement_ids since the barrier."""
        raise NotImplementedError

    def lower_barrier(self):
        """Must be safe after a barrier that was raised only partly or not at all."""
        raise NotImplementedError

    def reachable(self):
        """(execution reachable, consensus reachable) after cleanup."""
        raise NotImplementedError


class Coordinator:
    """wall, monotonic and sleep share one clock domain with the publisher and ports."""

    def __init__(self, directory, envelope, *, reviewed, public_key, binding, wallets, keys, stand,
                 wall, monotonic, sleep, transport=None):
        self.directory, self.stand, self.binding = Path(directory), stand, binding
        self.reviewed = dict(reviewed)
        run_id(self.reviewed["run_id"])  # the nodes accept a narrower form than the permit; find out before sending
        self._permit = dict(envelope=envelope, reviewed=self.reviewed, public_key=public_key,
                            wallets=wallets, keys=keys)
        self.wall, self.monotonic, self.sleep = wall, monotonic, sleep
        self._transport = WitnessHTTP(binding.endpoint) if transport is None else transport
        self.slot = self.delivery = self.outage = self.run_scope = None
        self.publisher = self.ports = self._scout = None
        self.submissions, self._locations = [], []
        self._proofs, self._cache = b"[]", {}
        self._held, self._probes, self._ahead_ms = None, 0, None
        self.cases, self._attempts = [], 0
        self.barrier = "never raised"
        self.step = "new"

    def utc(self):
        return int(self.wall())

    def now_ms(self):
        return int(self.monotonic() * 1000)

    def run(self):
        """The whole order once. The result repeats the files; it is not a verdict on the stand."""
        need(self.step == "new", "used coordinator")
        try:
            self._setup()
            for case in BASE:
                self._case(case)
            for stage in STAGES[1:]:
                self._change(stage)
            self._outage()
            self.step = "end"
            return self._end("COMPLETED")
        except BaseException as err:
            # Close first. Reporting must never delay or replace the stop.
            self._close()
            with suppress(Exception):
                self._end("STOPPED", err)
            raise

    def _close(self):
        if self.slot is not None:
            self.slot.close()
        if self.delivery is not None:
            self.delivery.failed = True
        if self.outage is not None:
            self.outage.close()

    def _keep(self, name, data):
        """A new private file, synchronized. Never replace an earlier one."""
        fd = _create(self.directory, name)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)

    def _keep_report(self, stage, record):
        self._keep("report-" + stage, record)

    def _end(self, outcome, error=None):
        """Detached values for the later audit. Operator error text may hold secrets: keep its type only."""
        if self.slot is None:
            return None  # nothing was claimed here; the directory may belong to another run
        timeline = self.delivery and self.delivery.timeline
        result = dict(
            format="ipvx-net-001-l-coordinator-2", run_id=self.reviewed["run_id"], outcome=outcome,
            step=self.step, error=None if error is None else type(error).__name__,
            code=error.code if isinstance(error, Reject) else None,
            timeline=timeline and dict(phase=timeline.phase, failure=timeline.failure),
            checked=self._checked.encode().hex(), journal_tip=self.slot.tip.hex(),
            submissions=[tx.hex() for tx in self.submissions], cases=self.cases,
            reports=[dict(stage=stage, checkpoint=point.encode().hex(), sha256=evidence.hex())
                     for stage, (point, evidence) in zip(
                         STAGES, self.delivery.observations if self.delivery else ())],
            barrier=self.barrier, outage_tip=self.outage.tip.hex() if self.outage else None)
        self._keep("end", encode(result))
        return result

    # Registry calls

    def _setup(self):
        self.step = "recheck"
        self._checked = self.stand.recheck()
        self.step = "claim"
        self.slot = RegistryWriter(self.directory, clock=self.utc, checked=self._checked,
                                   binding=self.binding.fingerprint, **self._permit)
        for number in range(1, 22):
            self.step = f"setup call {number}"
            signed, nonce = self.stand.sign(self._next("setup"))
            handoff = self.slot.reserve(signed, nonce=nonce)
            self.submissions.append(handoff.transaction)
            self.slot.dispatch(handoff, self.stand.send)
            while (receipt := self.stand.receipt(handoff.transaction)) is None:
                self._before_deadline()
                self._read_ahead()
                self.sleep(STEP_SECONDS)
            self.slot.included(receipt)
            self._locate(handoff.transaction)
        self.step = "setup publication"
        height, block, _ = self.slot.last_inclusion
        self.run_scope = RegistryRun(now=self.utc(), binding=self.binding, setup=self.slot.setup_selection,
                                     block_number=height, block_hash=block, **self._permit)
        self.publisher, self.ports, self._scout = self.stand.publish(self.run_scope)
        adapter = self.publisher.port._reader.adapter
        need(self.publisher.port.registry_run is self.run_scope and self._scout is not adapter
             and self._scout.store is not adapter.store, "separate finality reader")
        window = self.now_ms() + round((self.reviewed["setup_deadline"] - self.wall()) * 1000)
        self.delivery = DeliveryEvidence(self.slot, publisher=self.publisher, window_ms=window,
                                         now_ms=self.now_ms, utc=self.utc, keep=self._keep_report)
        self._scout.on_finalized_head = self.delivery.finalized_head
        self._await_finality("setup")
        self.step = "experiment window"
        while self.utc() < self.reviewed["setup_deadline"] or self.now_ms() < window:
            self._idle()

    # Cases on the unchanged registry state

    def _case(self, case):
        """One F scenario. The file is synchronized before its outcome is judged."""
        self.step = case
        points = [self.delivery.previous.checkpoint]
        nodes = dict(zip("ARB", self.run_scope.selection.nfts, strict=True))
        started = self.now_ms()
        record = dict(format=FORMAT, case=case, run_id=self.reviewed["run_id"], state_mode=STATE_MODE,
                      journal=self.slot.tip.hex(), nodes=nodes, started_ms=started, finished_ms=None,
                      started_utc=self.utc(), events=None, journals=None, relay_stopped=None, captures=None,
                      profile=self.binding.profile.hex(),
                      signing_keys={role: self.delivery.previous.nodes[nft].signing_key.hex()
                                    for role, nft in nodes.items()})
        try:
            self.stand.start_case(case)
            while not self.stand.case_finished():
                self.delivery.timeline.advance(self.now_ms())
                need(self.now_ms() - started <= CASE_MS, "case deadline")
                self._idle()
                if self.delivery.previous.checkpoint != points[-1]:
                    points.append(self.delivery.previous.checkpoint)
            record["finished_ms"] = self.now_ms()
        except BaseException:
            # Keep the first failure. Still stop the nodes and store what they recorded.
            with suppress(Exception):
                self._close_case(record, points)
            raise
        raw = self._close_case(record, points)
        result = review_case(raw)
        self._attempts += result["data_attempts"]
        need(self._attempts <= ATTEMPTS_MAX, "data attempt limit")
        self.cases.append(dict(result, sha256=sha256(raw).hexdigest()))
        self.delivery.timeline.advance(self.now_ms())

    def _close_case(self, record, points):
        try:
            (record["events"], record["journals"], record["relay_stopped"],
             record["captures"]) = self.stand.stop_case()
        finally:
            raw = encode(dict(record, closed_ms=self.now_ms(), closed_utc=self.utc(),
                              checkpoints=[p.encode().hex() for p in points]))
            self._keep("case-" + record["case"], raw)
        return raw

    def _change(self, stage):
        self.step = stage + " signature"
        signed, nonce = self.stand.sign(self._next(stage))
        self.step = stage + " submission"
        handoff = self.delivery.reserve(signed, nonce=nonce)
        self.submissions.append(handoff.transaction)
        self.delivery.submit(handoff, self.stand.send)
        self.step = stage + " inclusion"
        while (receipt := self.stand.receipt(handoff.transaction)) is None:
            self._idle()
        self.delivery.included(receipt)
        self._locate(handoff.transaction)
        self.step = stage + " finality"
        self._held = None
        self._await_finality(stage)
        self.step = stage + " refusal"
        before = self.stand.emitted()
        self.delivery.refuse(self.stand.relay(), self._held[0], clock=self._instant,
                             emitted=lambda: self.stand.emitted() - before)

    def _next(self, stage):
        call = self.slot.next_call()
        need(call["stage"] == stage, "step order")
        return call

    def _locate(self, transaction):
        self._locations.append((*self.slot.last_inclusion, transaction))

    def _before_deadline(self):
        need(self.utc() < self.reviewed["setup_deadline"], "setup deadline")

    def _instant(self):
        return dict(now=self.utc(), monotonic=self.monotonic(), clock_trusted=self.stand.clock_trusted())

    # Finality and publication

    def _elapsed(self, since_ns, seconds):
        return since_ns is None or self.now_ms() * 1_000_000 >= since_ns + seconds * 1_000_000_000

    def _due(self):
        """Publisher.poll renews nothing before its next five-second probe."""
        return self._elapsed(self.publisher.port._reader._last_probe_ns, PROBE_SECONDS)

    def _opening(self):
        """The light client is ready and the publisher's next probe will read the full state."""
        reader = self.publisher.port._reader
        if reader._ready and not self._elapsed(reader._last_read_ns, READY_SECONDS):
            return False
        status, = self._scout.el.batch([("eth_syncing", [])], 3.0)
        require(status is False or type(status) is dict and bool(status), "STATE_UNAVAILABLE")
        return status is False

    def _head(self):
        return self._scout.read(Selection(), now=self.utc(),
                                clock_trusted=self.stand.clock_trusted()).view.latest.checkpoint

    def _until_due(self):
        while not self._due():
            self.sleep(STEP_SECONDS)

    def _idle(self):
        """Keep all three nodes on the current state while no publication is awaited."""
        if self._due():
            self.publisher.poll(clock_trusted=self.stand.clock_trusted())
            self._refresh()
        self.sleep(STEP_SECONDS)

    def _refresh(self):
        return self.delivery.refresh(selection=self.run_scope.selection, ports=self.ports)

    def _await_finality(self, stage):
        """In one ready window: probe, finalized point, proofs, publication, first reads.

        The probe comes first because the nodes serve their last state for only
        six seconds after a publisher probe. One probe per full read keeps the
        run within the request limit of the protocol.
        """
        height, block, _ = self.slot.last_inclusion
        change, supplied = stage != "setup", False
        while True:
            if not change:
                self._before_deadline()
            opening = self._opening()
            if opening:
                if change:
                    self._hold(stage)
                if not supplied:
                    head = self._head()
                    if head.number >= height:
                        self._prove(stage, head, height, block)
                        supplied = True
                self._until_due()
            if (change and self._due()) or (opening and supplied):
                source = self.delivery if change else self.publisher
                point = source.poll(clock_trusted=self.stand.clock_trusted())
                if self.run_scope.stage == stage:
                    self.delivery.read(self._journal(), stage=stage, point=point,
                                       selection=self.run_scope.selection, ports=self.ports)
                    self._locations = []
                    return
                if change:
                    self._refresh()
            if not supplied:
                self._read_ahead()
            self.sleep(STEP_SECONDS)

    def _hold(self, stage):
        """Keep one unsent probe that is still valid when the change arrives."""
        state = self.delivery.previous
        if self._held is not None:
            _, point, at = self._held
            if point == state.checkpoint and self.now_ms() - at < PROBE_REUSE_MS:
                return
        need(self._probes < PROBES_MAX, "request limit")
        self._probes += 1
        at = self.now_ms()
        self._held = self.stand.probe(stage, state), state.checkpoint, at

    def _journal(self):
        return (self.directory / (self.reviewed["run_id"] + ".jsonl")).read_bytes()

    def _prove(self, stage, head, height, block):
        self._proofs = collect_stage(self.binding, head, self._locations, previous=self._proofs,
                                     timeout=COLLECT_SECONDS, transport=self._transport, cache=self._cache)
        self._keep("proofs-" + stage, self._proofs)
        self.run_scope.expect(stage, height, block, anchor=head)
        self.run_scope.supply(raw=self._journal(), tip=self.slot.tip, proofs=self._proofs,
                              checked=self._checked, observations=self.delivery.observations,
                              submissions=self.submissions)

    def _read_ahead(self):
        """Fill the cache below the newest block. Nothing here is evidence, so a miss is not a failure."""
        now = self.now_ms()
        if not self._locations or (self._ahead_ms is not None and now - self._ahead_ms < PROBE_SECONDS * 1000):
            return
        self._ahead_ms = now
        with suppress(Reject):
            block, = self._transport.batch([("eth_getBlockByNumber", ["latest", False])], PREFETCH_SECONDS)
            require(type(block) is dict, "STATE_UNAVAILABLE")
            try:
                head, _ = execution_header(block)
            except (KeyError, TypeError, ValueError):
                return
            if head.number < self._locations[-1][0]:
                return
            prefetch(self.binding, head, self._locations, cache=self._cache,
                     timeout=PREFETCH_SECONDS, transport=self._transport)

    # N08

    def _outage(self):
        self.step = "N08 baseline"
        self.outage = OutageEvidence(self.directory, self.delivery, ports=self.ports,
                                     selection=self.run_scope.selection)
        rules = self.stand.rules()
        self._until_due()
        self.publisher.poll(clock_trusted=self.stand.clock_trusted())
        point = self._refresh().checkpoint
        self.outage.baseline(rules=rules)
        try:
            self.step, self.barrier = "N08 barrier", "unconfirmed"
            self.stand.raise_barrier()
            self.step = "N08 required read"
            self.outage.required(self.stand.counters)
            self.step = "N08 expiry"
            while self.utc() <= point.timestamp + 1800:
                self.sleep(STEP_SECONDS)
            self.outage.expired(self.stand.counters)
        except BaseException:
            # Keep the first failure and its step. Still take down the barrier and record what is left.
            with suppress(Exception):
                self._cleanup()
            raise
        self.step = "N08 cleanup"
        self._cleanup()

    def _cleanup(self):
        """Lower the barrier once, then record one observation even if part of it is missing."""
        rules, reached, first = None, (None, None), None
        try:
            self.stand.lower_barrier()
            self.barrier = "lowered"
        except Exception as err:
            first = err
        try:
            rules = self.stand.rules()
            execution, consensus = self.stand.reachable()
            reached = execution, consensus
        except Exception as err:
            first = first or err
        self.outage.restored(rules=rules, execution_reachable=reached[0], consensus_reachable=reached[1])
        if first is not None:
            raise first
