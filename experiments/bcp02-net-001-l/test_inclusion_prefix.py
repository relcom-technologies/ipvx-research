"""Exercise the pending proof gate before every publication in a local EVM.

The full writer path uses two ephemeral test signers and 50-gas envelopes.
The separate modeled fixture retains artificial senders for negative cases.
Both use synthetic blocks, local EVM calls and offline packet delivery.
"""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import socket
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from adapters.bcp02.codec import hexdata, hx, keccak256
from adapters.bcp02.store import Store
from audit import ROOT, STAGES, audit, audit_prefix, prepare, prepare_prefix
from bcp import build
from bcp.wire import Checkpoint, Reject
from decision import Decision, check_copy
from delivery_evidence import DeliveryEvidence
from outage_evidence import OutageEvidence, review_outage
from publication_budget import bench, SECOND
from reader import recheck_deployment
from registry_scope import RegistryRun
from witness import collect_stage
from review import encode
from selected_packets import exercise
from state_pipe import PipePort
from test_audit import NODE, repack
from test_decision import inputs
from test_registry_scope import arguments, capture, replica
from timeline import TimelineError
from writer import RegistryWriter


# Test process only. Keep the sender map out of the audit input and verifier.
MODEL = """
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { mock } from 'node:test';
import { checkPrefix, checkStages } from './experiments/bcp02-net-001-l/audit.mjs';
const require = createRequire(new URL('./contracts/bcp02/package.json', import.meta.url));
const { Transaction } = require('ethers');
const { request, proofs, senders } = JSON.parse(readFileSync(0, 'utf8'));
const getter = mock.getter(Transaction.prototype, 'from', function () { return senders[this.hash]; });
if (proofs.length < 24) await assert.rejects(checkStages(request, proofs));
const verify = process.argv[1] === "closed" ? checkStages : checkPrefix;
const result = await verify(request, proofs);
assert.equal(getter.mock.calls.length, proofs.length);
process.stdout.write(JSON.stringify(result));
"""


class PrefixPublication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = capture()

    def setUp(self):
        self.configure(self.fixture)

    def configure(self, fixture, *, signed=False):
        self.data = deepcopy(fixture)
        self.signed = signed
        self.chain = replica(self.data)
        self.args = arguments(self.data, self.chain, budget=1050 if signed else 550)
        self.delivery = None
        self.submissions, self.proved = [], []
        self.checked = self.chain.points[0]

    def start(self, *, modeled=True):
        self.review = {k: self.args[k] for k in ("envelope", "reviewed", "public_key")}
        self.review["binding"] = self.chain.binding.fingerprint
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / "public-fixture.jsonl"
        self.external = dict(self.review, keys=self.data["keys"], wallets=self.data["wallets"])
        if self.signed:
            self.now = self.args["now"]
            self.slot = RegistryWriter(root, clock=lambda: self.now, checked=self.checked, **self.external)
        else:
            self.slot = Decision(root, now=self.args["now"], checked=self.checked, **self.review)
        self.addCleanup(self.slot.close)
        if self.signed:
            self.record_calls(21, 3)
            height, block, _ = self.slot.last_inclusion
            self.args.update(setup=self.slot.setup_selection, block_number=height, block_hash=block)
        self.run_scope = RegistryRun(**self.args)
        self.lab = self.enterContext(bench(registry=self.chain, registry_run=self.run_scope))
        if self.signed:
            def verified_head(point):
                if self.delivery is not None:
                    self.delivery.finalized_head(point)
                    if self.delivery.timeline.phase == "accepted":
                        # Simulate the remaining contract reads and proof processing.
                        self.lab.tick += 180 * (SECOND // 1000)
            self.lab.adapter.on_finalized_head = verified_head
        if modeled and not self.signed:
            run = subprocess.run

            def trial(command, **options):
                closed = command[-1] != "--prefix"
                suffix = [] if closed else ["--prefix"]
                self.assertEqual(command, NODE+["experiments/bcp02-net-001-l/audit.mjs"]+suffix)
                self.assertTrue(0 < options["timeout"] <= (90 if closed else 6))
                packet = json.loads(options["input"])
                self.assertEqual(set(packet), {"proofs", "request"})
                if not closed:
                    self.proved.append(len(packet["proofs"]))
                options["input"] = encode(dict(packet, senders=self.data["senders"]))
                return run(NODE+["--input-type=module", "-e", MODEL, "closed" if closed else "prefix"], **options)

            self.enterContext(patch("audit.subprocess.run", side_effect=trial))
        return self.lab

    @property
    def observations(self):
        return [] if self.delivery is None else self.delivery.observations

    def milliseconds(self):
        return self.lab.tick // (SECOND // 1000)

    def record_calls(self, count, lead):
        fee = int(self.data["fee"])
        for call in self.data["calls"][len(self.submissions):count]:
            tx, stamp = hexdata(call["hash"]), call["stamp"]
            if self.signed:
                self.now = stamp-lead
                handoff = self.slot.reserve(hexdata(call["raw"]), nonce=call["nonce"])
                self.assertEqual(handoff.transaction, tx)
                self.submissions.append(handoff.transaction)
                self.now = stamp+1
                self.slot.included(encode(call["rpc"]))
            else:
                self.slot.reserve(stamp-lead, stage=call["stage"], transaction=tx, gas=50, fee_per_gas=fee)
                self.submissions.append(tx)
                self.slot.included(stamp+1, transaction=tx, receipt=hexdata(call["receipt"]),
                                   gas_used=20, gas_price=fee, status=1)

    def measured_change(self, index, advance):
        """Use the same monotonic clock as the reader and relay; never convert journal UTC."""
        call = self.data["calls"][19+index]
        lead = self.lead_seconds if index > 2 else 3
        stamp = (call["stamp"]-self.lab.epoch)*SECOND
        advance(stamp-lead*SECOND)
        self.now = self.lab.wall()
        handoff = self.delivery.reserve(hexdata(call["raw"]), nonce=call["nonce"])
        advance(self.lab.tick + 1250*(SECOND//1000))
        self.now = self.lab.wall()

        # One local datagram crosses the kernel. The peer hashes the bytes it
        # received. Both endpoints are private to the test and have no RPC.
        left, right = socket.socketpair(type=socket.SOCK_DGRAM)
        with left, right:
            for endpoint in (left, right):
                endpoint.settimeout(1)

            def send(signed):
                self.assertEqual(left.send(signed), len(signed))
                received = right.recv(131072)
                self.assertEqual(received, hexdata(call["raw"]))
                self.assertEqual(right.send(keccak256(received)), 32)
                self.lab.tick += 125*(SECOND//1000)
                return left.recv(33)

            self.submissions.append(self.delivery.submit(handoff, send))
        advance(stamp+SECOND+80*(SECOND//1000))
        self.now = self.lab.wall()
        self.delivery.included(encode(call["rpc"]))

    def cut(self, index):
        """Stop at included. No next call and no report for this stage."""
        count = 20+index
        self.record_calls(count, self.lead_seconds if index > 2 else 3)
        raw = self.path.read_bytes()
        rows = check_copy(raw, self.slot.tip)
        self.assertEqual(len(rows), (43, 46, 49, 52)[index-1])
        self.assertEqual(rows[-1]["event"], "included")
        cp = self.chain.points[index]
        self.lab.tick = (cp.timestamp-self.chain.points[1].timestamp)*SECOND
        self.chain.head, self.lab.head = index, cp
        if "rpcBlock" in self.data["calls"][0]:
            calls = self.data["calls"]
            first = 0 if index == 1 else count-1
            targets = [(101+i, hexdata(calls[i]["block"]), 0, self.submissions[i])
                       for i in range(first, count)]
            self.collected = collect_stage(self.chain.binding, cp, targets, timeout=90,
                                           previous=getattr(self, "collected", b"[]"), transport=self)
            self.assertEqual(json.loads(self.collected), self.data["proofs"][:count])
            proofs = self.collected
        else:
            proofs = encode(self.data["proofs"][:count])
        return dict(raw=raw, tip=self.slot.tip, checked=self.checked,
                    submissions=list(self.submissions), observations=list(self.observations), proofs=proofs)

    def batch(self, requests, timeout):
        self.assertGreater(timeout, 0)
        (method, params), = requests
        call = self.data["calls"][int(params[0], 16)-101]
        if method == "eth_getBlockReceipts":
            self.assertEqual(len(params), 1)
            return [[call["rpc"]]]
        self.assertEqual((method, params[1]), ("eth_getBlockByNumber", True))
        return [call["rpcBlock"]]

    lead_seconds = 300

    def publish(self, index):
        cp = self.chain.points[index]
        lab = self.lab
        raw = self.path.read_bytes()
        if index == 1:
            window = (self.args["reviewed"]["setup_deadline"] - lab.epoch) * 1000
            self.delivery = DeliveryEvidence(self.slot, publisher=lab.sender, window_ms=window,
                                             now_ms=self.milliseconds, utc=lab.wall)
        elif not self.signed:
            self.delivery.transition(raw, block=self.run_scope._pending[0], point=cp, epoch=lab.epoch)
        if self.signed and index > 1:
            self.assertEqual(self.delivery.poll(clock_trusted=True), cp)
            lab.tick += 250*(SECOND//1000)
        else:
            self.assertEqual(lab.sender.poll(clock_trusted=True), cp)
        self.assertEqual(self.run_scope.stage, STAGES[index-1])
        return self.delivery.read(raw, stage=self.run_scope.stage, point=cp,
                                  selection=lab.scope, ports=lab.ports)

    def accepted(self, index):
        cp = self.chain.points[index]
        evidence = self.cut(index)
        if index > 1 and not self.signed:
            self.run_scope.expect(STAGES[index-1], cp.number, cp.block_hash)
        self.run_scope.supply(**evidence)
        return self.publish(index)

    def rejected(self, reason):
        lab = self.lab
        previous = self.run_scope.stage
        prior = lab.source._tip
        with self.assertRaisesRegex(Reject, reason):
            lab.sender.poll(clock_trusted=True)
        self.assertEqual(self.run_scope.stage, previous)
        self.assertEqual(lab.source._tip, prior)
        self.assertIsNone(lab.sender._key)
        # A signed error is itself committed to all readers. No new
        # snapshot can be served and no later issuance can reuse the key.
        self.assertEqual([lab.read(p) for p in lab.ports.values()], [reason]*3)
        self.assertEqual([p._latest.checkpoint if p._latest else None for p in lab.ports.values()],
                         [prior]*3)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            lab.sender.poll(clock_trusted=True)
        self.assertEqual(check_copy(self.path.read_bytes(), self.slot.tip)[-1]["event"], "included")

    def test_receipt_seen_after_finalized_head_cannot_complete_case(self):
        self.configure(capture("--writer"), signed=True)

        def late_receipt(index, advance):
            send = self.delivery.submit

            def observe_head_first(handoff, transport):
                tx = send(handoff, transport)
                # The verified-head callback has already seen the receipt block.
                self.delivery.finalized_head(self.chain.points[index])
                return tx

            with patch.object(self.delivery, "submit", side_effect=observe_head_first):
                self.measured_change(index, advance)

        with self.assertRaisesRegex(ValueError, "finalized head already seen before receipt"):
            exercise(self, complete=True, before_ready=late_receipt)
        self.assertTrue(self.delivery.failed)
        self.assertEqual(len(self.delivery.reports), 1)
        self.assertEqual(check_copy(self.path.read_bytes(), self.slot.tip)[-1]["event"], "included")
        with self.assertRaisesRegex(ValueError, "closed journal"):
            self.slot.next_call()

    def test_packets_across_four_audited_publications(self):
        self.configure(capture("--witness"), signed=True)
        exercise(self, complete=True, before_ready=self.measured_change)
        self.assertEqual(self.slot.setup_selection, self.data["selection"])
        complete = prepare(self.path.read_bytes(), tip=self.slot.tip, checked=self.checked,
                           observations=self.observations, submissions=self.submissions, **self.external)
        self.assertEqual(len(complete["anchors"]), 4)
        raw = self.path.read_bytes()
        rows = check_copy(raw, self.slot.tip)
        self.assertEqual(len(rows), 53)
        closed = audit(raw, self.collected, tip=self.slot.tip, checked=self.checked,
                       observations=self.observations, submissions=self.submissions, **self.external)
        self.assertEqual((closed["calls"], closed["stages"]), (24, 4))
        evidence = []
        for pos, (point, record) in zip((43, 46, 49, 52), self.delivery.reports, strict=True):
            row = rows[pos]
            data = json.loads(record)
            self.assertEqual(record, encode(data))
            self.assertEqual(data["tip"], row["previous"])
            self.assertEqual(data["transaction"], rows[pos-1]["transaction"])
            self.assertEqual(data["checkpoint"], point.encode().hex())
            self.assertEqual(data["utc"], row["utc"])
            self.assertEqual(sha256(record).hexdigest(), row["evidence"])
            evidence.append(data)
        self.assertNotIn("reason", evidence[0])
        for point, record, delay in zip(self.chain.points[2:], evidence[1:], (2830, 299830, 299830), strict=True):
            self.assertEqual((record["inclusion_height"], record["inclusion_hash"]), (point.number, point.block_hash.hex()))
            self.assertEqual(record["timing_source"], "transport-and-reader")
            self.assertEqual(record["submitted_ms"]-record["reserved_ms"], 1250)
            self.assertEqual(record["acknowledged_ms"]-record["submitted_ms"], 125)
            self.assertEqual(record["included_ms"]-record["submitted_ms"], delay)
            self.assertEqual(record["accepted_ms"]-record["finalized_ms"], 180)
            self.assertEqual(record["observed_ms"]-record["accepted_ms"], 250)
        self.assertEqual([(e["stage"], e["kind"], e["reason"], e["relay"], e["forbidden_frames"],
                           e["rejected_ms"]-e["observed_ms"], e["l1_ms"]) for e in evidence[1:]], [
            ("N07b", 6, "POLICY_DENIED", 5, 0, 20_000, 422_180),
            ("N07a", 5, "POLICY_DENIED", 5, 0, 750, 699_930),
            ("N06", 5, "KEY_REVOKED", 5, 0, 1_250, 700_430)])
        self.assertEqual(self.delivery.timeline.phase, "outage")
        self.assertEqual(self.delivery.timeline.advance(self.milliseconds()), 1_014_140)
        # Replacing a detached report with a digest of a call alone must fail.
        bad = self.observations
        bad[-1] = (point, sha256(encode(self.data["calls"][-1])).digest())
        with self.assertRaisesRegex(ValueError, "journal fields"):
            prepare(raw, tip=self.slot.tip, checked=self.checked, observations=bad,
                    submissions=self.submissions, **self.external)

    def stopped(self, count):
        rows = check_copy(self.path.read_bytes(), self.slot.tip)
        self.assertTrue(self.delivery.failed)
        self.assertEqual(len(self.delivery.reports), count-21)
        self.assertEqual((rows[-1]["event"], rows[-2]["call"]), ("included", count))
        with self.assertRaisesRegex(ValueError, "closed journal"):
            self.slot.reserve(self.lab.wall(), stage="N07a", transaction=b"x"*32, gas=50,
                              fee_per_gas=int(self.data["fee"]))

    def start_outage(self, **options):
        """Close the three changes, then claim the N08 record before its barrier."""
        exercise(self, complete=True, **options)
        lab = self.lab
        self.assertEqual([lab.read(port) for port in lab.ports.values()], ["ACCEPT"]*3)
        self.baseline_rules = sha256(b"local test policy").digest()
        self.outage = OutageEvidence(self.path.parent, self.delivery, ports=lab.ports, selection=lab.scope)
        self.addCleanup(self.outage.close)
        self.outage.baseline(rules=self.baseline_rules)
        return lab, self.delivery.timeline

    def outage_record(self):
        path, = self.path.parent.glob("n08-*.jsonl")
        raw = path.read_bytes()
        return raw, check_copy(raw, self.outage.tip)

    def test_one_required_read_after_three_changes_can_still_succeed(self):
        lab, timeline = self.start_outage()
        self.assertEqual(self.proved, [21, 22, 23, 24])
        before = self.path.read_bytes()
        # Explicit synthetic observations. The fixture has no network or firewall.
        nothing = dict(blocked_packets=0, emitted_frames=0, replacement_ids=0)
        with patch.object(lab.sender, "poll", wraps=lab.sender.poll) as poll:
            with self.assertRaisesRegex(TimelineError, "first outage read returned data"):
                self.outage.required(lambda: nothing)
            with self.assertRaisesRegex(ValueError, "unexpected required"):
                self.outage.required(lambda: nothing)
            poll.assert_called_once_with(clock_trusted=True, barrier=True)
        self.outage.restored(rules=self.baseline_rules, execution_reachable=True, consensus_reachable=True)
        self.assertTrue(timeline.recovery.verified)
        self.assertEqual(timeline.first_outage_read.blocked_packets, 0)
        self.assertNotEqual(timeline.phase, "finished")
        _, rows = self.outage_record()
        self.assertEqual([row["event"] for row in rows], ["baseline", "required", "restored"])
        self.assertEqual(rows[1]["answers"], dict.fromkeys(("reader", "R", "A", "B"), "AVAILABLE"))
        self.assertEqual(rows[0]["checkpoint"], lab.head.encode().hex())
        self.assertEqual(self.path.read_bytes(), before)

    def test_one_failed_required_read_then_expiry_on_all_three_ports(self):
        self.configure(capture("--writer"), signed=True)
        lab, timeline = self.start_outage(before_ready=self.measured_change)
        before = self.path.read_bytes()
        counted = dict(blocked_packets=1, emitted_frames=0, replacement_ids=0)
        with patch.object(lab.registry, "exchange", side_effect=Reject("STATE_UNAVAILABLE")) as source:
            self.outage.required(lambda: counted)
            self.assertEqual(source.call_count, 1)
            lab.tick = (lab.head.timestamp + 1800 - lab.epoch) * SECOND
            self.assertEqual([lab.read(p) for p in lab.ports.values()], ["STATE_UNAVAILABLE"]*3)
            lab.tick += SECOND
            self.outage.expired(lambda: counted)
            self.assertEqual(source.call_count, 1)
        self.outage.restored(rules=self.baseline_rules, execution_reachable=True, consensus_reachable=True)
        self.assertTrue(timeline.recovery.verified)
        self.assertEqual(timeline.phase, "finished")
        self.assertEqual(self.path.read_bytes(), before)
        # Rebuild the same outcome from the retained files alone.
        raw, rows = self.outage_record()
        self.assertEqual([set(row["answers"].values()) for row in rows[:3]],
                         [{"AVAILABLE"}, {"STATE_UNAVAILABLE"}, {"STATE_STALE"}])
        self.assertEqual(review_outage(raw, self.outage.tip, journal=before, journal_tip=self.slot.tip,
                                       reports=[record for _, record in self.delivery.reports]),
                         dict(phase="finished", failure=None, first_answer="STATE_UNAVAILABLE",
                              recovery_verified=True))

    def test_refusal_one_ms_late_never_opens_next_transaction(self):
        with self.assertRaisesRegex(TimelineError, "first rejection deadline"):
            exercise(self, complete=True, delays_ms=(20_001, 750, 1250))
        self.stopped(22)
        self.assertEqual(self.delivery.timeline.measurements, [])

    def test_original_short_submission_lead_exceeds_active_budget(self):
        # The same blocks with all three submissions just 3 s before their
        # modeled block consume 1603 active seconds before the last refusal.
        self.lead_seconds = 3
        with self.assertRaisesRegex(TimelineError, "active limit"):
            exercise(self, complete=True)
        self.stopped(24)

    def test_forward_after_refusal_keeps_mutation_pending(self):
        refuse = DeliveryEvidence.refuse

        def counted(driver, relay, frame, **kwargs):
            kwargs["emitted"] = lambda: 1
            return refuse(driver, relay, frame, **kwargs)

        with patch.object(DeliveryEvidence, "refuse", counted):
            with self.assertRaisesRegex(TimelineError, "forbidden forwarding"):
                exercise(self, complete=True)
        self.stopped(22)

    def test_missing_state_cannot_count_as_policy_denial(self):
        refuse = DeliveryEvidence.refuse

        def unavailable(driver, relay, frame, **kwargs):
            with patch.object(relay.adapter, "read", side_effect=Reject("STATE_UNAVAILABLE")):
                return refuse(driver, relay, frame, **kwargs)

        with patch.object(DeliveryEvidence, "refuse", unavailable):
            with self.assertRaisesRegex(TimelineError, "wrong refusal"):
                exercise(self, complete=True)
        self.stopped(22)

    def test_one_port_cannot_confirm_all_three_reads(self):
        lab = self.start()
        lab.ports["B"] = lab.ports["R"]
        with self.assertRaisesRegex(ValueError, "three receivers"):
            self.accepted(1)
        self.stopped(21)

    def test_first_observation_is_recorded_for_every_node(self):
        """R, A and B read one publication at different instants on the shared clock."""
        read, port_read = DeliveryEvidence.read, PipePort.read
        expected = []

        def staggered(driver, raw, **kwargs):
            names = {id(port): name for name, port in kwargs["ports"].items()}
            seen = {}

            def slow(port, *args, **options):
                name = names[id(port)]
                self.lab.tick += dict(R=0, A=40, B=70)[name]*(SECOND//1000)
                bundle = port_read(port, *args, **options)
                seen[name] = self.milliseconds()
                return bundle

            with patch.object(PipePort, "read", slow):
                state = read(driver, raw, **kwargs)
            expected.append(seen)
            return state

        # Leave room for the later reads inside the 20 s limit counted from R.
        with patch.object(DeliveryEvidence, "read", staggered):
            exercise(self, complete=True, delays_ms=(19_000, 750, 1250))
        records = [json.loads(record) for _, record in self.delivery.reports]
        self.assertEqual([r.get("observations_ms") for r in records], expected)
        for record in records:
            seen = record["observations_ms"]
            self.assertEqual((seen["A"]-seen["R"], seen["B"]-seen["A"]), (40, 70))
        # The deadline still starts at R, before the later reads at A and B.
        self.assertEqual([r["observations_ms"]["R"] for r in records[1:]],
                         [r["observed_ms"] for r in records[1:]])

    def test_second_read_cannot_restart_deadline(self):
        read = DeliveryEvidence.read

        def prior(driver, raw, **kwargs):
            if kwargs["stage"] == "N07b":
                kwargs["ports"]["R"].read(self.lab.scope, now=self.lab.wall(), clock_trusted=True)
                self.lab.tick += SECOND // 1000
            return read(driver, raw, **kwargs)

        with patch.object(DeliveryEvidence, "read", prior):
            with self.assertRaisesRegex(ValueError, "already observed"):
                exercise(self, complete=True)
        self.stopped(22)

    def test_reissued_point_cannot_restart_deadline(self):
        read = DeliveryEvidence.read

        def reissued(driver, raw, **kwargs):
            if kwargs["stage"] == "N07b":
                relay = kwargs["ports"]["R"]
                first = relay.read(self.lab.scope, now=self.lab.wall(), clock_trusted=True)
                self.assertEqual(first.view.latest.checkpoint, kwargs["point"])
                self.lab.tick += SECOND // 1000
                self.assertEqual(driver.publisher.poll(clock_trusted=True), kwargs["point"])
                self.assertEqual(driver.publisher.publication_number, relay.publication_number + 1)
            return read(driver, raw, **kwargs)

        with patch.object(DeliveryEvidence, "read", reissued):
            with self.assertRaisesRegex(ValueError, "already observed"):
                exercise(self, complete=True)
        self.stopped(22)
        self.assertEqual(self.delivery.timeline.measurements, [])

    def test_another_publisher_cannot_confirm_the_same_snapshot(self):
        lab = self.start()
        inputs = self.cut(1)
        self.run_scope.supply(**inputs)
        other_run = RegistryRun(**self.args)
        other_run.supply(**inputs)
        read = DeliveryEvidence.read

        def mixed(driver, raw, **kwargs):
            with bench(registry=replica(self.data), registry_run=other_run) as other:
                self.assertEqual(other.sender.poll(clock_trusted=True), kwargs["point"])
                self.assertEqual(other.sender.publication_number, lab.sender.publication_number)
                self.assertNotEqual(other.sender.public, lab.sender.public)
                kwargs["ports"] = dict(lab.ports, B=other.ports["B"])
                return read(driver, raw, **kwargs)

        with patch.object(DeliveryEvidence, "read", mixed):
            with self.assertRaisesRegex(ValueError, "three receivers"):
                self.publish(1)
        self.stopped(21)

    def test_signed_receipt_already_denied_by_previous_policy(self):
        original = build.packet

        def over_limit(*args, **kwargs):
            if args[1] == 6 and args[7] == h("receipt before withdrawal"):
                kwargs["max_hops"] = 3
            return original(*args, **kwargs)

        from integration.bcp02.tests.cycle_fixture import h
        with patch.object(build, "packet", side_effect=over_limit):
            with self.assertRaisesRegex(Reject, "POLICY_DENIED"):
                exercise(self, complete=True)
        self.stopped(22)

    def later(self, *, broken=False, wrong_receipt=False):
        self.start()
        self.accepted(1)
        included = self.chain.points[2]
        receipt_hash = b"w"*32 if wrong_receipt else included.block_hash
        self.run_scope.expect("N07b", included.number, receipt_hash)
        sample = self.data["later"]
        head = sample["anchor"]
        cp = Checkpoint(head["blockNumber"], hexdata(head["blockHash"]),
                        hexdata(head["stateRoot"]), head["timestamp"])
        self.assertEqual((included.number, cp.number), (122, 130))
        self.assertEqual(cp.timestamp-included.timestamp, 96)
        self.chain.points[2:] = [cp]
        self.chain.el[hx(cp.block_hash)] = dict(number=hex(cp.number), hash=hx(cp.block_hash),
            stateRoot=hx(cp.state_root), timestamp=hex(cp.timestamp),
            parentHash=sample["parent"])
        self.chain.states[hx(cp.block_hash)] = self.chain.states[hx(included.block_hash)]
        # The coordinator reads this point first, through its own adapter and store.
        self.lab.tick = (cp.timestamp-self.chain.points[1].timestamp)*SECOND
        self.chain.head = 2
        with closing(Store(":memory:", self.chain.binding.fingerprint)) as store:
            self.assertEqual(recheck_deployment(self.chain.binding, store, clock_trusted=True,
                                                now=self.lab.wall), cp)
        self.run_scope.expect("N07b", included.number, receipt_hash, anchor=cp)
        self.data["proofs"][21] = sample["broken" if broken else "evidence"]
        cut = self.cut(2)
        self.run_scope.supply(**cut)
        with self.assertRaisesRegex(ValueError, "unexpected evidence"):
            self.run_scope.supply(**cut)

    def test_prove_receipt_through_eight_descendants(self):
        self.later()
        self.assertEqual(self.publish(2).checkpoint.number, 130)
        self.assertEqual(check_copy(self.path.read_bytes(), self.slot.tip)[-1]["event"], "included")
        with self.assertRaisesRegex(ValueError, "outstanding evidence"):
            self.slot.reserve(self.lab.wall(), stage="N07a", transaction=b"x"*32, gas=50,
                              fee_per_gas=int(self.data["fee"]))
        self.assertEqual(self.proved, [21, 22])

    def test_changed_intermediate_header_stops_all_three_nodes(self):
        self.later(broken=True)
        self.rejected("STATE_CONFLICT")
        self.assertEqual(self.proved, [21, 22])

    def test_real_verifier_refuses_modeled_senders(self):
        self.start(modeled=False)
        self.run_scope.supply(**self.cut(1))
        self.rejected("STATE_CONFLICT")

    def test_manual_anchor_without_proofs_never_publishes(self):
        self.start()
        self.cut(1)
        self.rejected("STATE_UNAVAILABLE")
        self.assertEqual(self.proved, [])

    def test_prior_journal_bytes_must_be_continuous(self):
        self.start()
        self.accepted(1)
        cp = self.chain.points[2]
        self.run_scope.expect("N07b", cp.number, cp.block_hash)
        cut = self.cut(2)
        rows = check_copy(cut["raw"], cut["tip"])
        rows[1]["utc"] -= 1
        cut["raw"], cut["tip"] = repack(rows)
        self.run_scope.supply(**cut)
        self.rejected("STATE_CONFLICT")
        self.assertEqual(self.proved, [21])

    def test_prior_observation_must_be_the_published_point(self):
        self.start()
        self.accepted(1)
        cp = self.chain.points[2]
        self.run_scope.expect("N07b", cp.number, cp.block_hash)
        cut = self.cut(2)
        old, evidence = cut["observations"][0]
        point = replace(old, state_root=b"w"*32)
        cut["observations"] = [(point, evidence)]
        rows = check_copy(cut["raw"], cut["tip"])
        rows[43]["checkpoint"] = point.encode().hex()
        cut["raw"], cut["tip"] = repack(rows)
        self.run_scope.supply(**cut)
        self.rejected("STATE_CONFLICT")
        self.assertEqual(self.proved, [21])

    def test_prefix_and_closed_audit_have_separate_boundaries(self):
        self.start()
        args = dict(self.external, **self.cut(1))
        proofs = args.pop("proofs")
        cp, now = self.lab.head, self.lab.wall()
        with self.assertRaisesRegex(ValueError, "incomplete audit"):
            prepare(**args)
        for when in (cp.timestamp, self.args["reviewed"]["setup_deadline"], True):
            with self.assertRaises(ValueError):
                prepare_prefix(**args, candidate=cp, now=when)
        for bad in (dict(observations=[(cp, b"x"*32)]), dict(submissions=args["submissions"][:-1]),
                    dict(tip=b"q"*32), dict(submissions=args["submissions"][:-1]+[b"t"*32])):
            with self.assertRaises(ValueError):
                prepare_prefix(**(args | bad), candidate=cp, now=now)
        with self.assertRaisesRegex(ValueError, "proof count"):
            audit_prefix(**args, proofs=encode(self.data["proofs"]), candidate=cp, now=now, timeout=1)
        self.assertEqual(len(json.loads(proofs)), 21)
        self.assertEqual(self.proved, [])

    def test_timeout_terminates_without_reissuing(self):
        self.start()
        self.run_scope.supply(**self.cut(1))
        with patch("audit.subprocess.run", side_effect=subprocess.TimeoutExpired("node", 6)):
            self.rejected("STATE_UNAVAILABLE")

    def test_proof_time_is_charged_to_original_publication(self):
        lab = self.start()
        self.run_scope.supply(**self.cut(1))

        def slow(**kwargs):
            result = audit_prefix(**kwargs)
            lab.tick += 6*SECOND+1
            return result

        with patch("registry_scope.audit_prefix", side_effect=slow):
            self.rejected("STATE_UNAVAILABLE")

    def test_receipt_report_cannot_predate_first_publication(self):
        self.start()
        self.accepted(1)
        cp = self.chain.points[2]
        self.run_scope.expect("N07b", cp.number, cp.block_hash)
        cut = self.cut(2)
        rows = check_copy(cut["raw"], cut["tip"])
        self.assertEqual(rows[43]["event"], "observed")
        rows[43]["utc"] -= 1
        cut["raw"], cut["tip"] = repack(rows)
        self.run_scope.supply(**cut)
        self.rejected("STATE_CONFLICT")
        self.assertEqual(self.proved, [21])

    def test_declared_inclusion_must_be_the_proven_block(self):
        self.later(wrong_receipt=True)
        self.rejected("STATE_CONFLICT")
        self.assertEqual(self.proved, [21, 22])

    def test_proof_missing_after_setup_keeps_original_refusal(self):
        lab = self.start()
        self.accepted(1)
        cp = self.chain.points[2]
        self.run_scope.expect("N07b", cp.number, cp.block_hash)
        self.cut(2)
        self.rejected("STATE_UNAVAILABLE")
        self.assertEqual(lab.read(lab.source), "STATE_UNAVAILABLE")
        self.assertEqual(self.proved, [21])

    def test_busy_before_setup_ends_at_the_exclusive_deadline(self):
        lab = self.start()
        self.cut(1)
        self.chain.syncing = {"busy": True}
        lab.epoch = self.args["reviewed"]["setup_deadline"]-1
        self.assertIsNone(lab.sender.poll(clock_trusted=True))
        before = len(lab.batches)
        lab.tick += SECOND
        self.rejected("TIME_UNTRUSTED")
        self.assertEqual(len(lab.batches), before)

    def test_cached_reads_cannot_outlive_the_review(self):
        lab = self.start()
        self.accepted(1)
        # Simulate another LC head during the same, unchanged stage.
        end = self.args["reviewed"]["not_after"]
        old = self.chain.points[1]
        cp = replace(old, number=600, block_hash=b"n"*32, timestamp=end-100)
        self.chain.points[2:] = [cp]
        self.chain.el[hx(cp.block_hash)] = dict(number=hex(cp.number), hash=hx(cp.block_hash),
            stateRoot=hx(cp.state_root), timestamp=hex(cp.timestamp), parentHash=hx(b"p"*32))
        self.chain.states[hx(cp.block_hash)] = self.chain.states[hx(old.block_hash)]
        self.chain.head, lab.head = 2, cp
        lab.tick = (end-1-lab.epoch)*SECOND
        self.assertEqual(lab.sender.poll(clock_trusted=True), cp)
        ports = [lab.source, *lab.ports.values()]
        self.assertEqual([lab.read(p) for p in ports], ["ACCEPT"]*4)
        lab.tick += SECOND
        self.assertEqual([lab.read(p) for p in ports], ["TIME_UNTRUSTED"]*4)
        self.assertEqual(self.proved, [21])

    def test_expiry_is_pinned_in_the_signature_context(self):
        from state_pipe import context
        lab = self.start()
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            context(lab.source.binding, lab.scope)
        expected = self.run_scope.not_after
        self.assertNotEqual(context(lab.source.binding, lab.scope, not_after=expected),
                            context(lab.source.binding, lab.scope, not_after=expected+1))

    def test_setup_deadline_crossed_while_proving(self):
        lab = self.start()
        self.run_scope.supply(**self.cut(1))
        lab.epoch = self.args["reviewed"]["setup_deadline"]-1

        def late(**kwargs):
            result = audit_prefix(**kwargs)
            lab.tick += SECOND
            return result

        with patch("registry_scope.audit_prefix", side_effect=late):
            self.rejected("TIME_UNTRUSTED")

    def simulate_setup(self, extra, size):
        # Only the relative positions come from the archive. Keep the synthetic
        # clock and review window separate from any historical permit.
        data = json.loads(subprocess.check_output(
            NODE+["experiments/bcp02-net-001-l/setup_span.mjs"], cwd=ROOT, timeout=30,
            input=encode(dict(source=self.data, extra=extra))))
        cp = Checkpoint(data["number"], hexdata(data["parent"]),
                        hexdata(data["root"]), data["stamp"])
        old = self.chain.points[1]
        self.chain.states[hx(cp.block_hash)] = self.chain.states[hx(old.block_hash)]
        self.chain.el[hx(cp.block_hash)] = dict(number=hex(cp.number), hash=hx(cp.block_hash),
            stateRoot=hx(cp.state_root), timestamp=hex(cp.timestamp), parentHash=data["prior"])
        self.chain.points[1:] = [cp]
        self.data.update(calls=data["calls"], proofs=data["proofs"])
        fee = int(self.data["fee"])
        review = inputs(self.checked, self.data["start"], binding=self.chain.binding.fingerprint,
                        registry_plan_sha256=self.args["reviewed"]["registry_plan_sha256"],
                        setup_deadline=cp.timestamp+1000, not_after=cp.timestamp+8200,
                        max_fee_per_gas_wei=fee, max_total_fee_wei=550*fee)
        self.args.update({k: review[k] for k in ("envelope", "reviewed", "public_key")})
        self.args.update(block_number=286, block_hash=hexdata(data["calls"][-1]["block"]),
                         anchor=cp if extra else None)
        self.start()
        self.assertEqual(len(data["proofs"][0]["descendants"]), 185+extra)
        cut = self.cut(1)
        self.assertEqual(len(cut["proofs"]), size)
        self.run_scope.supply(**cut)
        if extra <= 327:
            self.assertEqual(self.publish(1).checkpoint, cp)
        else:
            self.rejected("STATE_CONFLICT")
        self.assertEqual(self.proved, [21])

    def test_setup_archive_spacing(self):
        self.simulate_setup(0, 2745845)

    def test_setup_archive_spacing_plus_eighty_blocks(self):
        self.simulate_setup(80, 4813924)

    def test_setup_longest_first_path_512(self):
        self.simulate_setup(327, 11199121)

    def test_setup_longest_first_path_513_stops_before_publication(self):
        self.simulate_setup(328, 11224972)
