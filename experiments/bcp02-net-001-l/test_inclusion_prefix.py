"""Exercise the pending proof gate before every publication in a local EVM.

No wallet, real transaction, network, or LC finality. The positive fixture
models the two EVM sender addresses only in a disposable Node test process.
The normal verifier must refuse those same artificial signatures.
"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from adapters.bcp02.codec import hexdata, hx
from audit import ROOT, STAGES, audit_prefix, prepare, prepare_prefix
from bcp.wire import Checkpoint, Reject
from decision import Decision, check_copy
from publication_budget import bench, SECOND
from registry_scope import RegistryRun
from review import encode
from selected_packets import exercise
from test_audit import NODE, repack
from test_decision import inputs
from test_registry_scope import arguments, capture, replica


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
const result = await checkPrefix(request, proofs);
assert.equal(getter.mock.calls.length, proofs.length);
process.stdout.write(JSON.stringify(result));
"""


class PrefixPublication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = capture()

    def setUp(self):
        self.data = deepcopy(self.fixture)
        self.chain = replica(self.data)
        self.args = arguments(self.data, self.chain)
        self.observations, self.submissions, self.proved = [], [], []
        self.checked = self.chain.points[0]

    def start(self, *, modeled=True):
        self.review = {k: self.args[k] for k in ("envelope", "reviewed", "public_key")}
        self.review["binding"] = self.chain.binding.fingerprint
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / "public-fixture.jsonl"
        self.slot = Decision(root, now=self.args["now"], checked=self.checked, **self.review)
        self.addCleanup(self.slot.close)
        self.external = dict(self.review, keys=self.data["keys"], wallets=self.data["wallets"])
        self.run_scope = RegistryRun(**self.args)
        self.lab = self.enterContext(bench(registry=self.chain, registry_run=self.run_scope))
        if modeled:
            run = subprocess.run

            def trial(command, **options):
                self.assertEqual(command, NODE+["experiments/bcp02-net-001-l/audit.mjs", "--prefix"])
                self.assertTrue(0 < options["timeout"] <= 6)
                packet = json.loads(options["input"])
                self.assertEqual(set(packet), {"proofs", "request"})
                self.proved.append(len(packet["proofs"]))
                options["input"] = encode(dict(packet, senders=self.data["senders"]))
                return run(NODE+["--input-type=module", "-e", MODEL], **options)

            self.enterContext(patch("audit.subprocess.run", side_effect=trial))
        return self.lab

    def cut(self, index):
        """Stop at included. No next call and no report for this stage."""
        count = 20+index
        fee = int(self.data["fee"])
        for call in self.data["calls"][len(self.submissions):count]:
            tx, stamp = hexdata(call["hash"]), call["stamp"]
            self.submissions.append(tx)
            self.slot.reserve(stamp-3, stage=call["stage"], transaction=tx, gas=50, fee_per_gas=fee)
            self.slot.included(stamp+1, transaction=tx, receipt=hexdata(call["receipt"]),
                               gas_used=20, gas_price=fee, status=1)
        raw = self.path.read_bytes()
        rows = check_copy(raw, self.slot.tip)
        self.assertEqual(len(rows), (43, 46, 49, 52)[index-1])
        self.assertEqual(rows[-1]["event"], "included")
        cp = self.chain.points[index]
        self.lab.tick = (cp.timestamp-self.chain.points[1].timestamp)*SECOND
        self.chain.head, self.lab.head = index, cp
        return dict(raw=raw, tip=self.slot.tip, checked=self.checked,
                    submissions=list(self.submissions), observations=list(self.observations),
                    proofs=encode(self.data["proofs"][:count]))

    def publish(self, index):
        cp = self.chain.points[index]
        lab = self.lab
        self.assertEqual(lab.sender.poll(clock_trusted=True), cp)
        self.assertEqual(self.run_scope.stage, STAGES[index-1])
        views = [port.read(lab.scope, now=lab.wall(), clock_trusted=True).view.latest
                 for port in lab.ports.values()]
        self.assertEqual([v.checkpoint for v in views], [cp]*3)
        self.assertEqual(views, [views[0]]*3)
        # Separate synthetic case record, always after the three successful reads.
        digest = sha256(encode(self.data["calls"][19+index])).digest()
        self.slot.observed(lab.wall(), stage=STAGES[index-1], point=cp, evidence=digest)
        self.observations.append((cp, digest))
        return views[0]

    def accepted(self, index):
        cp = self.chain.points[index]
        if index > 1:
            self.run_scope.expect(STAGES[index-1], cp.number, cp.block_hash)
        self.run_scope.supply(**self.cut(index))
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

    def test_packets_across_four_audited_publications(self):
        exercise(self, complete=True)
        self.assertEqual(self.proved, [21, 22, 23, 24])
        complete = prepare(self.path.read_bytes(), tip=self.slot.tip, checked=self.checked,
                           observations=self.observations, submissions=self.submissions, **self.external)
        self.assertEqual(len(complete["anchors"]), 4)
        self.assertEqual(len(check_copy(self.path.read_bytes(), self.slot.tip)), 53)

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
        self.run_scope.expect("N07b", included.number, receipt_hash, anchor=cp)
        self.data["proofs"][21] = sample["broken" if broken else "evidence"]
        cut = self.cut(2)
        self.run_scope.supply(**cut)
        with self.assertRaisesRegex(ValueError, "unexpected evidence"):
            self.run_scope.supply(**cut)

    def test_prove_receipt_through_eight_descendants(self):
        self.later()
        self.assertEqual(self.publish(2).checkpoint.number, 130)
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
