"""Exercise the actual staged contract reads in one local EVM. No live RPC."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from adapters.bcp02.codec import calldata, hexdata, hx
from audit import ROOT, STAGES, registry_plan
from bcp.wire import Checkpoint, Reject
from publication_budget import bench, SECOND
from reader import HERE, REG, run6_binding
from registry_scope import RegistryRun
from review import encode
from state_pipe import body
from selected_packets import exercise
from test_cycle_l import Registry
from test_decision import inputs


def capture(mode="--snapshots"):
    return json.loads(subprocess.check_output(
        ["node", "--import", "./contracts/bcp02/test/offline.mjs",
         str(HERE / "audit_fixture.mjs"), mode], cwd=ROOT, timeout=120))


def replica(d):
    """Match the synthetic inclusion heights and the local ABI response map."""
    chain = Registry(d)
    checked = Checkpoint(100, hexdata(d["initial"]), b"s"*32, d["start"]-780)
    binary = bytes.fromhex(json.loads((REG / "result.json").read_bytes())["helios_binary_sha256"])
    chain.binding = run6_binding(checkpoint=b"x"*32, bootstrap=checked, binary_sha256=binary)
    chain.points = [checked] + [
        Checkpoint(101+i, hexdata(c["block"]), hexdata(c["root"]), c["stamp"])
        for i, c in enumerate(d["calls"]) if i >= 20]
    chain.states = {hx(p.block_hash): d["stages"][stage]
                    for p, stage in zip(chain.points[1:], STAGES, strict=True)}
    chain.el = {}
    parent = bytes(32)
    for cp in chain.points:
        chain.el[hx(cp.block_hash)] = dict(number=hex(cp.number), hash=hx(cp.block_hash),
            stateRoot=hx(cp.state_root), timestamp=hex(cp.timestamp), parentHash=hx(parent))
        parent = cp.block_hash
    chain.head = 1
    return chain


def arguments(d, chain, *, budget=550):
    point = chain.points[1]
    plan = registry_plan("public-fixture", d["wallets"], d["keys"])
    kwargs = inputs(chain.points[0], d["start"], binding=chain.binding.fingerprint,
                    registry_plan_sha256=sha256(encode(plan)).hexdigest(),
                    setup_deadline=d["start"]+1200, max_fee_per_gas_wei=int(d["fee"]),
                    max_total_fee_wei=budget*int(d["fee"]))
    del kwargs["checked"]
    return dict(kwargs, binding=chain.binding, keys=d["keys"], wallets=d["wallets"],
                setup=d["selection"], block_number=point.number, block_hash=point.block_hash)


class CheckedPublication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = capture()

    def setUp(self):
        self.data = deepcopy(self.fixture)
        self.chain = replica(self.data)
        self.args = arguments(self.data, self.chain)

    def start(self):
        self.run_scope = RegistryRun(**self.args)
        # These isolated scope tests have synthetic checkpoints and receipts.
        # test_inclusion_prefix.py exercises the actual mandatory proof gate.
        self.enterContext(patch.object(self.run_scope, "_verify_inclusion", return_value=b""))
        self.lab = self.enterContext(bench(registry=self.chain, registry_run=self.run_scope))
        return self.lab

    def poll(self, index, *, advance=True):
        lab = self.lab
        cp = self.chain.points[index]
        lab.tick = (cp.timestamp-self.chain.points[1].timestamp)*SECOND
        self.chain.head = index
        if advance and index > 1:
            self.run_scope.expect(STAGES[index-1], cp.number, cp.block_hash)
        lab.batches.clear()
        lab.head = cp
        return lab.sender.poll(clock_trusted=True)

    def accepted(self, index):
        point = self.poll(index)
        lab = self.lab
        self.assertEqual(point, self.chain.points[index])
        self.assertEqual(self.run_scope.stage, STAGES[index-1])
        self.assertEqual(lab.read(lab.source), "ACCEPT")
        self.assertEqual(len(lab.batches), 14)
        self.assertEqual(lab.adapter._requests, 32)
        views = []
        for port in lab.ports.values():
            bundle = port.read(lab.scope, now=lab.wall(), clock_trusted=True)
            self.assertEqual(bundle.view.latest.checkpoint, point)
            views.append(bundle.view.latest)
        self.assertEqual(views, [views[0]]*3)
        return views[0]

    def conflict(self, index, *, advance=True):
        lab = self.lab
        previous = self.run_scope.stage
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.poll(index, advance=advance)
        self.assertEqual(self.run_scope.stage, previous)
        self.assertEqual(lab.read(lab.source), "STATE_CONFLICT")
        self.assertEqual({name: lab.read(port) for name, port in lab.ports.items()},
                         dict.fromkeys(("A", "R", "B"), "STATE_CONFLICT"))
        calls = len(lab.batches)
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            lab.sender.poll(clock_trusted=True)
        self.assertEqual(len(lab.batches), calls)

    def test_deliver_and_withdraw_on_the_allocated_nodes(self):
        exercise(self)

    def test_four_packet_stages_on_the_same_nodes(self):
        exercise(self, complete=True)

    def test_four_stages_with_receipt_ids(self):
        expected = json.loads((HERE / "selection-vectors.json").read_bytes())
        self.assertEqual(self.vectors(), expected)

    def vectors(self):
        lab = self.start()
        self.assertEqual(lab.scope.nfts, (4, 5, 6))
        self.assertEqual(lab.scope.edges, tuple(self.chain.edges.values()))
        self.assertEqual(lab.scope.connections, tuple(self.chain.connections.values()))
        # Input maps belong to the caller. Changes after setup cannot alter expectations.
        self.args["keys"]["A"][0] = self.args["keys"]["R"][0]
        self.args["setup"]["nodes"]["A"] = "40"
        self.args["wallets"].clear()
        rows = []
        for i, stage in enumerate(STAGES, start=1):
            view = self.accepted(i)
            raw = body(view, lab.scope)
            self.assertEqual(len(raw), 952)
            cp = view.checkpoint
            rows.append(dict(stage=stage, height=cp.number, block_hash=hx(cp.block_hash),
                             state_root=hx(cp.state_root), timestamp=cp.timestamp,
                             body=hx(raw), sha256=sha256(raw).hexdigest()))
            self.assertEqual(view.nodes[4].epoch, 2 if stage == "N06" else 1)
            self.assertEqual(len(view.connections[self.chain.connections["ab"]].allowed_edges),
                             [2, 2, 1, 0][i-1])
        self.assertEqual(lab.sender._sequence, 4)
        src = self.fixture
        return dict(version=1, scope="Synthetic NET-001-L local snapshot bodies, no signatures or live state",
                    run_id="public-fixture", profile=hx(lab.adapter.binding.profile),
                    nodes=src["selection"]["nodes"], rules=src["selection"]["rules"],
                    wallets=src["wallets"], public_keys=src["keys"], stages=rows)

    def test_signed_review_and_deployment_required(self):
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            with bench(registry=self.chain):
                self.fail("unguarded publication")
        for field in ("wallets", "keys"):
            args = deepcopy(self.args)
            if field == "wallets":
                args[field]["W1"], args[field]["W2"] = args[field]["W2"], args[field]["W1"]
            else:
                args[field]["A"], args[field]["B"] = args[field]["B"], args[field]["A"]
            with self.assertRaisesRegex(ValueError, "registry plan"):
                RegistryRun(**args)
        with self.assertRaisesRegex(ValueError, "light binding"):
            RegistryRun(**dict(self.args, binding=replace(self.chain.binding, checkpoint_cl_root=b"y"*32)))
        with self.assertRaisesRegex(ValueError, "review mismatch"):
            RegistryRun(**dict(self.args, reviewed=dict(self.args["reviewed"], run_id="different")))

    def test_reject_incomplete_noncanonical_or_permuted_setup(self):
        for field, role, value in (("nodes", "A", "04"), ("nodes", "R", "4"),
                                   ("nodes", "B", 6), ("nodes", "R", "7"),
                                   ("nodes", "B", str(2**256)), ("rules", "AR", None),
                                   ("rules", "AB", self.data["rules"]["BA"])):
            setup = deepcopy(self.args["setup"])
            setup[field][role] = value
            with self.subTest(role=role), self.assertRaises(ValueError):
                RegistryRun(**dict(self.args, setup=setup))
        for key in ("nodes", "rules"):
            setup = deepcopy(self.args["setup"])
            setup[key].popitem()
            with self.assertRaises(ValueError):
                RegistryRun(**dict(self.args, setup=setup))

    def test_old_head_while_waiting_does_not_consume_a_stage(self):
        lab = self.start()
        view = self.accepted(1)
        cp = self.chain.points[2]
        self.run_scope.expect("N07b", cp.number, cp.block_hash)
        lab.tick += 5*SECOND
        lab.chain.syncing = {"busy": True}
        self.assertEqual(lab.sender.poll(clock_trusted=True), view.checkpoint)
        self.assertEqual([lab.read(p) for p in lab.ports.values()], ["ACCEPT"]*3)
        self.assertEqual(self.run_scope.stage, "setup")
        lab.chain.syncing = False
        self.assertEqual(self.poll(2, advance=False), cp)
        self.assertEqual(self.run_scope.stage, "N07b")

    def test_unannounced_or_skipped_change(self):
        self.start()
        self.accepted(1)
        cp = self.chain.points[3]
        with self.assertRaisesRegex(ValueError, "unexpected stage"):
            self.run_scope.expect("N07a", cp.number, cp.block_hash)
        self.conflict(2, advance=False)

    def test_below_setup_inclusion_waits_without_signing(self):
        lab = self.start()
        self.chain.head = 0
        # Put the bootstrap within the 1800 s limit. Even matching rows
        # on a block below the last consent must not be published.
        lab.epoch = self.chain.points[0].timestamp + 1700
        self.chain.states[hx(self.chain.points[0].block_hash)] = self.data["stages"]["setup"]
        self.assertIsNone(lab.sender.poll(clock_trusted=True))
        self.assertEqual(lab.sender._sequence, 0)
        self.assertIsNone(self.run_scope.stage)
        self.assertIsNone(lab.source._tip)
        self.assertEqual(lab.read(lab.source), "STATE_UNAVAILABLE")
        self.assertEqual([lab.read(p) for p in lab.ports.values()], ["STATE_UNAVAILABLE"]*3)
        lab.tick += 5*SECOND
        lab.chain.syncing = {"busy": True}
        self.assertIsNone(lab.sender.poll(clock_trusted=True))
        lab.tick += 5*SECOND
        self.chain.head = 1
        lab.chain.syncing = False
        self.assertEqual(lab.sender.poll(clock_trusted=True), lab.head)
        self.assertEqual([lab.read(p) for p in lab.ports.values()], ["ACCEPT"]*3)
        self.assertEqual(self.run_scope.stage, "setup")

    def test_later_block_requires_a_checked_anchor(self):
        self.args.update(block_number=120, block_hash=b"q"*32)
        self.start()
        self.conflict(1)

    def _waiting_for_descendant(self):
        lab = self.start()
        lab.epoch = self.chain.points[1].timestamp + 700
        self.accepted(1)
        receipt = self.chain.points[2]
        self.run_scope.expect("N07b", receipt.number, receipt.block_hash)
        # Leave room for an eight-block gap without exceeding the
        # original 1800 s age budget at the last busy probe.
        later = replace(receipt, number=130, block_hash=b"z"*32, timestamp=receipt.timestamp+96)
        self.chain.syncing = {"busy": True}
        for tick in range(5, later.timestamp-self.chain.points[1].timestamp-4, 5):
            lab.tick = tick*SECOND
            self.assertEqual(lab.sender.poll(clock_trusted=True), self.chain.points[1])
            self.assertEqual([lab.read(p) for p in lab.ports.values()], ["ACCEPT"]*3)
            self.assertEqual(self.run_scope.stage, "setup")
        self.chain.points[2:] = [later]
        self.chain.el[hx(later.block_hash)] = dict(number=hex(later.number), hash=hx(later.block_hash),
            stateRoot=hx(later.state_root), timestamp=hex(later.timestamp), parentHash=hx(b"p"*32))
        self.chain.states[hx(later.block_hash)] = self.chain.states[hx(receipt.block_hash)]
        self.chain.syncing = False
        return receipt, later

    def test_one_prechecked_anchor_after_busy_for_same_receipt(self):
        receipt, later = self._waiting_for_descendant()
        expect = self.run_scope.expect
        with self.assertRaisesRegex(ValueError, "pending receipt"):
            expect("N07b", receipt.number, b"y"*32, anchor=later)
        with self.assertRaisesRegex(ValueError, "pending receipt"):
            expect("N07b", receipt.number, receipt.block_hash)
        expect("N07b", receipt.number, receipt.block_hash, anchor=later)
        with self.assertRaisesRegex(ValueError, "pending receipt"):
            expect("N07b", receipt.number, receipt.block_hash, anchor=replace(later, state_root=b"w"*32))
        self.assertEqual(self.poll(2, advance=False), later)
        self.assertEqual(self.run_scope.stage, "N07b")
        self.assertEqual([self.lab.read(p) for p in self.lab.ports.values()], ["ACCEPT"]*3)

    def test_late_anchor_still_requires_exact_root(self):
        receipt, later = self._waiting_for_descendant()
        self.run_scope.expect("N07b", receipt.number, receipt.block_hash,
                              anchor=replace(later, state_root=b"w"*32))
        self.conflict(2, advance=False)

    def test_busy_does_not_authorize_an_unchecked_descendant(self):
        self._waiting_for_descendant()
        self.conflict(2, advance=False)

    def test_exact_prechecked_descendant(self):
        self.args.update(block_number=120, block_hash=b"q"*32, anchor=self.chain.points[1])
        self.start()
        self.accepted(1)

    def test_other_state_root_at_descendant_is_not_the_anchor(self):
        self.args.update(block_number=120, block_hash=b"q"*32,
                         anchor=replace(self.chain.points[1], state_root=b"w"*32))
        self.start()
        self.conflict(1)

    def test_wrong_hash_at_known_inclusion_height(self):
        self.args["block_hash"] = b"y"*32
        self.start()
        self.conflict(1)

    def test_missing_reverse_permission_cannot_pass_as_a_full_read(self):
        rule = self.chain.connections["ba"]
        selector = self.data["addresses"][2] + ":" + calldata("connection", rule)
        replies = self.data["stages"]["setup"]
        replies[selector] = "0x" + "00"*288
        for edge in self.chain.edges.values():
            replies[self.data["addresses"][2]+":"+calldata("allowsEdge", rule, edge)] = "0x"+"00"*32
        lab = self.start()
        self.conflict(1)
        self.assertEqual(lab.adapter._requests, 32)

    def test_swapped_owners_with_internally_consistent_owner_of(self):
        replies = self.data["stages"]["setup"]
        for method in ("node", "ownerOf"):
            a, b = [self.data["addresses"][0]+":"+calldata(method, n) for n in (4, 6)]
            replies[a] = replies[b][:66] + replies[a][66:]
        self.start()
        self.conflict(1)

    def test_readable_but_previous_snapshot_after_change(self):
        self.start()
        self.accepted(1)
        self.chain.states[hx(self.chain.points[2].block_hash)] = self.data["stages"]["setup"]
        self.conflict(2)

    def test_right_dimensions_but_wrong_terms(self):
        # The contract decoder accepts a different positive cost. The plan does not.
        rule = self.chain.edges["rb"]
        selector = self.data["addresses"][1]+":"+calldata("edge", rule)
        values = self.data["stages"]["setup"]
        row = values[selector]
        self.assertEqual(int(row[2+5*64:2+6*64], 16), 1)
        values[selector] = row[:2+5*64] + format(2, "064x") + row[2+6*64:]
        self.start()
        self.conflict(1)

    def test_old_bootstrap_is_stale_instead_of_waiting_for_setup(self):
        lab = self.start()
        self.chain.head = 0
        self.assertGreater(lab.wall()-self.chain.points[0].timestamp, 1800)
        with self.assertRaisesRegex(Reject, "STATE_STALE"):
            lab.sender.poll(clock_trusted=True)
        self.assertIsNone(self.run_scope.stage)
        self.assertIsNone(lab.sender._key)

    def test_marker_failure_cannot_advance_publication(self):
        lab = self.start()
        self.accepted(1)
        with patch.object(os, "pwrite", side_effect=OSError("test marker failure")):
            with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
                self.poll(2)
        self.assertEqual(self.run_scope.stage, "setup")
        self.assertEqual(lab.read(lab.source), "STATE_UNAVAILABLE")
        self.assertEqual([lab.read(p) for p in lab.ports.values()], ["STATE_UNAVAILABLE"]*3)


if __name__ == "__main__":
    if sys.argv[1:] == ["--vectors"]:
        case = CheckedPublication()
        case.fixture = capture()
        case.setUp()
        try:
            print(json.dumps(case.vectors(), indent=2))
        finally:
            case.doCleanups()
    else:
        unittest.main()
