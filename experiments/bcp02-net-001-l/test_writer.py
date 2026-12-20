"""Offline writer, two test signers and real EVM events under synthetic headers."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from audit import ROOT, audit, audit_prefix, registry_plan
from bcp.wire import Checkpoint
from decision import check_copy
from review import encode
from test_audit import DIR, NODE, raw32
from test_decision import inputs
from writer import RegistryWriter


class SignedWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(subprocess.check_output(
            NODE + [DIR+"audit_fixture.mjs", "--writer"], cwd=ROOT, timeout=60))

    def setUp(self):
        d = self.data
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "public-fixture.jsonl"
        self.now = d["start"]
        self.fee = int(d["fee"])
        self.checked = Checkpoint(100, raw32(d["initial"]), b"s"*32, self.now-780)

    def start(self, *, wallets=None, **limits):
        d = self.data
        wallets = d["wallets"] if wallets is None else wallets
        plan = registry_plan("public-fixture", wallets, d["keys"])
        defaults = dict(setup_deadline=self.now+1200, max_fee_per_gas_wei=self.fee,
                        max_total_fee_wei=1050*self.fee, registry_plan_sha256=sha256(encode(plan)).hexdigest())
        args = inputs(self.checked, self.now, **(defaults | limits))
        del args["now"]
        self.external = dict(args, wallets=wallets, keys=d["keys"])
        self.slot = RegistryWriter(self.root, clock=lambda: self.now, **self.external)
        self.addCleanup(self.slot.close)
        return self.slot

    def reserve(self, call):
        self.now = call["stamp"]-3
        return self.slot.reserve(raw32(call["raw"]), nonce=call["nonce"])

    def include(self, call):
        self.now = call["stamp"]+1
        return self.slot.included(encode(call["rpc"]))

    def rows(self):
        return check_copy(self.path.read_bytes(), self.slot.tip)

    def test_signed_handoff_through_all_four_proven_stages(self):
        d, slot = self.data, self.start()
        self.assertIsNone(slot.setup_selection)
        submissions, observed, published = [], [], []
        for n, call in enumerate(d["calls"], 1):
            preview = slot.next_call()
            self.assertEqual(preview["data"], call["input"])
            self.assertEqual(preview["from"], call["rpc"]["from"])
            self.assertEqual(preview["to"].lower(), call["rpc"]["to"])
            self.assertEqual(preview["stage"], call["stage"])
            handoff = self.reserve(call)
            self.assertEqual(handoff.signed, raw32(call["raw"]))
            self.assertEqual(handoff.transaction, raw32(call["hash"]))
            reserve = check_copy(self.path.read_bytes(), handoff.tip)[-1]
            self.assertEqual((reserve["gas"], reserve["fee_per_gas"]), (50, self.fee))
            submissions.append(handoff.transaction)
            tip = self.include(call)
            raw = self.path.read_bytes()
            included = check_copy(raw, tip)[-1]
            self.assertEqual(included["receipt"], call["receipt"][2:])
            self.assertEqual(included["spent_wei"], n*20*self.fee)
            self.assertNotIn(call["raw"][2:].encode(), raw)
            if n < 21:
                continue
            self.now = call["stamp"]+780
            point = Checkpoint(100+n, raw32(call["block"]), raw32(call["root"]), call["stamp"])
            report = audit_prefix(raw, encode(d["proofs"][:n]), candidate=point, now=self.now,
                                  timeout=6, published=tuple(published), tip=tip, submissions=submissions,
                                  observations=observed, **self.external)
            self.assertEqual(report["selection"], slot.setup_selection)
            self.assertEqual(report["blockHash"], call["block"])
            digest = sha256(encode(report)).digest()
            slot.observed(self.now, stage=call["stage"], point=point, evidence=digest)
            observed.append((point, digest))
            published.append(self.now)
        final = audit(self.path.read_bytes(), encode(d["proofs"]), tip=slot.tip,
                      submissions=submissions, observations=observed, **self.external)
        self.assertEqual(final, dict(calls=24, stages=4, nodes=dict(A="4", R="5", B="6"),
                                     rules=d["rules"], spent_wei=str(480*self.fee)))
        self.assertEqual(len(self.rows()), 53)
        with self.assertRaisesRegex(ValueError, "closed journal"):
            slot.next_call()

    def test_plan_must_match_before_claim(self):
        with self.assertRaisesRegex(ValueError, "registry plan"):
            self.start(registry_plan_sha256="b"*64)
        self.assertFalse(self.path.exists())

    def test_reject_different_signed_call_before_reserving(self):
        slot = self.start()
        with self.assertRaisesRegex(ValueError, "invalid signed registry"):
            self.reserve(self.data["calls"][1])
        self.assertEqual([r["event"] for r in self.rows()], ["claim"])
        with self.assertRaisesRegex(ValueError, "closed journal"):
            slot.next_call()

    def test_correct_calldata_signed_by_other_reviewed_payer(self):
        wallets = self.data["wallets"]
        self.start(wallets=dict(W1=wallets["W2"], W2=wallets["W1"]))
        with self.assertRaisesRegex(ValueError, "invalid signed registry"):
            self.reserve(self.data["calls"][0])
        self.assertEqual(len(self.rows()), 1)

    def test_limit_applies_to_signed_fee(self):
        self.start(max_fee_per_gas_wei=self.fee-1)
        with self.assertRaisesRegex(ValueError, "call limit"):
            self.reserve(self.data["calls"][0])
        self.assertEqual(len(self.rows()), 1)

    def test_nonce_and_durability(self):
        slot = self.start()
        first = self.data["calls"][0]
        with self.assertRaisesRegex(ValueError, "invalid signed registry"):
            slot.reserve(raw32(first["raw"]), nonce=first["nonce"]+1)
        self.assertEqual(len(self.rows()), 1)
        with self.assertRaises(FileExistsError):
            self.start()

    def test_dispatch_requires_original_handoff(self):
        slot = self.start()
        first = self.reserve(self.data["calls"][0])
        with self.assertRaisesRegex(ValueError, "invalid dispatch"):
            slot.dispatch(replace(first, signed=b"another call"), lambda _: self.fail("dispatched"))
        self.assertEqual(self.rows()[-1]["event"], "reserve")

    def test_lost_acknowledgement_consumes_slot(self):
        slot = self.start()
        first = self.reserve(self.data["calls"][0])
        seen = []

        def lost(signed):
            seen.append(signed)
            raise TimeoutError("acknowledgement missing")

        with self.assertRaises(TimeoutError):
            slot.dispatch(first, lost)
        with self.assertRaisesRegex(ValueError, "closed journal"):
            slot.dispatch(first, lost)
        self.assertEqual(seen, [first.signed])
        self.assertEqual(self.rows()[-1]["event"], "reserve")
        with self.assertRaises(FileExistsError):
            self.start()

    def test_wrong_acknowledgement_is_terminal(self):
        slot = self.start()
        first = self.reserve(self.data["calls"][0])
        with self.assertRaisesRegex(ValueError, "unconfirmed dispatch"):
            slot.dispatch(first, lambda _: b"z"*32)
        with self.assertRaisesRegex(ValueError, "closed journal"):
            self.include(self.data["calls"][0])

    def test_successful_dispatch_cannot_be_repeated(self):
        slot = self.start()
        first = self.reserve(self.data["calls"][0])
        self.assertEqual(slot.dispatch(first, lambda _: first.transaction), first.transaction)
        with self.assertRaisesRegex(ValueError, "invalid dispatch"):
            slot.dispatch(first, lambda _: self.fail("second transmission"))

    def test_delayed_dispatch_rechecks_setup_and_freshness(self):
        slot = self.start()
        first = self.reserve(self.data["calls"][0])
        self.now = self.checked.timestamp + 1801
        with self.assertRaisesRegex(ValueError, "checkpoint age"):
            slot.dispatch(first, lambda _: self.fail("stale dispatch"))
        self.assertEqual(self.rows()[-1]["event"], "reserve")

    def test_storage_error_cannot_return_handoff(self):
        self.start()
        with patch("decision.os.fsync", side_effect=OSError("storage")), self.assertRaises(OSError):
            self.reserve(self.data["calls"][0])
        with self.assertRaisesRegex(ValueError, "closed journal"):
            self.slot.next_call()

    def test_provisional_receipt_never_frees_unproven_budget(self):
        self.start(max_total_fee_wei=85*self.fee)
        self.reserve(self.data["calls"][0])
        self.include(self.data["calls"][0])
        with self.assertRaisesRegex(ValueError, "fee budget"):
            self.reserve(self.data["calls"][1])
        self.assertEqual([r["event"] for r in self.rows()], ["claim", "reserve", "included"])

    def test_tampered_receipt_keeps_reservation(self):
        slot = self.start()
        first = self.data["calls"][0]
        self.reserve(first)
        doc = deepcopy(first["rpc"])
        doc["logs"].pop()
        with self.assertRaisesRegex(ValueError, "invalid signed registry"):
            slot.included(encode(doc))
        self.assertEqual(self.rows()[-1]["event"], "reserve")
        with self.assertRaisesRegex(ValueError, "closed journal"):
            self.include(first)
