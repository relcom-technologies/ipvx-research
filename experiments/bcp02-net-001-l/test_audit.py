"""Audit an entire closed journal. Synthetic time and proof roots, EVM events.

No Ethereum signing. Only the test subprocess replaces sender recovery for
the positive replay. The real verifier must reject the same artificial senders.
"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from audit import ROOT, audit, prepare, registry_plan
from bcp.wire import Checkpoint
from decision import Decision, check_copy
from review import encode
from test_decision import BINDING, inputs

NODE = ["node", "--import", "./contracts/bcp02/test/offline.mjs"]
DIR = "experiments/bcp02-net-001-l/"
MODEL = """
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { mock } from 'node:test';
import { checkStages } from './experiments/bcp02-net-001-l/audit.mjs';
const require = createRequire(new URL('./contracts/bcp02/package.json', import.meta.url));
const { Transaction } = require('ethers');
const { request, proofs, senders } = JSON.parse(readFileSync(0, 'utf8'));
// Only in this disposable process. The sender map comes from MemoryEVM,
// never from a proof or a field supported by the real verifier.
const getter = mock.getter(Transaction.prototype, 'from', function () {
  return senders[this.hash];
});
const result = await checkStages(request, proofs);
assert.equal(getter.mock.calls.length, 24);
for (const mutate of [
  (r,p) => { p.pop(); },
  (r,p) => { p[0].descendants.shift(); },
  (r,p) => { p[1].transaction = p[0].transaction; },
  (r,p) => { p[20].current = p[19].current; },
  (r,p) => { p[23].header += '00'; },
  (r,p) => { r.pairs[1].included.utc = r.pairs[1].reserve.utc-1; },
  (r,p) => { r.pairs[0].reserve.utc -= 6; r.pairs[0].included.utc -= 8; },
  (r,p) => { r.pairs[2].spentBefore = '0'; },
  (r,p) => { r.plan.public_keys.A[0] = r.plan.public_keys.A[0].replace(/1$/, 'f'); },
  (r,p) => { r.anchors[0].block.stateRoot = r.initial.stateRoot; },
  (r,p) => { r.anchors[0].observed += 1021; },
  (r,p) => { r.initial.blockNumber = 101; },
  (r,p) => { r.plan.wallets.W1 = '0x'+'99'.repeat(20); }
]) {
  const [r,p] = structuredClone([request,proofs]);
  mutate(r,p);
  await assert.rejects(checkStages(r,p));
}
mock.restoreAll();
await assert.rejects(checkStages(request, proofs));
console.log(JSON.stringify(result));
"""


def raw32(word):
    return bytes.fromhex(word[2:])


def repack(rows):
    # Simulate a *new* detached tip too. Hash chaining alone should not
    # suffice to accept an invalid sequence, fee, deadline or evidence.
    output, tip = bytearray(), bytes(32)
    for index, row in enumerate(rows):
        line = encode(dict(row, sequence=index, previous=tip.hex())) + b"\n"
        tip = sha256(line).digest()
        output.extend(line)
    return bytes(output), tip


class FullAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d = cls.fixture = json.loads(subprocess.check_output(
            NODE + [DIR+"audit_fixture.mjs"], cwd=ROOT, timeout=60))
        plan = registry_plan("public-fixture", d["wallets"], d["keys"])
        start, fee = d["start"], int(d["fee"])
        checked = Checkpoint(100, raw32(d["initial"]), b"s"*32, start-780)
        init = inputs(checked, start, setup_deadline=start+1200, max_fee_per_gas_wei=fee,
                      max_total_fee_wei=550*fee, registry_plan_sha256=sha256(encode(plan)).hexdigest())
        observations, submissions = [], []
        with tempfile.TemporaryDirectory() as directory:
            slot = Decision(directory, **init)
            try:
                for n, call in enumerate(d["calls"], 1):
                    t, stage, tx = call["stamp"], call["stage"], raw32(call["hash"])
                    submissions.append(tx)
                    slot.reserve(t-3, stage=stage, transaction=tx, gas=50, fee_per_gas=fee)
                    slot.included(t+1, transaction=tx, receipt=raw32(call["receipt"]),
                                  gas_used=20, gas_price=fee, status=1)
                    if n >= 21:
                        point = Checkpoint(100+n, raw32(call["block"]), raw32(call["root"]), t)
                        digest = sha256(encode(call)).digest()
                        slot.observed(t+780, stage=stage, point=point, evidence=digest)
                        observations.append((point, digest))
            finally:
                slot.close()
            cls.raw = (Path(directory)/"public-fixture.jsonl").read_bytes()
        del init["now"]
        cls.external = dict(init, observations=observations, submissions=submissions,
                            tip=slot.tip, wallets=d["wallets"], keys=d["keys"])
        cls.rows = check_copy(cls.raw, slot.tip)

    def test_all_receipt_paths_and_21_linked_setup_headers_with_modelled_senders(self):
        request = prepare(self.raw, **self.external)
        d = self.fixture
        blob = encode(dict(request=request, proofs=d["proofs"], senders=d["senders"]))
        result = json.loads(subprocess.check_output(NODE + ["--input-type=module", "-e", MODEL],
                                                   input=blob, cwd=ROOT, timeout=90))
        self.assertEqual(result, dict(calls=24, stages=4, nodes=dict(A="4", R="5", B="6"),
                                      rules=d["rules"], spent_wei=str(480*int(d["fee"]))))
        self.assertGreater(int(result["spent_wei"]), 2**53)

    def test_unmodified_verifier_rejects_artificial_signatures(self):
        with self.assertRaisesRegex(ValueError, "inclusion audit failed"):
            audit(self.raw, encode(self.fixture["proofs"]), **self.external)

    def test_proof_shape_and_duplicates(self):
        for bad in (b"[]", b'[{"index":1,"index":2}]', encode([{}]*24)):
            with self.assertRaises(ValueError):
                audit(self.raw, bad, **self.external)
        for value in (False, 1.0, -1, 65536):
            paths = deepcopy(self.fixture["proofs"])
            paths[-1]["index"] = value
            with self.assertRaisesRegex(ValueError, "proof fields"):
                audit(self.raw, encode(paths), **self.external)

    def test_rewritten_history_is_still_checked_against_external_material(self):
        for pos, changes in [
                (0, dict(permit="f"*64)), (0, dict(recheck="a"*160)), (0, dict(utc=99999)),
                (1, dict(call=True)), (1, dict(upper_wei=0)), (1, dict(another=False)),
                (2, dict(spent_wei=0)), (2, dict(gas_used=True)), (2, dict(gas_price=2**63)),
                (2, dict(receipt="0"*64)), (2, dict(transaction="a"*64)), (3, dict(utc=100001)),
                (43, dict(utc=None)), (43, dict(utc=101200)), (43, dict(evidence="b"*64)),
                (44, dict(utc=101199)), (44, dict(stage="N07a")), (45, dict(gas_used=51)),
                (46, dict(checkpoint=self.rows[43]["checkpoint"])), (49, dict(event="reserve")),
                (52, dict(stage="N07b")), (52, dict(utc=107600))]:
            with self.subTest(pos=pos, fields=list(changes)):
                rows = deepcopy(self.rows)
                rows[pos].update(changes)
                raw, tip = repack(rows)
                with self.assertRaises(ValueError):
                    prepare(raw, **(self.external | dict(tip=tip)))
        raw, tip = repack(self.rows[:-1])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            prepare(raw, **(self.external | dict(tip=tip)))

    def test_external_inputs_must_match(self):
        e = self.external
        old, evidence = e["observations"][0]
        for changes in [
                dict(tip=b"a"*32), dict(checked=replace(e["checked"], number=99)),
                dict(submissions=e["submissions"][::-1]), dict(submissions=[e["submissions"][0]]*24),
                dict(binding=sha256(BINDING).digest()), dict(wallets=e["wallets"] | dict(W1="0x"+"33"*20)),
                dict(keys=e["keys"] | dict(B=e["keys"]["A"])),
                dict(observations=[(replace(old, number=100), evidence)]+e["observations"][1:]),
                dict(observations=[(old, b"z"*32)]+e["observations"][1:])]:
            with self.subTest(fields=list(changes)), self.assertRaises(ValueError):
                prepare(self.raw, **(e | changes))
