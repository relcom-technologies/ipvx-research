"""Cross-language reconciliation of an offline journal with a synthetic N07a proof."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from bcp.wire import Checkpoint
from decision import check_copy
from test_decision import claimed


ROOT = Path(__file__).resolve().parents[2]
PRELUDE = """
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fixture } from './experiments/bcp02-net-001-l/proof_fixture.mjs';
import { checkJournalPair, checkObservedPair, proveInclusion } from './experiments/bcp02-net-001-l/proof.mjs';
const { expected, anchor, evidence } = await fixture();
"""


def node(code, pair=None):
    return subprocess.check_output(
        ["node", "--import", "./contracts/bcp02/test/offline.mjs", "--input-type=module", "-e", PRELUDE+code],
        cwd=ROOT, input=json.dumps(pair).encode(), timeout=45)


class ProofJournal(unittest.TestCase):
    def test_reserved_step_and_spend_match_both_proven_leaves(self):
        proof = json.loads(node("""
          const output = await proveInclusion(expected, anchor, evidence);
          console.log(JSON.stringify(output, (_, v) => typeof v === 'bigint' ? String(v) : v));
        """))
        start = 122675
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        slot = claimed(root, Checkpoint(100, b"h"*32, b"s"*32, start-780), start,
                       max_gas_per_call=100000, max_fee_per_gas_wei=8, max_total_fee_wei=1000000)
        self.addCleanup(slot.close)
        # Fill prior slots with the ordinary journal fixture. Only call 23
        # below has a trie proof. This is not a proven 24-call execution.
        for i in range(22):
            stage = "setup" if i < 21 else "N07b"
            tx = sha256(bytes([i])).digest()
            now = start+i if i < 21 else start+400
            slot.reserve(now, stage=stage, transaction=tx, gas=50, fee_per_gas=2)
            slot.included(now, transaction=tx, receipt=b"r"*32, gas_used=20, gas_price=1, status=1)
            if i >= 20:
                t = start+(i-19)*384
                point = Checkpoint(101+i, tx, b"s"*32, t-780)
                slot.observed(t, stage=stage, point=point, evidence=b"e"*32)
        tx = bytes.fromhex(proof["transactionHash"][2:])
        slot.reserve(start+769, stage="N07a", transaction=tx, gas=100000, fee_per_gas=8)
        slot.included(start+1152, transaction=tx, receipt=bytes.fromhex(proof["receiptHash"][2:]),
                      gas_used=int(proof["gasUsed"]), gas_price=int(proof["gasPrice"]), status=proof["status"])
        rows = check_copy((root/"public-fixture.jsonl").read_bytes(), slot.tip)
        self.assertEqual(rows[-1]["spent_wei"], 320440)
        reserve, included = rows[-2:]
        for name in ("gas", "fee_per_gas", "upper_wei"):
            reserve[name] = str(reserve[name])
        for name in ("gas_used", "gas_price", "spent_wei"):
            included[name] = str(included[name])
        pair = dict(reserve=reserve, included=included, spentBefore=str(rows[-4]["spent_wei"]))
        node("""
          const pair = JSON.parse(readFileSync(0, 'utf8'));
          const verify = entry => checkJournalPair(expected, anchor, evidence, entry);
          await verify(pair);
          const delayed = at => checkObservedPair(expected, anchor, evidence, pair, at);
          await delayed(anchor.timestamp+1800);
          await assert.rejects(delayed(anchor.timestamp+1801));
          await assert.rejects(delayed(pair.included.utc-1));
          const early = structuredClone(pair);
          early.reserve.utc = anchor.timestamp-10;
          early.included.utc = anchor.timestamp-5;
          await checkObservedPair(expected, anchor, evidence, early, pair.included.utc);
          early.included.utc--;
          await assert.rejects(checkObservedPair(expected, anchor, evidence, early, pair.included.utc),
            /receipt predates block/);
          for (const change of [
            p => { p.reserve.stage = 'N07b'; }, p => { p.reserve.call = 22; },
            p => { p.reserve.transaction = '0'.repeat(64); }, p => { p.reserve.upper_wei = '800000'; },
            p => { p.included.receipt = '0'.repeat(64); }, p => { p.included.gas_used = 40000; },
            p => { p.included.gas_price = '7'; }, p => { p.included.spent_wei = '320000'; },
            p => { p.included.sequence++; }, p => { p.included.utc += 1801; },
            p => { p.reserve.utc = 123462; },
            p => { p.spentBefore = '0'; }
          ]) {
            const changed = structuredClone(pair);
            change(changed);
            await assert.rejects(verify(changed));
          }
        """, pair)
