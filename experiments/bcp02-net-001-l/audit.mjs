// The only public audit entry point is audit.py. It checks the signed review,
// detached inputs, journal, budgets and each checkpoint before this step.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { checkObservedPair } from './proof.mjs';
import { registration } from './registry.mjs';

export function checkStages(request, proofs) {
  return replay(request, proofs, false);
}

export function checkPrefix(request, proofs) {
  return replay(request, proofs, true);
}

async function replay(request, proofs, prefix) {
  const { plan, deployment, initial, pairs, anchors } = structuredClone(request);
  assert.ok(Array.isArray(pairs) && pairs.length >= 21 && pairs.length <= 24);
  if (!prefix) assert.equal(pairs.length, 24);
  assert.ok(Array.isArray(proofs) && proofs.length === pairs.length);
  const stages = ['setup', 'N07b', 'N07a', 'N06'];
  assert.deepEqual(anchors.map(item => item.stage), stages.slice(0, pairs.length-20));
  let selection;
  const driver = registration(plan.run_id, plan.public_keys, value => { selection = value; });
  let next = driver.next();
  let spent = 0n, lastHeight = initial.blockNumber, lastTime = BigInt(initial.timestamp);
  let lastIndex = -1, lastHash;
  for (const [i, pair] of pairs.entries()) {
    const group = Math.max(0, i-20);
    const { block, observed, stage } = anchors[group];
    const prior = group ? anchors[group-1].block : initial;
    assert.equal(next.done, false);
    assert.equal(next.value.stage, stage);
    assert.equal(pair.reserve.call, i+1);
    assert.equal(pair.spentBefore, String(spent));
    const { gas, fee_per_gas, transaction } = pair.reserve;
    const expected = { deployment, step: next.value, wallets: plan.wallets, submittedHash: '0x'+transaction,
      reserved: { gasLimit: BigInt(gas), maxFeePerGas: BigInt(fee_per_gas) } };
    const result = await checkObservedPair(expected, block, proofs[i], pair, observed);
    const { blockNumber, blockTimestamp, blockHash, index } = result;
    assert.ok(blockNumber > prior.blockNumber && blockTimestamp > BigInt(prior.timestamp),
      'inclusion does not follow previous checkpoint');
    if (blockNumber === lastHeight) {
      assert.equal(blockHash, lastHash);
      assert.ok(index > lastIndex, 'non-increasing transaction index');
    } else {
      assert.ok(blockNumber > lastHeight && blockTimestamp > lastTime, 'reordered blocks');
    }
    lastHeight = blockNumber;
    lastTime = blockTimestamp;
    lastIndex = index;
    lastHash = blockHash;
    assert.equal(result.checkpointHash, block.blockHash);
    spent += result.gasUsed * result.gasPrice;
    next = driver.next(result.result);
  }
  assert.equal(next.done, pairs.length === 24);
  assert.ok(selection);
  if (prefix) {
    const { stage, block } = anchors.at(-1);
    return { stage, selection, blockNumber: lastHeight, blockHash: lastHash,
      checkpointHash: block.blockHash };
  }
  return { calls: pairs.length, stages: anchors.length, spent_wei: String(spent), ...selection };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { request, proofs } = JSON.parse(readFileSync(0, 'utf8'));
  const prefix = process.argv[2] === '--prefix';
  assert.equal(process.argv.length, prefix ? 3 : 2);
  const verify = prefix ? checkPrefix : checkStages;
  process.stdout.write(JSON.stringify(await verify(request, proofs))+'\n');
}
