// The only public audit entry point is audit.py. It checks the signed review,
// detached inputs, journal, budgets and four checkpoints before this step.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { checkObservedPair } from './proof.mjs';
import { registration } from './registry.mjs';

export async function checkStages(request, proofs) {
  const { plan, deployment, initial, pairs, anchors } = structuredClone(request);
  assert.equal(pairs.length, 24);
  assert.ok(Array.isArray(proofs) && proofs.length === pairs.length);
  assert.deepEqual(anchors.map(item => item.stage), ['setup', 'N07b', 'N07a', 'N06']);
  const driver = registration(plan.run_id, plan.public_keys);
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
    spent += result.gasUsed * result.gasPrice;
    next = driver.next(result.result);
  }
  assert.equal(next.done, true);
  return { calls: pairs.length, stages: anchors.length, spent_wei: String(spent),
    nodes: Object.fromEntries(Object.entries(next.value.nfts).map(([k, v]) => [k, String(v)])),
    rules: next.value.rules };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { request, proofs } = JSON.parse(readFileSync(0, 'utf8'));
  process.stdout.write(JSON.stringify(await checkStages(request, proofs))+'\n');
}
