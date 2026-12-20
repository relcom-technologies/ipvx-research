import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import { proveInclusion, checkObservedPair } from './proof.mjs';
import { fixture, extendWithdrawal, breakAt126 } from './proof_fixture.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { decodeRlp, encodeRlp, id, keccak256, toBeHex, ZeroHash } = require('ethers');
const quantity = n => n ? toBeHex(n) : '0x';

const check = f => proveInclusion(f.expected, f.anchor, f.evidence);

test('walk from the trusted checkpoint to an earlier inclusion without skipping a block', async () => {
  const sample = await fixture();
  const { evidence, anchor } = sample;
  const included = { ...anchor };
  function append(height, parent = anchor.blockHash, stamp = anchor.timestamp+12) {
    const fields = decodeRlp(evidence.header);
    fields[0] = parent;
    fields[8] = quantity(height);
    fields[11] = quantity(stamp);
    fields[3] = id('state '+height);
    fields[4] = id('transactions '+height);
    fields[5] = id('receipts '+height);
    const raw = encodeRlp(fields);
    evidence.descendants.push(raw);
    Object.assign(anchor, { blockNumber: height, blockHash: keccak256(raw), timestamp: stamp, stateRoot: fields[3] });
  }
  append(1235);
  append(1236);
  const output = await check(sample);
  assert.equal(output.blockNumber, included.blockNumber);
  assert.equal(output.blockHash, included.blockHash);
  assert.equal(output.checkpointHash, anchor.blockHash);
  for (const change of [
    s => { s.evidence.descendants.shift(); }, s => { s.evidence.descendants.reverse(); },
    s => { s.evidence.descendants.push(...Array(511).fill('0x')); },
    s => { s.anchor.stateRoot = ZeroHash; }, s => { s.anchor.timestamp++; }
  ]) {
    const bad = structuredClone(sample);
    change(bad);
    await assert.rejects(check(bad));
  }
  const tip = { ...anchor };
  for (const args of [[1237, id('unrelated parent')], [1238], [1237, tip.blockHash, tip.timestamp]]) {
    append(...args);
    await assert.rejects(check(sample));
    evidence.descendants.pop();
    Object.assign(anchor, tip);
  }
});

test('Sepolia receipt accounting and header shape on both sides of Amsterdam', async () => {
  const activation = 1791294816;
  const suffix = [id('block access list'), quantity(11296768)];
  function at(original, timestamp, gas, extra) {
    const f = structuredClone(original);
    const h = decodeRlp(f.evidence.header);
    h[10] = quantity(gas);
    h[11] = quantity(timestamp);
    f.evidence.header = encodeRlp([...h, ...extra]);
    Object.assign(f.anchor, { timestamp, blockHash: keccak256(f.evidence.header) });
    return f;
  }
  const original = await fixture(); // committed cumulative 62,000, payer delta 40,000
  const old = at(original, activation - 12, 62000, []);
  const next = at(original, activation, 45000, suffix);
  assert.equal((await check(old)).gasUsed, 40000n);
  assert.equal((await check(next)).gasUsed, 40000n);
  assert.equal((await check(at(original, activation, 31000, suffix))).gasUsed, 40000n);
  for (const [time, gas, extra] of [
    [activation - 12, 61999, []], [activation - 12, 62000, suffix],
    [activation, 62000, []], [activation, 62000, suffix.slice(0, 1)],
    [activation, 30999, suffix], [activation, 45000, ['0x12', suffix[1]]],
    [activation, 45000, [suffix[0], '0x0001']], [activation, 45000, [suffix[0], '0x01'+'00'.repeat(8)]]
  ]) await assert.rejects(check(at(original, time, gas, extra)));
  const child = decodeRlp(next.evidence.header);
  child[0] = old.anchor.blockHash;
  child[8] = quantity(old.anchor.blockNumber + 1);
  const raw = encodeRlp(child);
  old.evidence.descendants.push(raw);
  old.anchor = { ...old.anchor, blockNumber: old.anchor.blockNumber + 1,
    timestamp: activation, blockHash: keccak256(raw) };
  assert.equal((await check(old)).blockNumber, old.anchor.blockNumber - 1);
  const staleShape = encodeRlp(child.slice(0, 21));
  old.evidence.descendants[0] = staleShape;
  old.anchor.blockHash = keccak256(staleShape);
  await assert.rejects(check(old));
});

test('transaction and receipt share a proven index, including zero and RLP boundaries', async () => {
  for (const index of [0, 1, 127, 128, 256]) {
    const sample = await fixture({ index, base: index ? 6 : 1, priorType: index === 128 ? 0 : 2 });
    const output = await check(sample);
    assert.equal(output.gasUsed, 40000n);
    assert.equal(output.gasPrice, index ? 8n : 4n);
    assert.equal(output.transactionHash, sample.expected.submittedHash);
    assert.equal(output.receiptHash, sample.digest);
    assert.equal(output.index, index);
    assert.equal(output.result, undefined);
  }
});

test('reject unbound roots, reordered, excessive and cross-index paths and reservation drift', async () => {
  const original = await fixture();
  for (const mutate of [
    s => { s.anchor.chainId = 1; }, s => { s.anchor.blockNumber++; },
    s => { s.anchor.blockHash = id('unrelated'); },
    s => { s.expected.submittedHash = id('other transaction'); },
    s => { s.expected.reserved.gasLimit--; }, s => { s.expected.wallets.W1 = s.expected.wallets.W2; },
    s => { s.evidence.header += '00'; }, s => { s.evidence.index = 0; },
    s => { s.evidence.index = -1; }, s => { s.evidence.index = 1.5; },
    s => { s.evidence.transaction = s.evidence.current; },
    s => { s.evidence.transaction.pop(); }, s => { s.evidence.current.reverse(); },
    s => { s.evidence.current.push(s.evidence.current[0]); },
    s => { s.evidence.current = Array(17).fill('0x01'); },
    s => { s.evidence.previous = null; }, s => { s.evidence.previous = s.evidence.current; },
    s => { s.evidence.current[1] += '00'; }, s => { s.evidence.previous[1] += '00'; },
    s => { s.evidence.current[0] = '0x'+'ab'.repeat(262145); }
  ]) {
    const changed = structuredClone(original);
    mutate(changed);
    await assert.rejects(check(changed));
  }
  const first = await fixture({ index: 0 });
  first.evidence.previous = original.evidence.previous;
  await assert.rejects(check(first));
});

test('reject a committed failure, wrong event or type, fee and cumulative gas errors', async () => {
  for (const options of [{ status: 0 }, { badEvent: true }, { receiptType: 1 }, { base: 9 },
                         { previousGas: 62000 }, { previousGas: 63000 }, { priorType: 5 }]) {
    await assert.rejects(check(await fixture(options)));
  }
});

test('verify a public N07a receipt at 122 against checkpoint 130 with ordinary sender recovery', async () => {
  const { expected, evidence, digest } = await fixture();
  const header = decodeRlp(evidence.header);
  header[8] = toBeHex(122);
  evidence.header = encodeRlp(header);
  const included = keccak256(evidence.header);
  const anchor = extendWithdrawal(evidence);
  const transaction = expected.submittedHash.slice(2);
  const pair = {
    spentBefore: '100',
    reserve: { event: 'reserve', call: 23, sequence: 47, utc: 123454, stage: 'N07a',
      gas: '100000', fee_per_gas: '8', upper_wei: '800100', transaction },
    included: { event: 'included', sequence: 48, utc: 123457, transaction,
      receipt: digest.slice(2), gas_used: '40000', gas_price: '8', spent_wei: '320100' }
  };
  const verify = (proof, point = anchor, journal = pair) =>
    checkObservedPair(expected, point, proof, journal, anchor.timestamp + 50);
  const result = await verify(evidence);
  assert.equal(result.blockHash, included);
  assert.equal(result.blockNumber, 122);
  assert.equal(result.checkpointHash, anchor.blockHash);
  assert.equal(anchor.blockNumber, 130);
  await assert.rejects(verify(breakAt126(evidence)));
  await assert.rejects(verify(evidence, { ...anchor, stateRoot: id('other root') }));
  await assert.rejects(verify(evidence, anchor, { ...pair,
    included: { ...pair.included, receipt: id('other receipt').slice(2) } }));
});
