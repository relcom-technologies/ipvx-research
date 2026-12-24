// Synthetic proof fixtures only. No private keys, signing or live transactions.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { iface } from '../../contracts/bcp02/reg001/runner.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createMPT, createMerkleProof } = require('@ethereumjs/mpt');
const { Transaction, decodeRlp, encodeRlp, getBytes, hexlify, id, keccak256, toBeHex, ZeroHash } = require('ethers');
const quantity = n => n ? toBeHex(n) : '0x';
const key = n => getBytes(encodeRlp(quantity(n)));
const bloom = '0x'+'00'.repeat(256);
const W2 = '0x'+'22'.repeat(20);
const to = '0xf44c3948039e43a34b4dd90bf57af3f86857da3a';

export async function fixture({ index = 1, badEvent = false, previousGas = 22000,
                         status = 1, receiptType = 2, base = 6, priorType = 2 } = {}) {
  const rule = id('fixture edge');
  const step = { stage: 'N07a', wallet: 'W1', contract: 'TransitPolicy', method: 'withdraw',
    args: [rule, 1n, 2n] };
  const abi = iface(step.contract);
  const input = abi.encodeFunctionData(step.method, step.args);
  const log = abi.encodeEventLog(abi.getEvent('Withdrawn'), [rule, badEvent ? 1n : 2n, 2n]);
  // Arbitrary public r/s scalars. Derive a test address, never use a signer.
  const raw = '0x02'+encodeRlp([quantity(11155111), '0x', quantity(3), quantity(8),
    quantity(100000), to, '0x', input, [], '0x', '0x01', '0x01']).slice(2);
  const expected = { step, deployment: { TransitPolicy: to }, submittedHash: keccak256(raw),
    wallets: { W1: Transaction.from(raw).from, W2 }, reserved: { gasLimit: 100000n, maxFeePerGas: 8n } };
  const txs = await createMPT(), receipts = await createMPT();
  const total = index ? 62000 : 40000;
  function encode(type, gas, events, flag) {
    const body = encodeRlp([quantity(flag), quantity(gas), bloom, events]);
    return type ? quantity(type)+body.slice(2) : body;
  }
  const receipt = encode(receiptType, total, [[to, log.topics, log.data]], status);
  await txs.put(key(index), getBytes(raw));
  await receipts.put(key(index), getBytes(receipt));
  if (!index) {
    // RLP(0) is 0x80. The even two-nibble leaf path is compacted to 0x2080.
    // Reconstruct both single-leaf roots without the tree implementation.
    assert.equal(hexlify(txs.root()), keccak256(encodeRlp(['0x2080', raw])));
    assert.equal(hexlify(receipts.root()), keccak256(encodeRlp(['0x2080', receipt])));
  }
  if (index) {
    await txs.put(key(index-1), getBytes(id('prior placeholder')));
    await receipts.put(key(index-1), getBytes(encode(priorType, previousGas, [], 0)));
  }
  const header = encodeRlp([ZeroHash, ZeroHash, to, id('synthetic state'), hexlify(txs.root()), hexlify(receipts.root()),
    bloom, '0x', quantity(1234), quantity(30000000), quantity(total), quantity(123456), '0x', ZeroHash,
    '0x0000000000000000', quantity(base), ZeroHash, '0x', '0x', ZeroHash, ZeroHash]);
  const anchor = { chainId: 11155111, blockHash: keccak256(header), blockNumber: 1234,
    timestamp: 123456, stateRoot: id('synthetic state') };
  const path = async (trie, i) => (await createMerkleProof(trie, key(i))).map(hexlify);
  const evidence = { header, descendants: [], index, transaction: await path(txs, index),
    current: await path(receipts, index), previous: index ? await path(receipts, index-1) : null };
  return { expected, anchor, evidence, digest: keccak256(receipt) };
}

// Synthetic eight-link branch ending before any subsequent registry action.
export function extendWithdrawal(evidence) {
  const fields = decodeRlp(evidence.header);
  assert.equal(fields.length, 21);
  assert.equal(fields[8], toBeHex(122));
  assert.deepEqual(evidence.descendants, []);
  const stateRoot = fields[3];
  const includedAt = Number(fields[11]);
  assert.ok(Number.isSafeInteger(includedAt + 96));
  let blockHash = keccak256(evidence.header);
  const children = [];
  // Empty transaction and receipt tries, zero gas used, unchanged state.
  fields[4] = fields[5] = keccak256(encodeRlp('0x'));
  fields[10] = '0x';
  for (let height = 123; height <= 130; ++height) {
    fields[0] = blockHash;
    fields[8] = toBeHex(height);
    fields[11] = toBeHex(includedAt + 12 * (height - 122));
    const raw = encodeRlp(fields);
    children.push(raw);
    blockHash = keccak256(raw);
  }
  evidence.descendants.push(...children);
  return { blockNumber: 130, blockHash, stateRoot, timestamp: includedAt + 96, chainId: 11155111 };
}

export function breakAt126(evidence) {
  const copy = structuredClone(evidence);
  const fields = decodeRlp(copy.descendants[3]);
  assert.equal(fields[8], toBeHex(126));
  fields[3] = ZeroHash;
  copy.descendants[3] = encodeRlp(fields);
  return copy;
}
