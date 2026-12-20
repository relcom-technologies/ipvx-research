import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import { blockPaths, rpcHeader, rpcTransaction } from './witness.mjs';
import { readSepoliaHeader } from './proof.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createMPTFromProof } = require('@ethereumjs/mpt');
const { decodeRlp, encodeRlp, getBytes, hexlify, keccak256, toBeHex } = require('ethers');
const { block, receipts, otherTransactions } = JSON.parse(readFileSync(new URL('./witness-vectors.json', import.meta.url)));
const targets = block.transactions.map((tx, index) => ({ index, hash: tx.hash }));

test('published execution-apis block 60 and receipts reconstruct both roots and all three positions', async () => {
  const proofs = await blockPaths(block, receipts, targets);
  assert.equal(keccak256(proofs[0].header), '0x52bccfc9c4d4874b1898c0fbd0ae3b598a0edc7b94d9b796857dbbe1093c32e0');
  // The upstream fixture activates Amsterdam in its own genesis schedule.
  assert.throws(() => readSepoliaHeader(proofs[0].header));
  async function leaf(root, index, proof) {
    const trie = await createMPTFromProof(proof.map(getBytes), { root: getBytes(root), useKeyHashing: false });
    return hexlify(await trie.get(getBytes(encodeRlp(index ? toBeHex(index) : '0x')), true));
  }
  for (const [i, path] of proofs.entries()) {
    assert.equal(keccak256(await leaf(block.transactionsRoot, i, path.transaction)), targets[i].hash);
    const raw = await leaf(block.receiptsRoot, i, path.current);
    const receipt = decodeRlp(i === 0 ? '0x'+raw.slice(4) : raw);
    assert.equal(BigInt(receipt[1]), BigInt(receipts[i].cumulativeGasUsed));
    if (i) assert.deepEqual(path.previous, proofs[i-1].current);
    else assert.equal(path.previous, null);
  }
  const types = new Set();
  for (const tx of [...block.transactions, ...Object.values(otherTransactions)]) {
    assert.equal(keccak256(rpcTransaction(tx)), tx.hash);
    types.add(Number(tx.type));
  }
  assert.deepEqual([...types].sort(), [0,1,2,3,4]);
});

test('missing, displaced or inconsistent entries terminate reconstruction', async () => {
  for (const change of [
    (b, r) => { r.pop(); }, (b, r) => { r.reverse(); },
    (b, r) => { r[1].cumulativeGasUsed = '0x1'; },
    (b, r) => { r[0].type = '0x2'; }, (b, r) => { r[0].transactionIndex = '0x2'; },
    (b, r) => { r[2].blockHash = b.parentHash; },
    b => { b.transactions[0].value = '0x42'; }, b => { b.transactions[2].transactionIndex = '0x0'; }
  ]) {
    const b = structuredClone(block), r = structuredClone(receipts);
    change(b, r);
    await assert.rejects(blockPaths(b, r, targets));
  }
  for (const name of ['slotNumber','blockAccessListHash','requestsHash','transactionsRoot']) {
    const b = { ...block };
    delete b[name];
    assert.throws(() => rpcHeader(b));
  }
  await assert.rejects(blockPaths(block, receipts, [{ index: 1, hash: targets[0].hash }]));
});
