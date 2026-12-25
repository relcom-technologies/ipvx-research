// Reassemble consensus bytes from standard execution RPC fields. The caller
// checks ancestry against a separately verified checkpoint before using paths.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { readSepoliaHeader } from './proof.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createMPT, createMerkleProof } = require('@ethereumjs/mpt');
const { encodeRlp, getBytes, hexlify, keccak256, toBeHex } = require('ethers');

function data(value, length) {
  assert.ok(typeof value === 'string' && /^0x(?:[0-9a-fA-F]{2})*$/.test(value), 'RPC data');
  if (length !== undefined) assert.equal(value.length, 2 + 2 * length, 'RPC data width');
  return value.toLowerCase();
}

function quantity(value) {
  assert.ok(typeof value === 'string' && /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/.test(value), 'RPC quantity');
  return value === '0x0' ? '0x' : toBeHex(BigInt(value));
}

const headerFields = [
  ['parentHash',32], ['sha3Uncles',32], ['miner',20], ['stateRoot',32],
  ['transactionsRoot',32], ['receiptsRoot',32], ['logsBloom',256], ['difficulty'],
  ['number'], ['gasLimit'], ['gasUsed'], ['timestamp'], ['extraData',null],
  ['mixHash',32], ['nonce',8], ['baseFeePerGas'], ['withdrawalsRoot',32],
  ['blobGasUsed'], ['excessBlobGas'], ['parentBeaconBlockRoot',32], ['requestsHash',32]
];

export function rpcHeader(block) {
  const values = headerFields.map(([name, size]) => size === undefined
    ? quantity(block[name]) : data(block[name], size ?? undefined));
  assert.ok(values[12].length <= 66);
  assert.equal(block.blockAccessListHash != null, block.slotNumber != null, 'Amsterdam fields');
  if (block.blockAccessListHash != null) values.push(data(block.blockAccessListHash, 32));
  if (block.slotNumber != null) values.push(quantity(block.slotNumber));
  const raw = encodeRlp(values);
  assert.equal(keccak256(raw), data(block.hash, 32), 'RPC header hash');
  return raw;
}

function parity(row) {
  const v = quantity(row.yParity ?? row.v);
  assert.ok(v === '0x' || v === '0x01');
  if (row.v != null) assert.equal(quantity(row.v), v);
  return v;
}

// EIP-2718 payload (no blob sidecars). Keep all scalar quantities as bigints
// or canonical bytes, including legacy v and authorization-list nonces.
function transactionType(row) {
  const value = row.type === undefined ? '0x' : quantity(row.type);
  const type = value === '0x' ? 0 : Number(BigInt(value));
  assert.ok([0, 1, 2, 3, 4].includes(type), 'unsupported transaction type');
  return type;
}

export function rpcTransaction(row) {
  const type = transactionType(row);
  const to = row.to === null ? '0x' : data(row.to, 20);
  const fields = [quantity(row.nonce)];
  if (type <= 1) fields.push(quantity(row.gasPrice));
  else fields.push(quantity(row.maxPriorityFeePerGas), quantity(row.maxFeePerGas));
  fields.push(quantity(row.gas), to, quantity(row.value), data(row.input));
  if (type !== 0) {
    fields.unshift(quantity(row.chainId));
    fields.push(row.accessList.map(entry =>
      [data(entry.address, 20), entry.storageKeys.map(key => data(key, 32))]));
    if (type === 3) fields.push(quantity(row.maxFeePerBlobGas),
      row.blobVersionedHashes.map(hash => data(hash, 32)));
    if (type === 4) fields.push(row.authorizationList.map(auth =>
      [quantity(auth.chainId), data(auth.address, 20), quantity(auth.nonce),
       parity(auth), scalar(auth.r), scalar(auth.s)]));
  }
  fields.push(type === 0 ? quantity(row.v) : parity(row), scalar(row.r), scalar(row.s));
  return envelope(type, fields);
}

// Some execution clients expose r and s as 32-byte DATA, others as QUANTITY.
function scalar(value) {
  assert.ok(typeof value === 'string' && /^0x[0-9a-fA-F]{1,64}$/.test(value));
  return BigInt(value) === 0n ? '0x' : toBeHex(BigInt(value));
}

function envelope(type, fields) {
  const raw = encodeRlp(fields);
  return type === 0 ? raw : toBeHex(type) + raw.slice(2);
}

function receipt(row) {
  const status = quantity(row.status);
  assert.ok(status === '0x' || status === '0x01');
  return envelope(transactionType(row), [status, quantity(row.cumulativeGasUsed),
    data(row.logsBloom, 256), row.logs.map(log =>
      [data(log.address, 20), log.topics.map(topic => data(topic, 32)), data(log.data)])]);
}

const key = index => getBytes(encodeRlp(index === 0 ? '0x' : toBeHex(index)));

export async function blockPaths(block, receipts, targets) {
  const header = rpcHeader(block);
  const rows = block.transactions;
  assert.ok(Array.isArray(rows) && rows.length > 0 && rows.length <= 65536);
  assert.ok(Array.isArray(receipts) && rows.length === receipts.length);
  assert.ok(Array.isArray(targets) && targets.length > 0 && targets.length <= 24);
  for (const { index, hash } of targets) {
    assert.ok(Number.isSafeInteger(index) && index >= 0 && index < rows.length);
    assert.equal(data(rows[index].hash, 32), data(hash, 32), 'requested transaction');
  }
  const txs = await createMPT(), recs = await createMPT();
  for (const [i, tx] of rows.entries()) {
    const rec = receipts[i], raw = rpcTransaction(tx);
    const hash = keccak256(raw);
    assert.equal(hash, data(tx.hash, 32));
    assert.equal(hash, data(rec.transactionHash, 32));
    assert.equal(transactionType(tx), transactionType(rec));
    for (const item of [tx, rec]) {
      assert.equal(data(item.blockHash, 32), data(block.hash, 32));
      assert.equal(quantity(item.blockNumber), quantity(block.number));
      assert.equal(quantity(item.transactionIndex), i === 0 ? '0x' : toBeHex(i));
    }
    await txs.put(key(i), getBytes(raw));
    await recs.put(key(i), getBytes(receipt(rec)));
  }
  assert.equal(hexlify(txs.root()), data(block.transactionsRoot, 32), 'transaction root');
  assert.equal(hexlify(recs.root()), data(block.receiptsRoot, 32), 'receipt root');
  const path = async (tree, index) => {
    const nodes = await createMerkleProof(tree, key(index));
    assert.ok(nodes.length <= 16 && nodes.every(n => n.length <= 262144));
    assert.ok(nodes.reduce((total, n) => total + n.length, 0) <= 524288);
    return nodes.map(hexlify);
  };
  const output = [];
  let encodedSize = 2;
  for (const { index } of targets) {
    const proof = { header, descendants: [], index, transaction: await path(txs, index),
      current: await path(recs, index), previous: index ? await path(recs, index-1) : null };
    encodedSize += JSON.stringify(proof).length + 1;
    assert.ok(encodedSize <= 16 * 1024 * 1024, 'stage proof size');
    output.push(proof);
  }
  return output;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    assert.ok(size <= 20 * 1024 * 1024, 'local conversion input limit');
    chunks.push(chunk);
  }
  const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const output = input.headers ? input.headers.map(block => {
    const raw = rpcHeader(block);
    readSepoliaHeader(raw);
    return raw;
  }) : await blockPaths(input.block, input.receipts, input.targets);
  console.log(JSON.stringify(output));
}
