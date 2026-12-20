// Synthetic closed journal. No wallet, signer, deployment or network.
// The envelopes use 50 gas and arbitrary r/s scalars. No valid submissions
// are produced. test_audit.py models the two callers in a separate process.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { MemoryEVM, A, B } from '../../contracts/bcp02/test/evm.mjs';
import { key } from '../../contracts/bcp02/reg001/runner.mjs';
import { registration } from './registry.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createAddressFromString: address, bytesToHex, hexToBytes } = require('@ethereumjs/util');
const { encodeRlp, keccak256, toBeHex, id, ZeroHash } = require('ethers');
const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const pins = read('../bcp02-reg-001-lc/protocol.json').contracts;
const bloom = '0x'+'00'.repeat(256);
const fee = 25000000000004n;
const wallets = { W1: A, W2: B };
const keys = { A: [key(1),key(2)], R: [key(3),key(4)], B: [key(5),key(6)], rotatedA: [key(7),key(8)] };
const driver = registration('public-fixture', keys);
const evm = await MemoryEVM.create();
const state = evm.evm.stateManager;
const contracts = {};
for (const [i, name] of pins.names.entries()) {
  const built = await evm.construct(name, pins.addresses.slice(0, i));
  const target = pins.addresses[i].toLowerCase();
  // Copy the fresh constructor state as well as immutable-bearing code.
  // The pinned SimpleStateManager stores both separately by address.
  await state.putCode(address(target), await state.getCode(address(built.address)));
  const prefix = built.address+'_';
  for (const [slot, value] of [...state.topStorageStack()]) {
    if (slot.startsWith(prefix)) await state.putStorage(address(target), hexToBytes(slot.slice(prefix.length)), value);
  }
  assert.equal(keccak256(await state.getCode(address(target))), pins.runtime_keccak256[i]);
  contracts[name] = { ...built, address: target };
}
for (let i=0; i<3; i++) {
  const [n] = await evm.call(contracts.NodeRegistry, 'register', [key(41+i), key(51+i), 1]);
  assert.equal(n, BigInt(i+1));
}

const proofs = [], calls = [], senders = {};
const start = 100000;
let step = driver.next();
let parent = id('initial runtime check');
while (!step.done) {
  const { stage, wallet, contract, method, args } = step.value;
  const c = contracts[contract], caller = wallets[wallet], at = c.address;
  const result = await evm.attempt(c, method, args, caller);
  assert.ok(!result.exceptionError, method);
  const logs = result.logs.map(([source, topics, data]) =>
    [bytesToHex(source), topics.map(bytesToHex), bytesToHex(data)]);
  const n = calls.length+1;
  const stamp = start + (n <= 21 ? n*12 : 1200*(n-21)+12);
  const input = c.iface.encodeFunctionData(method, args);
  const raw = '0x02'+encodeRlp([toBeHex(11155111), toBeHex(n), '0x03', toBeHex(fee),
    '0x32', at, '0x', input, [], '0x', '0x01', '0x01']).slice(2);
  const receipt = '0x02'+encodeRlp(['0x01','0x14',bloom,logs]).slice(2);
  // RLP(0) = 0x80. Construct both single-leaf paths without a trie library.
  const txLeaf = encodeRlp(['0x2080',raw]);
  const receiptLeaf = encodeRlp(['0x2080',receipt]);
  const root = id('state '+n);
  const header = encodeRlp([parent, ZeroHash, at, root, keccak256(txLeaf), keccak256(receiptLeaf),
    bloom, '0x', toBeHex(100+n), toBeHex(30000000), '0x14', toBeHex(stamp), '0x', ZeroHash,
    '0x0000000000000000', toBeHex(fee-2n), ZeroHash, '0x', '0x', ZeroHash, ZeroHash]);
  parent = keccak256(header);
  for (const earlier of proofs) if (stage === 'setup') earlier.descendants.push(header);
  proofs.push({ header, descendants: [], index: 0, transaction: [txLeaf], current: [receiptLeaf], previous: null });
  const hash = keccak256(raw);
  senders[hash] = caller;
  calls.push({ stage, stamp, root, hash, receipt: keccak256(receipt), block: parent });
  const [returned] = c.iface.decodeFunctionResult(method, result.returnValue);
  step = driver.next(returned);
}
assert.equal(calls.length, 24);
assert.deepEqual(step.value.nfts, { A: 4n, R: 5n, B: 6n });
console.log(JSON.stringify({ start, wallets, keys, fee: String(fee), proofs, calls, senders,
  initial: id('initial runtime check'), rules: step.value.rules }));
