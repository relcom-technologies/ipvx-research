// Recompute all four cumulative states in one in-memory EVM. Public test keys
// only. Stdout is consumed by test_cycle_l.py, with network access disabled.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { MemoryEVM, A, B } from '../../contracts/bcp02/test/evm.mjs';
import { MemoryBackend } from '../../contracts/bcp02/reg001/runner.mjs';
import { registration } from './registry.mjs';
import { checkInclusion } from './inclusion.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createAddressFromString, bytesToHex } = require('@ethereumjs/util');
const { keccak256, id: digest } = require('ethers');
const { keys } = JSON.parse(readFileSync(new URL('../../integration/bcp02/tests/contract-reads.json', import.meta.url)));
const pair = id => ['signing', 'encryption'].map(k => '0x' + keys[id][k].public_key_hex);
const evm = await MemoryEVM.create();
const backend = new MemoryBackend(evm, { W1: A, W2: B });
const names = ['NodeRegistry', 'TransitPolicy', 'ConnectionPolicy'];
const addresses = [], codes = {};
for (const name of names) {
  const { address } = await backend.deploy('W1', name, [...addresses]);
  addresses.push(address);
  codes[address] = bytesToHex(await evm.evm.stateManager.getCode(createAddressFromString(address)));
}
const [registry, transit, connection] = names.map(name => backend.contracts[name]);
const stages = {}, edges = {}, connections = {}, ids = [], checked = [];
const parties = { 1: 'a', 2: 'r', 3: 'b' };

async function capture() {
  const e = Object.values(edges), c = Object.values(connections);
  const views = [
    [transit, 'registry', []], [connection, 'registry', []], [connection, 'transit', []],
    ...ids.flatMap(id => [[registry, 'node', [id]], [registry, 'ownerOf', [id]]]),
    ...e.map(id => [transit, 'edge', [id]]),
    ...c.map(id => [connection, 'connection', [id]]),
    ...c.flatMap(id => e.map(edge => [connection, 'allowsEdge', [id, edge]])),
  ];
  const reads = {};
  for (const [contract, name, args] of views) {
    const result = await evm.attempt(contract, name, args);
    assert.ok(!result.exceptionError, name);
    const data = contract.iface.encodeFunctionData(name, args);
    reads[contract.address + ':' + data] = bytesToHex(result.returnValue);
  }
  return reads;
}

const plan = registration('public-fixture', { A: pair(1), R: pair(2), B: pair(3), rotatedA: pair(101) });
const deployment = Object.fromEntries(names.map((name, i) => [name, addresses[i]]));
let number = 0;
let step = plan.next(), previous = 'setup';
while (!step.done) {
  const { stage, wallet, contract, method, args } = step.value;
  if (stage !== previous) stages[previous] = await capture();
  previous = stage;
  const c = backend.contracts[contract], from = backend.wallets[wallet];
  const result = await evm.attempt(c, method, args, from);
  assert.ok(!result.exceptionError, method);
  // Only the envelope is synthetic. Preserve the actual emitting contract,
  // order, topics and ABI data of every EVM log.
  const submittedHash = digest('fixture transaction ' + ++number);
  const block = { blockNumber: number, blockHash: digest('fixture block ' + number) };
  const common = { ...block, hash: submittedHash, from, to: c.address, index: 0 };
  // Tiny synthetic fee units for the journal tests. No chain cost estimate.
  const reserved = { gasLimit: 50n, maxFeePerGas: 2n };
  const tx = { ...common, ...reserved, data: c.iface.encodeFunctionData(method, args), value: 0n, chainId: 11155111n };
  const logs = result.logs.map(([address, topics, data], index) => ({
    ...block, transactionHash: submittedHash, transactionIndex: 0, index, removed: false,
    address: bytesToHex(address), topics: topics.map(bytesToHex), data: bytesToHex(data)
  }));
  const receipt = { ...common, status: 1, gasUsed: 20n, gasPrice: 1n, logs };
  const input = { wallets: backend.wallets, deployment, step: step.value, submittedHash, reserved, tx, receipt };
  const id = checkInclusion(input);
  checked.push({ stage, transaction: submittedHash, status: receipt.status,
    gas: String(tx.gasLimit), fee: String(tx.maxFeePerGas), used: String(receipt.gasUsed),
    price: String(receipt.gasPrice),
    receipt: digest(JSON.stringify(receipt, (_, v) => typeof v === 'bigint' ? String(v) : v)) });
  if (method === 'register' || method === 'propose') {
    assert.equal(id, c.iface.decodeFunctionResult(method, result.returnValue)[0]);
  }
  for (const change of [
    v => { v.tx.chainId = 1n; }, v => { v.tx.data += '00'; },
    v => { v.tx.gasLimit++; }, v => { v.tx.maxFeePerGas++; },
    v => { v.receipt.gasUsed = 51n; }, v => { v.receipt.gasPrice = 3n; },
    v => { v.receipt.gasUsed = 20; }, v => { v.receipt.gasPrice = -1n; },
    v => { v.receipt.status = 0; }, v => { v.receipt.logs[0].removed = true; },
    v => { v.receipt.logs[0].transactionHash = digest('other'); },
    v => { v.receipt.logs[0].address = from; }, v => { v.receipt.logs.at(-1).data += '00'; },
    v => { v.receipt.logs.push(v.receipt.logs[0]); }, v => { v.receipt.logs[0].topics[1] = digest('wrong rule'); }
  ]) {
    const changed = structuredClone(input);
    change(changed);
    assert.throws(() => checkInclusion(changed));
  }
  if (method === 'register') ids.push(id);
  if (method === 'propose') {
    const rules = contract === 'TransitPolicy' ? edges : connections;
    rules[parties[args[0]] + parties[args[1]]] = id;
  }
  step = plan.next(id);
}
stages[previous] = await capture();
assert.equal(number, 24);
assert.deepEqual(step.value.nfts, { A: 1n, R: 2n, B: 3n });
assert.deepEqual(Object.keys(stages), ['setup', 'N07b', 'N07a', 'N06']);
console.log(JSON.stringify({ addresses, codes, hashes: addresses.map(a => keccak256(codes[a])),
                             edges, connections, stages, checked }));
