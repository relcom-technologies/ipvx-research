import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { MemoryEVM, A, B } from '../../contracts/bcp02/test/evm.mjs';
import { inclusionInterface } from './inclusion.mjs';
import { MemoryBackend, key, iface } from '../../contracts/bcp02/reg001/runner.mjs';
import { registration } from './registry.mjs';
import './selection_vectors.test.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createAddressFromString: address } = require('@ethereumjs/util');
const { keccak256 } = require('ethers');
const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const pins = read('../bcp02-reg-001-lc/protocol.json').contracts;
const plan = read('./protocol.json');
const keys = { A: [key(1),key(2)], R: [key(3),key(4)], B: [key(5),key(6)], rotatedA: [key(7),key(8)] };

test('the offline verifier uses exactly the compiled methods and events it needs', () => {
  for (const name of ['NodeRegistry', 'TransitPolicy', 'ConnectionPolicy']) {
    const methods = name === 'NodeRegistry' ? ['register', 'setKeys', 'Transfer', 'NodeChanged']
      : ['propose', 'consent', 'withdraw', 'Proposed', 'Consented', 'Withdrawn'];
    const expected = iface(name).fragments.filter(f => methods.includes(f.name));
    const describe = list => list.map(f => f.format('full')).sort();
    assert.equal(expected.length, methods.length);
    assert.deepEqual(describe(inclusionInterface(name).fragments), describe(expected));
  }
});

// Execute constructors locally and put each result at its historical address
// before constructing the next policy. This includes all Solidity immutables.
async function replica() {
  const local = await MemoryEVM.create();
  const state = local.evm.stateManager;
  assert.equal(pins.chain_id, 11155111);
  for (const [i, name] of pins.names.entries()) {
    const at = pins.addresses[i];
    assert.equal(plan.contracts.reg001_run6[name], at);
    const built = await local.construct(name, pins.addresses.slice(0, i));
    const code = await state.getCode(address(built.address));
    assert.equal(keccak256(code), pins.runtime_keccak256[i], name);
    await state.putCode(address(at), code);
  }
  // Runtime copies do not carry constructor storage. Exercise registration
  // against fresh contracts in a separate EVM with their own real addresses.
  const backend = new MemoryBackend(await MemoryEVM.create(), { W1: A, W2: B });
  const deployed = [];
  for (const name of pins.names) deployed.push((await backend.deploy('W1', name, [...deployed])).address);
  return backend;
}

test('rebuild run 6 bytecode, then exercise the L plan on a local EVM', async () => {
  const backend = await replica();
  const send = async (wallet, contract, method, args) => {
    const result = await backend.send(wallet, contract, method, args);
    assert.equal(result.status, 'success', method + ': ' + result.error);
    return result.returned[0];
  };
  // Pre-existing registrations mean NFT numbers must come from receipts.
  for (let i=0; i<3; i++) await send('W1','NodeRegistry','register',[key(21+i),key(31+i),1]);
  const driver = registration('dry-run-1', keys);
  let step = driver.next();
  const setup = [], faults = [];
  const rules = {};
  while (!step.done) {
    const { stage, wallet, contract, method, args } = step.value;
    const result = await send(wallet, contract, method, args);
    if (method === 'propose') rules[args[0] + '-' + args[1]] = result;
    if (stage === 'setup') setup.push(method);
    else faults.push(stage);
    step = driver.next(result);
    if (setup.length !== 21) continue;
    const edge = async id => (await backend.read('TransitPolicy','edge',[rules[id]])).at(-1);
    const allowed = async (conn, id) => (await backend.read('ConnectionPolicy','allowsEdge',[rules[conn],rules[id]]))[0];
    assert.equal(await edge('5-6'), faults.length < 2 ? 1n : 2n);
    assert.equal(await allowed('4-6','5-6'), faults.length < 2);
    assert.equal(await allowed('6-4','6-5'), faults.length === 0);
    assert.equal(await edge('4-5'), faults.length < 3 ? 1n : 2n);
    const node = await backend.read('NodeRegistry','node',[4n]);
    assert.equal(node[1], faults.length < 3 ? 1n : 2n);
    assert.equal(node[2], faults.length < 3 ? keys.A[0] : keys.rotatedA[0]);
  }
  assert.deepEqual(step.value.nfts, { A: 4n, R: 5n, B: 6n });
  assert.equal(setup.length, plan.transactions.before_window.total);
  assert.equal(setup.length + faults.length, plan.transactions.total_max);
  assert.deepEqual(faults, plan.timing.state_change_order);
});

test('reject ambiguous keys and receipts before another call is produced', () => {
  assert.throws(() => registration('bad', {...keys, rotatedA: keys.A}).next(), /fresh/);
  const duplicate = registration('duplicate', keys);
  duplicate.next();
  duplicate.next(12n);
  assert.throws(() => duplicate.next(12n), /duplicate token/);
  const missing = registration('missing', keys);
  missing.next();
  assert.throws(() => missing.next());
  assert.equal(missing.next().done, true);
});

test('handoff once at call 21, without rounding IDs or mutating later calls', () => {
  const offset = 1n << 200n;
  let completed = 0, handoffs = 0;
  const driver = registration('wide', keys, input => {
    assert.equal(completed, 21);
    assert.deepEqual(input.nodes, {A: String(offset + 1n), R: String(offset + 2n), B: String(offset + 3n)});
    assert.deepEqual(Object.keys(input.rules), ['AR', 'RA', 'RB', 'BR', 'AB', 'BA']);
    input.nodes.B = '1';
    input.rules.BA = 'detached';
    handoffs++;
  });
  let step = driver.next();
  while (!step.done) {
    const { method, stage, args } = step.value;
    if (stage === 'N07b') {
      assert.equal(handoffs, 1);
      assert.equal(args[2], offset + 3n);
      assert.notEqual(args[0], 'detached');
    }
    completed++;
    const result = method === 'register' ? offset + BigInt(completed)
      : method === 'propose' ? key(completed) : undefined;
    step = driver.next(result);
  }
  assert.equal(completed, 24);
  assert.equal(handoffs, 1);
});
