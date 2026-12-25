// Synthetic closed journal. All envelopes have only 50 gas and cannot execute.
// The default fixture models the senders. --writer signs locally with two
// throwaway keys in memory and exercises actual sender recovery.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { A, B } from '../../contracts/bcp02/test/evm.mjs';
import { freshRun6, pins } from './run6_fixture.mjs';
import { key } from '../../contracts/bcp02/reg001/runner.mjs';
import { registration } from './registry.mjs';
import { checkInclusion } from './inclusion.mjs';
import { extendWithdrawal, breakAt126 } from './proof_fixture.mjs';
import { captureReads, packetKeys } from './capture_reads.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createAddressFromString: address, bytesToHex } = require('@ethereumjs/util');
const { Transaction, decodeRlp, encodeRlp, keccak256, toBeHex, id, toQuantity, Wallet, ZeroHash } = require('ethers');
const bloom = '0x'+'00'.repeat(256);
const fee = 25000000000004n;
const witnessFixture = process.argv[2] === '--witness';
const signedFixture = witnessFixture || process.argv[2] === '--writer';
const snapshots = signedFixture || process.argv[2] === '--snapshots';
assert.equal(process.argv.length, snapshots ? 3 : 2);
const signers = signedFixture ? { W1: Wallet.createRandom(), W2: Wallet.createRandom() } : {};
const wallets = signedFixture
  ? Object.fromEntries(Object.entries(signers).map(([role, signer]) => [role, signer.address.toLowerCase()]))
  : { W1: A, W2: B };
const nonces = { W1: 0, W2: 0 };
const keys = snapshots ? packetKeys() : { A: [key(1),key(2)], R: [key(3),key(4)], B: [key(5),key(6)], rotatedA: [key(7),key(8)] };
let selection;
const driver = registration('public-fixture', keys, input => { selection = input; });
const { evm, contracts } = await freshRun6();
const state = evm.evm.stateManager;

const deployment = Object.fromEntries(pins.names.map(name => [name, contracts[name].address]));
const addresses = Object.values(deployment), codes = {};
if (snapshots) {
  for (const at of addresses) codes[at] = bytesToHex(await state.getCode(address(at)));
}
const ids = [], edges = {}, connections = {}, stages = {};
const labels = ['A', 'R', 'B'];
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
  const nonce = nonces[wallet]++;
  const raw = signedFixture ? await signers[wallet].signTransaction({
    type: 2, chainId: 11155111, nonce, gasLimit: 50n, maxPriorityFeePerGas: 3n,
    maxFeePerGas: fee, value: 0n, to: at, data: input
  }) : '0x02'+encodeRlp([toBeHex(11155111), toBeHex(n), '0x03', toBeHex(fee),
    '0x32', at, '0x', input, [], '0x', '0x01', '0x01']).slice(2);
  const receipt = '0x02'+encodeRlp(['0x01','0x14',bloom,logs]).slice(2);
  // RLP(0) = 0x80. Construct both single-leaf paths without a trie library.
  const txLeaf = encodeRlp(['0x2080',raw]);
  const receiptLeaf = encodeRlp(['0x2080',receipt]);
  const root = id('state '+n);
  const header = encodeRlp([parent, ZeroHash, at, root, keccak256(txLeaf), keccak256(receiptLeaf),
    bloom, '0x', toBeHex(100+n), toBeHex(30000000), '0x14', toBeHex(stamp), '0x', ZeroHash,
    '0x0000000000000000', toBeHex(fee-2n), ZeroHash, '0x', '0x', ZeroHash, ZeroHash]);
  const parentHash = parent;
  parent = keccak256(header);
  for (const earlier of proofs) if (stage === 'setup') earlier.descendants.push(header);
  proofs.push({ header, descendants: [], index: 0, transaction: [txLeaf], current: [receiptLeaf], previous: null });
  const hash = keccak256(raw);
  senders[hash] = caller;
  calls.push({ stage, stamp, root, hash, receipt: keccak256(receipt), block: parent });
  if (signedFixture) {
    const location = { blockNumber: toQuantity(100+n), blockHash: parent, transactionIndex: '0x0',
      transactionHash: hash };
    Object.assign(calls.at(-1), { raw, nonce, input, rpc: { ...location, from: caller, to: at,
      status: '0x1', type: '0x2', gasUsed: '0x14', cumulativeGasUsed: '0x14',
      effectiveGasPrice: toQuantity(fee), logsBloom: bloom,
      logs: logs.map(([address, topics, data], i) => ({ ...location, address, topics, data,
        logIndex: toQuantity(i), removed: false })) } });
  }
  if (witnessFixture) {
    const tx = Transaction.from(raw);
    const { r, s, yParity } = tx.signature;
    calls.at(-1).rpcBlock = { hash: parent, parentHash, sha3Uncles: ZeroHash,
      miner: at, stateRoot: root, transactionsRoot: keccak256(txLeaf), receiptsRoot: keccak256(receiptLeaf),
      logsBloom: bloom, difficulty: '0x0', number: toQuantity(100+n), gasLimit: toQuantity(30000000),
      gasUsed: '0x14', timestamp: toQuantity(stamp), extraData: '0x', mixHash: ZeroHash,
      nonce: '0x0000000000000000', baseFeePerGas: toQuantity(fee-2n), withdrawalsRoot: ZeroHash,
      blobGasUsed: '0x0', excessBlobGas: '0x0', parentBeaconBlockRoot: ZeroHash, requestsHash: ZeroHash,
      transactions: [{ blockNumber: toQuantity(100+n), blockHash: parent, transactionIndex: '0x0',
        hash, type: '0x2', chainId: toQuantity(11155111), nonce: toQuantity(nonce), gas: '0x32',
        maxPriorityFeePerGas: '0x3', maxFeePerGas: toQuantity(fee), to: at, value: '0x0',
        input, accessList: [], r, s, yParity: toQuantity(yParity) }] };
  }
  const [returned] = c.iface.decodeFunctionResult(method, result.returnValue);
  if (!snapshots) {
    step = driver.next(returned);
    continue;
  }

  // Check real EVM events against the planned calls before using any ID.
  // Caller, fees and block metadata belong only to the fixture.
  const block = { blockNumber: 100+n, blockHash: parent };
  const common = { ...block, hash, from: caller, to: at, index: 0 };
  const reserved = { gasLimit: 50n, maxFeePerGas: fee };
  const checked = checkInclusion({
    deployment, wallets, step: step.value, submittedHash: hash, reserved,
    tx: { ...common, ...reserved, data: input, chainId: 11155111n, value: 0n },
    receipt: { ...common, status: 1, gasUsed: 20n, gasPrice: fee,
      logs: logs.map(([address, topics, data], index) => ({
        ...block, address, topics, data, index, transactionIndex: 0, transactionHash: hash, removed: false
      })) }
  });
  assert.equal(checked, returned);
  if (method === 'register') ids.push(checked);
  if (method === 'propose') {
    const [from, to] = args.slice(0, 2).map(value => labels[ids.indexOf(value)]);
    assert.ok(from && to && from !== to);
    const group = contract === 'TransitPolicy' ? edges : connections;
    group[(from + to).toLowerCase()] = checked;
  }
  if (n === 21) {
    // Freeze the ordered selection after the last consent, before any withdrawal.
    assert.equal(stage, 'setup');
    assert.equal(method, 'consent');
    assert.deepEqual(Object.keys(edges), ['ar', 'ra', 'rb', 'br']);
    assert.deepEqual(Object.keys(connections), ['ab', 'ba']);
    assert.equal(selection, undefined);
  }
  step = driver.next(checked);
  if (n === 21) {
    assert.equal(step.value.stage, 'N07b');
    assert.deepEqual(selection.nodes, Object.fromEntries(labels.map((label, i) => [label, String(ids[i])])));
    assert.deepEqual(selection.rules, Object.fromEntries(Object.entries({ ...edges, ...connections }).map(
      ([name, rule]) => [name.toUpperCase(), rule])));
  }
  if (n >= 21) stages[stage] = await captureReads(evm, contracts, ids, edges, connections);
}
assert.equal(calls.length, 24);
assert.deepEqual(step.value.nfts, { A: 4n, R: 5n, B: 6n });
const output = { start, wallets, keys, fee: String(fee), proofs, calls, senders,
  initial: id('initial runtime check'), rules: step.value.rules };
if (snapshots) {
  assert.deepEqual(selection.nodes, { A: '4', R: '5', B: '6' });
  assert.deepEqual(selection.rules, step.value.rules);
  assert.deepEqual(Object.keys(stages), ['setup', 'N07b', 'N07a', 'N06']);
  // Separate branch of the fixture. The original 23rd and 24th calls
  // are not descendants of this checkpoint and must never be appended.
  const evidence = structuredClone(proofs[21]);
  const anchor = extendWithdrawal(evidence);
  if (witnessFixture) {
    output.laterHeaders = evidence.descendants.map(raw => {
      const h = decodeRlp(raw);
      return { ...calls[21].rpcBlock, hash: keccak256(raw), parentHash: h[0],
        number: toQuantity(h[8]), timestamp: toQuantity(h[11]), transactions: [],
        transactionsRoot: h[4], receiptsRoot: h[5], gasUsed: '0x0' };
    });
  }
  output.later = { anchor, evidence, parent: keccak256(evidence.descendants.at(-2)),
    broken: breakAt126(evidence) };
  Object.assign(output, { selection, addresses, codes, hashes: pins.runtime_keccak256,
    edges, connections, stages });
}
console.log(JSON.stringify(output));
