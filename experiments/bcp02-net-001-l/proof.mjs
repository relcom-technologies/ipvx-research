// Offline NET-001-L evidence. The block anchor and local submission record
// MUST be authenticated separately. No RPC, signing, wallet or finality code.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { checkInclusion } from './inclusion.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createMPTFromProof, createMerkleProof } = require('@ethereumjs/mpt');
const { Transaction, decodeRlp, encodeRlp, getBytes, hexlify, keccak256, toBeHex } = require('ethers');

function bytes(raw, max) {
  assert.ok(typeof raw === 'string' && raw.length <= 2+2*max && /^0x([0-9a-f]{2})+$/.test(raw));
  return getBytes(raw);
}

function number(raw, max = 8) {
  if (raw === '0x') return 0n;
  assert.notEqual(bytes(raw, max)[0], 0);
  return BigInt(raw);
}

function fields(raw) {
  const values = decodeRlp(raw);
  assert.ok(Array.isArray(values));
  assert.equal(encodeRlp(values), raw);
  return values;
}

// The format follows the Sepolia timestamp schedule, including within a path
// crossing activation. Header authentication remains the caller's responsibility.
export function readSepoliaHeader(raw) {
  const values = fields(raw);
  assert.ok(values.every(value => typeof value === 'string'));
  const timestamp = number(values[11]);
  const amsterdam = timestamp >= 1791294816n;
  assert.equal(values.length, amsterdam ? 23 : 21);
  if (amsterdam) {
    assert.equal(bytes(values[21], 32).length, 32); // EIP-7928 block access list hash
    number(values[22]); // EIP-7843 canonical uint64 slot
  }
  const blockGas = number(values[10]);
  assert.ok(blockGas <= number(values[9]));
  // EIP-8037: each dimension fits in blockGas. Charges after refunds and
  // calldata floors fit in the sum of the two dimensions.
  return { values, timestamp, maxCumulativeGas: amsterdam ? 2n * blockGas : blockGas };
}

async function proven(root, index, proof) {
  assert.ok(Array.isArray(proof) && proof.length >= 1 && proof.length <= 16);
  const nodes = [];
  let size = 0;
  for (const raw of proof) {
    const node = bytes(raw, 262144);
    size += node.length;
    assert.ok(size <= 524288);
    nodes.push(node);
  }
  assert.equal(keccak256(nodes[0]), root);
  const key = getBytes(encodeRlp(index === 0 ? '0x' : toBeHex(index)));
  const trie = await createMPTFromProof(nodes, { root: getBytes(root), useKeyHashing: false });
  const result = await trie.get(key, true);
  assert.ok(result !== null, 'absent index');
  assert.deepEqual((await createMerkleProof(trie, key)).map(hexlify), proof, 'noncanonical path');
  return hexlify(result);
}

function receipt(raw, current) {
  const type = getBytes(raw)[0];
  if (current) assert.equal(type, 2);
  if (type < 0xc0) assert.ok(type >= 1 && type <= 4);
  const record = fields(type >= 0xc0 ? raw : '0x'+raw.slice(4));
  assert.equal(record.length, 4);
  const [status, cumulative, bloom, logs] = record;
  assert.ok(status === '0x01' || (!current && status === '0x'));
  assert.equal(bytes(bloom, 256).length, 256);
  assert.ok(Array.isArray(logs));
  return { cumulative: number(cumulative), logs };
}

// Descendants run from the inclusion block's first child to the pinned
// checkpoint, inclusive. Verify each hash before decoding its fields.
function inclusionHeader(anchor, header, descendants) {
  assert.equal(anchor.chainId, 11155111);
  assert.ok(Number.isSafeInteger(anchor.blockNumber) && anchor.blockNumber > 0);
  assert.ok(Number.isSafeInteger(anchor.timestamp) && anchor.timestamp > 0);
  assert.equal(bytes(anchor.stateRoot, 32).length, 32);
  assert.ok(Array.isArray(descendants) && descendants.length <= 512);
  const height = anchor.blockNumber-descendants.length;
  assert.ok(height > 0);
  let hash = anchor.blockHash, time = BigInt(anchor.timestamp)+1n;
  for (let i = descendants.length; i >= 0; --i) {
    const raw = i === 0 ? header : descendants[i-1];
    assert.equal(keccak256(bytes(raw, 2048)), hash);
    const { values: h, timestamp: stamp, maxCumulativeGas } = readSepoliaHeader(raw);
    assert.equal(number(h[8]), BigInt(height+i));
    assert.ok(stamp > 0n && stamp < time);
    if (i === descendants.length) {
      assert.equal(h[3], anchor.stateRoot);
      assert.equal(stamp, BigInt(anchor.timestamp));
    }
    if (!i) return { h, maxCumulativeGas, blockHash: hash, blockNumber: height };
    assert.equal(bytes(h[0], 32).length, 32);
    hash = h[0];
    time = stamp;
  }
}

export async function proveInclusion(expected, anchor, evidence) {
  expected = structuredClone(expected);
  anchor = { ...anchor };
  const { header, descendants, index, transaction, current, previous } = evidence;
  assert.ok(Number.isSafeInteger(index) && index >= 0 && index < 65536);
  const { h, maxCumulativeGas, blockHash, blockNumber } = inclusionHeader(anchor, header, descendants);
  assert.equal(bytes(h[4], 32).length, 32);
  assert.equal(bytes(h[5], 32).length, 32);
  const base = number(h[15], 32);
  const raw = await proven(h[4], index, transaction);
  assert.equal(keccak256(raw), expected.submittedHash);
  const decoded = Transaction.from(raw);
  assert.ok(decoded.isSigned() && decoded.type === 2 && decoded.serialized === raw);
  assert.ok(decoded.maxFeePerGas >= base && decoded.maxFeePerGas >= decoded.maxPriorityFeePerGas);
  const price = base+decoded.maxPriorityFeePerGas;
  const gasPrice = price > decoded.maxFeePerGas ? decoded.maxFeePerGas : price;
  const encoded = await proven(h[5], index, current);
  const { cumulative, logs } = receipt(encoded, true);
  assert.ok(cumulative <= maxCumulativeGas);
  let before = 0n;
  if (index === 0) {
    assert.equal(previous, null);
  } else {
    before = receipt(await proven(h[5], index-1, previous), false).cumulative;
    assert.ok(before > 0n);
  }
  const gasUsed = cumulative-before;
  const { chainId, from, to, gasLimit, maxFeePerGas, data, value } = decoded;
  const common = { hash: expected.submittedHash, blockHash, blockNumber, index, from, to };
  const tx = { ...common, chainId, gasLimit, maxFeePerGas, data, value };
  // Only the order within this receipt is committed here. Do not report a
  // block-wide log index without checking all earlier receipts.
  const events = logs.map((row, i) => {
    assert.ok(Array.isArray(row) && row.length === 3 && Array.isArray(row[1]));
    return { address: row[0], topics: row[1], data: row[2], transactionHash: common.hash,
      transactionIndex: index, index: i, removed: false, blockHash, blockNumber };
  });
  const result = checkInclusion({ ...expected, tx,
    receipt: { ...common, status: 1, gasUsed, gasPrice, logs: events } });
  return { result, blockHash, blockNumber, blockTimestamp: number(h[11]), checkpointHash: anchor.blockHash,
    index, transactionHash: common.hash,
    receiptHash: keccak256(encoded), gasUsed, gasPrice, status: 1 };
}

// Reconcile one journal entry after the caller validates its chain using
// check_copy. Monetary integers cross the JSON boundary as decimal strings.
export async function checkJournalPair(expected, anchor, evidence, pair) {
  return checkObservedPair(expected, anchor, evidence, pair, pair.included.utc);
}

// For a closed journal, the LC block may be verified after the first mined
// receipt. Bind its age to that stage's separately checked observation.
export async function checkObservedPair(expected, anchor, evidence, pair, observed) {
  const { reserve, included, spentBefore } = structuredClone(pair);
  const { stage } = expected.step;
  assert.equal(reserve.event, 'reserve');
  assert.equal(included.event, 'included');
  assert.ok(Number.isSafeInteger(reserve.call) && reserve.call >= 1 && reserve.call <= 24);
  assert.equal(reserve.stage, stage);
  assert.equal(stage, reserve.call <= 21 ? 'setup' : ['N07b', 'N07a', 'N06'][reserve.call-22]);
  const sequence = 2*reserve.call-1+Math.max(0, reserve.call-21);
  assert.equal(reserve.sequence, sequence);
  assert.equal(included.sequence, sequence+1);
  assert.ok(Number.isSafeInteger(reserve.utc) && Number.isSafeInteger(included.utc));
  assert.ok(Number.isSafeInteger(observed) && reserve.utc <= included.utc && included.utc <= observed);
  assert.ok(anchor.timestamp-observed <= 5 && observed-anchor.timestamp <= 1800);
  assert.ok(typeof spentBefore === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(spentBefore));
  const before = BigInt(spentBefore);
  if (reserve.call === 1) assert.equal(before, 0n);
  const { gasLimit, maxFeePerGas } = expected.reserved;
  assert.equal(reserve.gas, String(gasLimit));
  assert.equal(reserve.fee_per_gas, String(maxFeePerGas));
  assert.equal(reserve.upper_wei, String(before+gasLimit*maxFeePerGas));
  const checked = await proveInclusion(expected, anchor, evidence);
  assert.ok(checked.blockTimestamp+5n >= BigInt(reserve.utc), 'block predates reservation');
  assert.ok(checked.blockTimestamp <= BigInt(included.utc)+5n, 'receipt predates block');
  assert.equal(reserve.transaction, checked.transactionHash.slice(2));
  assert.equal(included.transaction, reserve.transaction);
  assert.equal(included.receipt, checked.receiptHash.slice(2));
  assert.equal(included.gas_used, String(checked.gasUsed));
  assert.equal(included.gas_price, String(checked.gasPrice));
  assert.equal(included.spent_wei, String(before+checked.gasUsed*checked.gasPrice));
  return checked;
}
