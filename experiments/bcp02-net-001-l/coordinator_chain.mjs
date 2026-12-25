// Offline fixture for test_coordinator.py. Spread the 24 locally signed calls
// over one synthetic 12-second chain, with empty blocks in between.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { decodeRlp, encodeRlp, keccak256, toBeHex, toQuantity } = require('ethers');
const { source, slots, last } = JSON.parse(readFileSync(0, 'utf8'));
assert.ok(slots.length === 24 && slots.every((k, i) => k > (slots[i-1] ?? 0)) && slots.at(-1) <= last);
const empty = keccak256(encodeRlp('0x'));
const blocks = [];
let parent = source.initial, root;
for (let k = 1; k <= last; k++) {
  const i = slots.indexOf(k), call = source.calls[Math.max(i, 0)];
  const fields = decodeRlp(source.proofs[Math.max(i, 0)].header);
  const stamp = source.start + 12*k;
  fields[0] = parent;
  fields[8] = toBeHex(100+k);
  fields[11] = toBeHex(stamp);
  if (i < 0) {
    fields[3] = root;
    fields[4] = fields[5] = empty;
    fields[10] = '0x';
  } else {
    root = fields[3];
  }
  const hash = keccak256(encodeRlp(fields)), number = toQuantity(100+k);
  const at = { blockNumber: number, blockHash: hash };
  const block = { ...call.rpcBlock, hash, parentHash: parent, number, timestamp: toQuantity(stamp),
    stateRoot: root, transactionsRoot: fields[4], receiptsRoot: fields[5],
    gasUsed: i < 0 ? '0x0' : call.rpcBlock.gasUsed,
    transactions: i < 0 ? [] : call.rpcBlock.transactions.map(tx => ({ ...tx, ...at })) };
  const receipts = i < 0 ? [] : [{ ...call.rpc, ...at, logs: call.rpc.logs.map(log => ({ ...log, ...at })) }];
  blocks.push({ block, receipts, stamp });
  parent = hash;
}
process.stdout.write(JSON.stringify(blocks));
