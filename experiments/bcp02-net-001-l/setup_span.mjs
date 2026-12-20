// Offline setup stress fixture. Only the relative inclusion heights come
// from REG-001. Use no archived accounts, submissions, state or signatures.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { decodeRlp, encodeRlp, keccak256, toBeHex } = require('ethers');
const archive = readFileSync(new URL('../bcp02-reg-001/runs/run-6-transactions.json', import.meta.url));
assert.equal(createHash('sha256').update(archive).digest('hex'),
  '6406944d826e6701a5d473f6045da5d65e03d31e58cf819aa0422b06ba74c4bc');
const rows = JSON.parse(archive).transactions.filter(r =>
  ['register', 'propose', 'consent'].includes(r.fn));
assert.deepEqual(rows.map(r => r.fn), [
  ...Array(3).fill('register'), ...Array(6).fill(['propose', 'consent', 'consent']).flat()
]);
const heights = rows.map(r => r.block - rows[0].block + 101);
assert.equal(new Set(heights).size, 21);
assert.equal(heights.at(-1), 286);

const { source, extra } = JSON.parse(readFileSync(0, 'utf8'));
assert.ok([0, 80, 327, 328].includes(extra));
const proofs = source.proofs.slice(0, 21), calls = source.calls.slice(0, 21);
const number = heights.at(-1) + extra;
const all = [];
let parent = source.initial, root;
for (let n = 101; n <= number; n++) {
  const i = heights.indexOf(n);
  const fields = decodeRlp(proofs[i < 0 ? 0 : i].header);
  const stamp = source.start + (n - 100) * 12;
  fields[0] = parent;
  fields[8] = toBeHex(n);
  fields[11] = toBeHex(stamp);
  if (i < 0) {
    fields[3] = root;
    fields[4] = fields[5] = keccak256(encodeRlp('0x'));
    fields[10] = '0x';
  } else {
    root = fields[3];
  }
  const raw = encodeRlp(fields);
  all.push(raw);
  parent = keccak256(raw);
  if (i >= 0) {
    proofs[i].header = raw;
    Object.assign(calls[i], { stamp, block: parent });
  }
}
for (const [i, proof] of proofs.entries()) proof.descendants = all.slice(heights[i] - 100);
process.stdout.write(JSON.stringify({ proofs, calls, number, parent, root,
  stamp: source.start + (number - 100) * 12, prior: keccak256(all.at(-2)) }));
