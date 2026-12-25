// Public historical data. Keep the recorded order; repeated proposals used
// existing state and cannot price the six fresh proposals in NET-001-L.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const raw = readFileSync(new URL('../bcp02-reg-001/runs/run-6-transactions.json', import.meta.url));
export const archiveDigest = createHash('sha256').update(raw).digest('hex');
assert.equal(archiveDigest, '6406944d826e6701a5d473f6045da5d65e03d31e58cf819aa0422b06ba74c4bc');
const archive = JSON.parse(raw);
assert.equal(archive.chain_id, 11155111);
export const receipts = archive.transactions;
export const setupRows = receipts.filter(row => ['register', 'propose', 'consent'].includes(row.fn));
assert.deepEqual(setupRows.map(row => row.fn), [
  ...Array(3).fill('register'), ...Array(6).fill(['propose', 'consent', 'consent']).flat()
]);
