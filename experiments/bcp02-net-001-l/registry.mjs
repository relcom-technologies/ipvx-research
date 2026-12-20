// NET-001-L draft. Construct the exact calls from public run inputs.
// No signer, RPC, transaction submission or retry. A caller advances the generator
// only after checking the previous receipt, including its emitted identifiers.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

const wallets = { A: 'W1', R: 'W1', B: 'W2' };
const roles = { A: 1, R: 2, B: 1 };
const edges = ['AR', 'RA', 'RB', 'BR'];
const paths = { AB: ['AR', 'RB'], BA: ['BR', 'RA'] };

function word(value) {
  assert.equal(typeof value, 'string');
  assert.match(value, /^0x[0-9a-f]{64}$/);
  assert.notEqual(BigInt(value), 0n);
  return value;
}

function call(stage, party, contract, method, args) {
  return { stage, wallet: wallets[party], contract, method, args };
}

export function* registration(runId, publicKeys, onSetup) {
  assert.match(runId, /^[A-Za-z0-9-]{1,64}$/);
  const keys = structuredClone(publicKeys);
  const unique = new Set();
  for (const node of ['A', 'R', 'B', 'rotatedA']) {
    assert.ok(Array.isArray(keys[node]) && keys[node].length === 2);
    for (const key of keys[node]) unique.add(word(key));
  }
  assert.equal(unique.size, 8, 'fresh signing and encryption keys required');

  const nfts = {}, rules = {};
  for (const party of ['A', 'R', 'B']) {
    const id = yield call('setup', party, 'NodeRegistry', 'register', [...keys[party], roles[party]]);
    assert.ok(typeof id === 'bigint' && id > 0n && id < (1n << 256n));
    assert.ok(!Object.values(nfts).includes(id), 'duplicate token id');
    nfts[party] = id;
  }
  for (const name of [...edges, ...Object.keys(paths)]) {
    const [from, to] = name;
    const salt = '0x' + createHash('sha256').update('IPvX/NET-001-L/' + runId + '/' + name).digest('hex');
    const contract = paths[name] ? 'ConnectionPolicy' : 'TransitPolicy';
    const terms = paths[name] ? [7, 2, 1500, paths[name].map(e => rules[e]).sort()] : [1, 1500, 7];
    const id = yield call('setup', from, contract, 'propose', [nfts[from], nfts[to], salt, ...terms]);
    word(id);
    assert.ok(!Object.values(rules).includes(id), 'duplicate rule id');
    rules[name] = id;
    for (const party of [from, to]) {
      yield call('setup', party, contract, 'consent', [id, 1n, nfts[party]]);
    }
  }

  // Return a detached copy immediately after the 21st checked result.
  // Never wait for withdrawals to discover the initial read selection.
  if (onSetup !== undefined) {
    onSetup({ nodes: Object.fromEntries(Object.entries(nfts).map(([k, v]) => [k, String(v)])),
      rules: { ...rules } });
  }

  // Withdrawing RB also breaks the B-R session. Exercise the reverse receipt first.
  yield call('N07b', 'B', 'ConnectionPolicy', 'withdraw', [rules.BA, 1n, nfts.B]);
  yield call('N07a', 'R', 'TransitPolicy', 'withdraw', [rules.RB, 1n, nfts.R]);
  yield call('N06', 'A', 'NodeRegistry', 'setKeys', [nfts.A, ...keys.rotatedA, roles.A]);
  return { nfts, rules };
}
