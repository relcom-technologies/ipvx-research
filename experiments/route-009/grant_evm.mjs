// Local, synthetic BCP 0.2 snapshots from direct MemoryEVM calls.
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const offline = new URL('../../contracts/bcp02/test/offline.mjs', import.meta.url).href;
assert(process.execArgv.some((flag, i, args) => {
  const file = flag === '--import' ? args[i + 1] : flag.startsWith('--import=') ? flag.slice(9) : '';
  return file && (file === offline || pathToFileURL(file).href === offline);
}), 'Run with --import ./contracts/bcp02/test/offline.mjs');
assert.equal(process.argv.length, 3, 'Expected one public roster file');
const file = process.argv[2];
const info = statSync(file);
assert(info.isFile() && info.size <= 65536);
const keys = JSON.parse(readFileSync(file, 'utf8'));
assert(Array.isArray(keys) && keys.length === 43);
for (const pair of keys) {
  assert(Array.isArray(pair) && pair.length === 2);
  for (const key of pair) assert(typeof key === 'string' && /^[0-9a-f]{64}$/i.test(key));
}

const { MemoryEVM, A, B, C, X, word } = await import('../../contracts/bcp02/test/evm.mjs');
const holder = id => id === 1 ? A : id === 2 ? B : C;
const paths = [[1, 3, 4, 8, 14, 19, 22, 2], [1, 23, 24, 28, 34, 39, 42, 2]];

function hex(value, bytes = 32) {
  assert(/^0x[0-9a-f]+$/i.test(value) && value.length === 2 + bytes * 2);
  return value.slice(2).toLowerCase();
}

function integer(value) {
  assert(typeof value === 'bigint' && value >= 0n && Number.isSafeInteger(Number(value)));
  return Number(value);
}

async function snapshot(m, ids, rules, grants) {
  const nodes = [], edges = [], connections = [];
  for (const id of ids) {
    const row = await m.call(m.registry, 'node', [id]);
    assert.equal(row.length, 6);
    const [owner, epoch, sign, encrypt, status, roles] = row;
    const [actual] = await m.call(m.registry, 'ownerOf', [id]);
    assert.equal(owner, actual);
    nodes.push([integer(id), hex(owner, 20), integer(epoch), hex(sign), hex(encrypt),
      integer(status), integer(roles)]);
  }
  for (const rule of rules) {
    const row = await m.call(m.transit, 'edge', [rule]);
    assert.equal(row.length, 9);
    edges.push([hex(rule), ...Array.from(row, integer)]);
  }
  for (const grant of grants) {
    const row = await m.call(m.connection, 'connection', [grant]);
    assert.equal(row.length, 9);
    const allowed = [];
    for (const rule of rules) {
      const [ok] = await m.call(m.connection, 'allowsEdge', [grant, rule]);
      assert.equal(typeof ok, 'boolean');
      if (ok) allowed.push(hex(rule));
    }
    connections.push([hex(grant), ...Array.from(row, integer), allowed]);
  }
  return { nodes, edges, connections };
}

async function sample(change) {
  // Repeat the same construction order in an empty state for each variation.
  const m = await MemoryEVM.create();
  m.registry = await m.construct('NodeRegistry');
  m.transit = await m.construct('TransitPolicy', [m.registry.address]);
  m.connection = await m.construct('ConnectionPolicy', [m.registry.address, m.transit.address]);
  const ids = [];
  async function register(id) {
    const [sign, encrypt] = keys[id - 1];
    const [token] = await m.call(m.registry, 'register',
      ['0x' + sign, '0x' + encrypt, id <= 2 ? 1 : 2], holder(id));
    assert.equal(token, BigInt(id));
    ids.push(token);
  }
  for (let id = 1; id <= 42; id++) await register(id);

  const rules = [], forward = [], reverse = [];
  async function edge(src, dst, cost) {
    const rule = await m.edge(src, dst, word(rules.length + 1), holder(src),
      { cost, size: 1500, mask: 7 });
    await m.accept(m.transit, rule);
    rules.push(rule);
    return rule;
  }
  let middle;
  for (const [index, path] of paths.entries()) {
    for (let i = 1; i < path.length; i++) {
      const src = path[i - 1], dst = path[i];
      forward.push(await edge(src, dst, index + 1));
      const back = await edge(dst, src, index + 1);
      reverse.push(back);
      if (dst === 14 && src === 8) middle = back;
    }
  }
  const unused = await edge(18, 12, 3);
  assert(middle && new Set(rules).size === 29);
  const grants = [];
  for (const [src, dst, allowed] of [[1, 2, forward], [2, 1, reverse]]) {
    assert.equal(allowed.length, 14);
    const [rule] = await m.call(m.connection, 'propose',
      [src, dst, word(30 + grants.length), 3, 7, 1500, allowed.sort()], holder(src));
    await m.accept(m.connection, rule);
    grants.push(rule);
  }

  switch (change) {
    case 'base': break;
    case 'enroll': await register(43); break;
    case 'forward': await m.call(m.connection, 'withdraw', [grants[0], 1, 1], A); break;
    case 'reverse': await m.call(m.connection, 'withdraw', [grants[1], 1, 2], B); break;
    case 'owner': await m.call(m.registry, 'transferFrom', [B, X, 2], B); break;
    case 'edge': await m.call(m.transit, 'withdraw', [middle, 1, 14], C); break;
    case 'unused': await m.call(m.transit, 'withdraw', [unused, 1, 18], C); break;
    default: assert.fail('Unknown snapshot');
  }
  return snapshot(m, ids, rules.sort(), grants);
}

const output = {};
for (const change of ['base', 'enroll', 'forward', 'reverse', 'owner', 'edge', 'unused']) {
  output[change] = await sample(change);
}
process.stdout.write(JSON.stringify(output) + '\n');
