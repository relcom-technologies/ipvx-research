import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const vectors = JSON.parse(readFileSync(new URL('./selection-vectors.json', import.meta.url)));
const edges = ['AR', 'RA', 'RB', 'BR'];
const connections = ['AB', 'BA'];
// A withdrawal changes the rule version. Rotation only makes old epochs stale.
const stages = {
  setup: { withdrawn: [], stale: [], AB: ['AR', 'RB'], BA: ['BR', 'RA'] },
  N07b: { withdrawn: ['BA'], stale: [], AB: ['AR', 'RB'], BA: [] },
  N07a: { withdrawn: ['BA', 'RB'], stale: [], AB: ['AR'], BA: [] },
  N06: { withdrawn: ['BA', 'RB'], stale: ['AR', 'RA', 'AB'], AB: [], BA: [] },
};

function checkBody(row, body) {
  assert.equal(body.length, 952, 'snapshot size');
  let offset = 0;
  const hex = n => {
    offset += n;
    return '0x' + body.toString('hex', offset - n, offset);
  };
  const word = n => BigInt(hex(n));
  const uint = n => Number(word(n)); // Only u8, u16 and u32.
  const expected = stages[row.stage];
  assert.deepEqual([word(8), hex(32), hex(32), word(8)],
    [BigInt(row.height), row.block_hash, row.state_root, BigInt(row.timestamp)], 'checkpoint');

  for (const [node, wallet, roles] of [['A', 'W1', 1], ['R', 'W1', 2], ['B', 'W2', 1]]) {
    const rotated = node === 'A' && row.stage === 'N06';
    const keys = vectors.public_keys[rotated ? 'rotatedA' : node];
    assert.deepEqual([hex(20), word(8), hex(32), hex(32), uint(1), uint(1)],
      [vectors.wallets[wallet].toLowerCase(), rotated ? 2n : 1n, ...keys, 1, roles], node);
  }
  for (const name of [...edges, ...connections]) {
    const [from, to] = name;
    const withdrawn = expected.withdrawn.includes(name);
    const status = withdrawn || expected.stale.includes(name) ? 2 : 1;
    assert.deepEqual([word(32), word(32)],
      [BigInt(vectors.nodes[from]), BigInt(vectors.nodes[to])], name + ' direction');
    assert.deepEqual([word(8), word(8), word(8)], [withdrawn ? 2n : 1n, 1n, 1n], name + ' version/epochs');
    if (edges.includes(name)) {
      assert.deepEqual([uint(4), uint(2), uint(4), uint(1)], [1, 1500, 7, status], name);
    } else {
      const bitmap = expected[name].reduce((bits, edge) => bits | (1 << edges.indexOf(edge)), 0);
      assert.deepEqual([uint(4), uint(1), uint(2), uint(1)], [7, 2, 1500, status], name);
      assert.equal(uint(1), bitmap, name + ' permissions');
    }
  }
  assert.equal(offset, body.length);
}

test('public snapshot selection and transition order', () => {
  assert.equal(vectors.version, 1);
  assert.equal(vectors.run_id, 'public-fixture');
  assert.deepEqual(vectors.nodes, { A: '4', R: '5', B: '6' });
  assert.deepEqual(vectors.stages.map(row => row.stage), Object.keys(stages));
  const rules = [...edges, ...connections].map(name => vectors.rules[name]);
  for (const id of rules) assert.match(id, /^0x[0-9a-f]{64}$/);
  assert.equal(new Set(rules).size, 6);
  assert.equal(new Set(Object.values(vectors.public_keys).flat()).size, 8);
  assert.notEqual(vectors.wallets.W1.toLowerCase(), vectors.wallets.W2.toLowerCase());
});

for (const row of vectors.stages) {
  test('public snapshot body at ' + row.stage, () => {
    assert.match(row.body, /^0x(?:[0-9a-f]{2})+$/);
    const body = Buffer.from(row.body.slice(2), 'hex');
    assert.equal(createHash('sha256').update(body).digest('hex'), row.sha256);
    checkBody(row, body);
  });
}

test('reject wrong lengths, reversed AB and a withdrawn RB permission independently of the digest', () => {
  const row = vectors.stages[2]; // N07a
  const body = Buffer.from(row.body.slice(2), 'hex');
  assert.throws(() => checkBody(row, body.subarray(1)), /snapshot size/);
  assert.throws(() => checkBody(row, Buffer.concat([body, Buffer.alloc(1)])), /snapshot size/);
  const ab = 80 + 3 * 94 + 4 * 99;
  const reversed = Buffer.from(body);
  body.copy(reversed, ab, ab + 32, ab + 64);
  body.copy(reversed, ab + 32, ab, ab + 32);
  assert.throws(() => checkBody(row, reversed), /AB direction/);
  body[ab + 96] |= 1 << 2;
  assert.throws(() => checkBody(row, body), /AB permissions/);
});
