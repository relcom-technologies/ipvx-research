'use strict';

const fs = require('node:fs');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');

class InvalidCase extends Error {}
function check(ok) {
  if (!ok) throw new InvalidCase();
}

const hex = b => b.toString('hex');
function bytes(s) {
  check(typeof s === 'string' && !(s.length % 2) && !/[^0-9a-f]/.test(s));
  return Buffer.from(s, 'hex');
}
function concat(...xs) {
  return Buffer.concat(xs.map(x => typeof x === 'string' ? Buffer.from(x, 'ascii') : x));
}
const hash = (...xs) => crypto.createHash('sha256').update(concat(...xs)).digest();
const be = (n, width) => bytes(BigInt(n).toString(16).padStart(width * 2, '0'));
const octets = (...xs) => Buffer.from(xs);
const nonzero = b => b.some(x => x !== 0);

function requireDistinct(items) {
  check(items.every(nonzero) && new Set(items.map(hex)).size === items.length);
}

function checkSignature(rawKey, message, signature) {
  const key = crypto.createPublicKey({
    format: 'jwk',
    key: { kty: 'OKP', crv: 'Ed25519', x: rawKey.toString('base64url') }
  });
  check(crypto.verify(null, message, key, signature));
}

function parseLocal(local) {
  check(local.length === 312 && local.subarray(0, 4).equals(Buffer.from('IXP3')));
  const registry = local.subarray(36, 56);
  check(nonzero(local.subarray(4, 36)) && nonzero(registry));
  const entries = Array.from({length: 8}, (_, i) => local.subarray(56 + i * 32, 88 + i * 32));
  requireDistinct(entries);
  const profile = hash('IPvX/BOOTSTRAP-003/profile\0', local.subarray(4, 184));
  const start = hash('IPvX/BOOTSTRAP-003/start\0', profile, local.subarray(184));
  return { registry, profile, start, witnesses: entries.slice(0, 4), pins: entries.slice(4) };
}

const mac = slot => octets(2, 1, 0, 0, 0, slot);
const ethernet = (dst, src) => concat(mac(dst), mac(src), octets(0x88, 0xb5));

function enrollment(data, {profile, witnesses, pins}) {
  check(data.length === 4 * (83 + 211));
  const challenges = [], frames = [], pairs = [], registrations = [], keys = witnesses.slice();
  for (let slot = 1; slot <= 4; slot++) {
    const off = (slot - 1) * 294;
    const q = data.subarray(off, off + 83);
    const r = data.subarray(off + 83, off + 294);
    const challenge = q.subarray(51);
    const link = concat(octets(slot), profile, challenge);
    check(q.equals(concat(ethernet(slot, 5), 'IXQ2', link)));
    check(r.subarray(0, 83).equals(concat(ethernet(5, slot), 'IXE2', link)));
    const pair = r.subarray(83, 147);
    const signing = pair.subarray(0, 32), encryption = pair.subarray(32);
    check(hash(pair).equals(pins[slot - 1]));
    checkSignature(signing, concat('IPvX/BOOTSTRAP-002/enroll\0', r.subarray(14, 147)), r.subarray(147));
    frames.push(q, r);
    challenges.push(challenge);
    keys.push(signing, encryption);
    pairs.push(pair);
    registrations.push([hex(signing), hex(encryption)]);
  }
  requireDistinct(challenges);
  requireDistinct(keys);
  return { frames, pairs: Buffer.concat(pairs), registrations };
}

function state(registrations, withdrawn) {
  return hash(JSON.stringify({
    allowed: [[1,3,2],[1,4,2],[2,3,1],[2,4,1]],
    links: [[1,3,1],[3,2,1],[2,4,2],[4,1,2]],
    registrations,
    schema: 'STACK-001',
    withdrawn
  }));
}

function nameTree({profile, registry}) {
  const leaves = ['one.lab', 'two.lab'].map((name, i) => {
    const n = be(i + 1, 32);
    const owner = hash('STACK-001/test owner', n).subarray(0, 20);
    const record = concat(be(1, 8), be(2000000000, 8), be(2000000300, 8), n, owner, be(1, 8));
    const key = hash('IPvX/NAME-001/key\0', profile, registry, name);
    return { record, index: BigInt('0x' + hex(key)), value: hash(octets(0), key, record) };
  });
  const parent = (left, right) => hash(octets(1), left, right);
  function ascend(branch, sibling) {
    branch.value = (branch.index & 1n) ? parent(sibling, branch.value) : parent(branch.value, sibling);
    branch.index >>= 1n;
  }
  const differing = leaves[0].index ^ leaves[1].index;
  check(differing !== 0n);
  const d = differing.toString(2).length - 1;
  let empty = hash(octets(2));
  for (let i = 0; i < d; i++) {
    for (const leaf of leaves) ascend(leaf, empty);
    empty = parent(empty, empty);
  }
  const proofs = leaves.map((leaf, i) =>
    concat(octets(1, 1), be(1n << BigInt(d), 32), leaf.record, leaves[1 - i].value)
  );
  for (const p of proofs) assert.equal(p.length, 150);
  ascend(leaves[0], leaves[1].value);
  for (let i = d + 1; i < 256; i++) {
    empty = parent(empty, empty);
    ascend(leaves[0], empty);
  }
  return { root: leaves[0].value, proofs };
}

function checkpoints(local, root, registrations, source, votes) {
  check(votes.length === 3 * 129 || votes.length === 4 * 129);
  let mask = 0;
  const ballots = new Map();
  for (let i = 0; i < votes.length; i += 129) {
    const slot = votes[i];
    check(slot >= 1 && slot <= 4 && !ballots.has(slot));
    mask |= 1 << (slot - 1);
    ballots.set(slot, [votes.subarray(i+1, i+65), votes.subarray(i+65, i+129)]);
  }
  let predecessor = local.start;
  return [1, 2].map(h => {
    const committed = state(registrations, h === 1 ? null : [source, 3 - source]);
    const timestamp = h === 1 ? 2000000000 : 2000000004;
    const body = concat('IXB1', local.profile, be(h, 8), be(timestamp, 8), predecessor,
                        committed, local.registry, root);
    assert.equal(body.length, 168);
    const message = concat('IPvX/BOOTSTRAP-001\0', body);
    const signatures = [];
    for (let slot = 1; slot <= 4; slot++) {
      if (!ballots.has(slot)) continue;
      const signature = ballots.get(slot)[h - 1];
      checkSignature(local.witnesses[slot - 1], message, signature);
      signatures.push(signature);
    }
    const certificate = concat(body, octets(mask), ...signatures);
    assert([361, 425].includes(certificate.length));
    predecessor = hash(message);
    return { identity: hex(predecessor), certificate };
  });
}

function capture({frames, pairs}, proofs, heights, source) {
  function update(slots, selector, {certificate}) {
    for (const slot of slots) {
      frames.push(concat(ethernet(slot, 5), 'IXU2', octets(slot, selector), be(certificate.length, 2),
                         certificate, pairs, ...proofs));
    }
  }
  update([1, 2, 3, 4], 0, heights[0]);
  update([4, 3 - source, source], source, heights[1]);
  assert.equal(frames.length, 15);
  const pcap = [bytes('d4c3b2a1020004000000000000000000ffff000001000000')];
  frames.forEach((frame, i) => {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(i < 12 ? 2000000000 : 2000000004, 0);
    header.writeUInt32LE(i, 4);
    header.writeUInt32LE(frame.length, 8);
    header.writeUInt32LE(frame.length, 12);
    pcap.push(header, frame);
  });
  return hex(hash(...pcap));
}

function assemble(row) {
  const {id, source} = row;
  assert(Number.isSafeInteger(id));
  try {
    check(source === 1 || source === 2);
    const local = parseLocal(bytes(row.local));
    const devices = enrollment(bytes(row.enroll), local);
    const {root, proofs} = nameTree(local);
    const heights = checkpoints(local, root, devices.registrations, source, bytes(row.votes));
    return {
      capture: capture(devices, proofs, heights, source),
      code: 'ACCEPT',
      final: heights[1].identity,
      id,
      initial: heights[0].identity
    };
  } catch (e) {
    if (!(e instanceof InvalidCase)) throw e;
    return { capture: '', code: 'REJECT', final: '', id, initial: '' };
  }
}

const raw = fs.readFileSync(process.argv[2]);
const requests = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
assert.equal(requests.schema, 'BOOTSTRAP-007/requests/1');
assert(Array.isArray(requests.cases));
const result = JSON.stringify({
  answers: requests.cases.map(assemble),
  requests_sha256: hex(hash(raw)),
  schema: 'BOOTSTRAP-007/answers/1'
}, null, 2) + '\n';
assert(Buffer.byteLength(result) <= 65536);
process.stdout.write(result);
