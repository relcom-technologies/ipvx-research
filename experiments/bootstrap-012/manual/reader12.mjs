#!/usr/bin/env node
// Offline IXR2 transcript validator. State lasts for just one invocation.
import { readSync, writeSync } from 'node:fs';
import { createHash, createPublicKey, verify } from 'node:crypto';

const epoch = 2000000000n;
const octets = (...bytes) => Buffer.from(bytes);
const hex = bytes => bytes.toString('hex');

function check(condition) {
  if (!condition) throw new Error('REJECT');
}

function hash(...parts) {
  const sha = createHash('sha256');
  for (const part of parts) sha.update(part);
  return sha.digest();
}

function integer(value, size = 8) {
  return Buffer.from(value.toString(16).padStart(2 * size, '0'), 'hex');
}

class Bytes {
  constructor(bytes) {
    this.bytes = bytes;
    this.pos = 0;
  }
  take(size) {
    const start = this.pos;
    this.pos += size;
    check(this.pos <= this.bytes.length);
    return this.bytes.subarray(start, this.pos);
  }
  match(value) {
    const expected = typeof value === 'string' ? Buffer.from(value) : value;
    check(this.take(expected.length).equals(expected));
  }
  u8() { return this.take(1)[0]; }
  u16() { return this.take(2).readUInt16BE(); }
  u64() { return this.take(8).readBigUInt64BE(); }
  end() { check(this.pos === this.bytes.length); }
}

function distinct(keys) {
  check(keys.every(key => key.some(byte => byte !== 0)));
  check(new Set(keys.map(hex)).size === keys.length);
}

function pins(local) {
  const p = new Bytes(local);
  p.match('IXP3');
  const network = p.take(32);
  const registry = p.take(20);
  check(network.some(Boolean) && registry.some(Boolean));
  const witnesses = Array.from({length: 4}, () => p.take(32));
  const devices = Array.from({length: 4}, () => p.take(32));
  p.end();
  distinct([...witnesses, ...devices]);
  const keys = witnesses.map(key => createPublicKey({
    format: 'jwk',
    key: {kty: 'OKP', crv: 'Ed25519', x: key.toString('base64url')}
  }));
  const profile = hash('IPvX/BOOTSTRAP-003/profile\0', local.subarray(4, 184));
  const start = hash('IPvX/BOOTSTRAP-003/start\0', profile, local.subarray(184));
  return {registry, witnesses, devices, keys, profile, start};
}

function names({profile, registry}) {
  const entries = ['one.lab', 'two.lab'].map((name, i) => {
    const node = integer(i + 1, 32);
    const owner = hash('STACK-001/test owner', node).subarray(0, 20);
    const record = Buffer.concat([
      integer(1), integer(epoch), integer(epoch + 300n), node, owner, integer(1)
    ]);
    const key = hash('IPvX/NAME-001/key\0', profile, registry, name);
    return {record, path: BigInt('0x' + hex(key)), branch: hash(octets(0), key, record)};
  });
  const [a, b] = entries;
  const difference = a.path ^ b.path;
  check(difference !== 0n);
  const split = difference.toString(2).length - 1;
  const parent = (left, right) => hash(octets(1), left, right);
  let empty = hash(octets(2));
  let proofs;
  for (let level = 0; level < 256; ++level) {
    const bit = 1n << BigInt(level);
    const ascend = (entry, sibling) => {
      entry.branch = (entry.path & bit) === 0n
        ? parent(entry.branch, sibling)
        : parent(sibling, entry.branch);
    };
    // Capture siblings just before the two paths join. From there only a is needed.
    if (level === split) {
      const prefix = Buffer.concat([octets(1, 1), integer(bit, 32)]);
      proofs = Buffer.concat([prefix, a.record, b.branch, prefix, b.record, a.branch]);
      ascend(a, b.branch);
    } else {
      ascend(a, empty);
      if (level < split) ascend(b, empty);
    }
    empty = parent(empty, empty);
  }
  return {root: a.branch, proofs};
}

function commission(local, pairs) {
  const reader = new Bytes(pairs);
  const publicKeys = [...local.witnesses];
  const registrations = local.devices.map(pin => {
    const signing = reader.take(32);
    const encryption = reader.take(32);
    check(pin.equals(hash(signing, encryption)));
    publicKeys.push(signing, encryption);
    return [hex(signing), hex(encryption)];
  });
  reader.end();
  distinct(publicKeys);
  const {root, proofs} = names(local);
  const states = [null, [1,2], [2,1]].map(withdrawn => hash(JSON.stringify({
    allowed: [[1,3,2],[1,4,2],[2,3,1],[2,4,1]],
    links: [[1,3,1],[3,2,1],[2,4,2],[4,1,2]],
    registrations,
    schema: 'STACK-001',
    withdrawn
  })));
  return {root, states, support: Buffer.concat([pairs, proofs])};
}

function update(frame, local, relay, elapsed, fixed) {
  const f = new Bytes(frame);
  f.match(octets(2,1,0,0,0,relay, 2,1,0,0,0,5, 0x88,0xb5));
  f.match('IXU2');
  check(f.u8() === relay);
  const selector = f.u8();
  check(selector <= 2);
  const length = f.u16();
  const certificate = new Bytes(f.take(length));
  if (!fixed) fixed = commission(local, frame.subarray(f.pos, f.pos + 256));
  f.match(fixed.support);
  f.end();

  const body = certificate.take(168);
  const fields = new Bytes(body);
  fields.match('IXB1');
  fields.match(local.profile);
  const height = fields.u64();
  check(height >= 1n && height <= 8n);
  const h = Number(height);
  const time = fields.u64();
  const predecessor = fields.take(32);
  fields.match(fixed.states[selector]);
  fields.match(local.registry);
  fields.match(fixed.root);
  fields.end();

  const mask = certificate.u8();
  if (h === 1) {
    check(time === epoch && selector === 0 && length === 425 && mask === 15);
    check(predecessor.equals(local.start));
  } else {
    check(time > epoch && time <= epoch + 21n && length === 361);
    check([7, 11, 13, 14].includes(mask));
  }
  const issue = Number(time - epoch) * 1000;
  check(issue <= elapsed);
  const signed = Buffer.concat([Buffer.from('IPvX/BOOTSTRAP-001\0'), body]);
  for (let i = 0; i < 4; ++i) {
    if (mask & (1 << i)) check(verify(null, signed, local.keys[i], certificate.take(64)));
  }
  certificate.end();
  return {fixed, h, statement: {identity: hash(signed), predecessor, issue, selector}};
}

function evaluate(data) {
  const source = new Bytes(data);
  source.match('IXR2');
  const local = pins(source.take(312));
  const relay = source.u8();
  const count = source.u8();
  check((relay === 3 || relay === 4) && count >= 1 && count <= 96);
  const seen = new Map();
  const replies = [];
  let fixed, target = 0, installed = 0, previousTime = 0;
  for (let i = 0; i < count; ++i) {
    const elapsed = source.u16();
    const frame = source.take(source.u16());
    check(elapsed >= previousTime && elapsed <= 26000);
    previousTime = elapsed;
    if (i === 0) check(elapsed === 0 && frame.length > 0);
    if (!frame.length) {
      const current = seen.get(installed);
      const decision = slot => {
        if (target > installed) return 4;
        if (elapsed - current.issue >= 4500) return 3;
        return current.selector === slot ? 2 : 1;
      };
      replies.push(target, installed, decision(1), decision(2));
      continue;
    }

    const record = update(frame, local, relay, elapsed, fixed);
    const {h, statement} = record;
    if (i === 0) check(h === 1);
    fixed = record.fixed;
    // Check ordering across gaps as well as both adjacent links.
    for (const [other, old] of seen) {
      if (other === h) check(statement.identity.equals(old.identity));
      if (other < h) check(old.issue < statement.issue);
      if (other > h) check(old.issue > statement.issue);
      if (other === h - 1) check(old.identity.equals(statement.predecessor));
      if (other === h + 1) check(old.predecessor.equals(statement.identity));
    }
    seen.set(h, statement);
    target = Math.max(target, h);
    if (h === installed + 1) installed = h;
  }
  source.end();
  return Buffer.from(replies);
}

try {
  check(process.argv.length === 2);
  const input = Buffer.alloc(96990 + 1);
  let size = 0;
  for (;;) {
    const n = readSync(0, input, size, input.length - size, null);
    if (!n) break;
    size += n;
    check(size < input.length);
  }
  const result = evaluate(input.subarray(0, size));
  if (result.length) writeSync(1, result);
} catch {
  writeSync(2, 'REJECT\n');
  process.exitCode = 1;
}
