import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export function check(value, code = 'invalid input') {
  if (!value) throw new Error(code);
}
export const cat = (...buffers) => Buffer.concat(buffers);
export const sha = (...buffers) => createHash('sha256').update(cat(...buffers)).digest();
export const hex = data => data.toString('hex');
export const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
export const natural = n => Number.isSafeInteger(n) && n >= 0;
export const ports = new Map([[7, [4, 13]], [13, [7, 19]]]);
export const zero = Buffer.alloc;
export const u8 = value => { const b = zero(1); b.writeUInt8(value); return b; };
export const u16 = value => { const b = zero(2); b.writeUInt16BE(value); return b; };
export const u64 = value => { const b = zero(8); b.writeBigUInt64BE(BigInt(value)); return b; };
export const nft = id => cat(zero(24), u64(id));
export function bytes(s, n) {
  check(natural(n) && typeof s === 'string' && s.length === n * 2 && /^[a-f0-9]+$/.test(s), 'bad hex');
  return Buffer.from(s, 'hex');
}
export function fields(obj, names) {
  check(obj && typeof obj === 'object' && !Array.isArray(obj) &&
    same(Object.keys(obj).sort(), names.split(' ').sort()), 'wrong fields');
}

// JSON.parse checks the grammar. Counting key tokens before parsing also
// detects duplicate names, even when one spelling uses Unicode escapes.
export function parse(raw) {
  check(raw.every(b => b < 128), 'non-ASCII');
  const line = raw.toString('ascii');
  let keys = 0;
  const tokens = line.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  check(!/[.eE]|-0|null/.test(tokens.replace(/true|false/g, '')), 'invalid JSON scalar');
  const parsed = JSON.parse(line, function (k, v) {
    if (typeof v === 'number') check(Number.isSafeInteger(v), 'inexact integer');
    if (v && typeof v === 'object' && !Array.isArray(v)) keys += Object.keys(v).length;
    return v;
  });
  check(keys === (tokens.match(/:/g) || []).length, 'duplicate JSON key');
  return parsed;
}
export async function* lines(readable, limit = 8192) {
  let pending = zero(0);
  for await (const chunk of readable) {
    pending = cat(pending, chunk);
    let i;
    while ((i = pending.indexOf(10)) !== -1) {
      check(i + 1 <= limit && i > 0 && pending[i - 1] !== 13, 'invalid line');
      const value = parse(pending.subarray(0, i));
      pending = pending.subarray(i + 1);
      yield value;
    }
    check(pending.length < limit, 'line too long');
  }
  check(!pending.length, 'missing LF');
}
export async function write(stream, value, limit = 8192) {
  const data = Buffer.from(JSON.stringify(value) + '\n');
  check(data.length <= limit && data.every(b => b < 128), 'bad output');
  await new Promise((ok, fail) => stream.write(data, err => err ? fail(err) : ok()));
}
export const load = (dir, filename) => parse(readFileSync(join(dir, filename)));

export function validatePair(pair) {
  check(Array.isArray(pair) && pair.length === 2, 'invalid public pair');
  for (const key of pair) check(!bytes(key, 32).equals(zero(32)), 'invalid key');
}
const byRule = (a, b) => a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0;

export class Registry {
  constructor(dir, roster) {
    const r = load(dir, 'registry.json');
    this.params = load(dir, 'parameters.json').constants;
    this.profile = bytes(r.profile, 32);
    this.base = r.utc;
    check(r.utc === 2000000000 && r.nodes.length === 42);
    check(Array.isArray(roster) && roster.length === 42);
    roster.forEach(validatePair);
    check(new Set(roster.flat()).size === 84, 'duplicate public keys');
    const nodes = r.nodes.sort((a,b) => a.nft - b.nft).map((n, i) => {
      check(n.nft === i + 1 && [0,1,2].includes(n.status) &&
        (!n.status || [1,2,3].includes(n.roles)), 'unavailable node');
      return [n.nft, n.owner, n.epoch, ...roster[i], n.status, n.roles];
    });
    const row = x => {
      check([0,1,2].includes(x.status) && natural(x.version), 'bad policy');
      bytes(x.rule, 32);
      return [x.rule, x.source, x.destination, x.version, x.source_epoch, x.destination_epoch];
    };
    const edges = r.edges.sort(byRule).map(e => {
      check(natural(e.cost) && e.cost <= 0xffffffff);
      return [...row(e), e.cost, e.max_ciphertext, e.traffic_mask, e.status];
    });
    const connections = r.connections.sort(byRule).map(c => [
      ...row(c), c.traffic_mask, c.max_hops, c.max_ciphertext, c.status, c.allowed_edges.sort()
    ]);
    this.root = sha(Buffer.from(JSON.stringify([nodes, edges, connections]), 'ascii'));
    this.checkpoint = cat(u64(1), sha(this.profile, this.root), this.root, u64(this.base));

    this.nodes = new Map();
    for (const n of r.nodes) {
      const mac = bytes(r.interfaces.find(i => i.nft === n.nft).mac, 6);
      const entry = cat(nft(n.nft), u64(n.epoch));
      const key = createPublicKey({ format: 'jwk', key: {
        kty: 'OKP', crv: 'Ed25519', x: bytes(roster[n.nft - 1][0], 32).toString('base64url')
      }});
      this.nodes.set(n.nft, { ...n, mac, key, entry, owner: bytes(n.owner, 20), neighbors: new Set() });
    }
    this.edges = new Map();
    for (const e of r.edges) {
      const k = [e.source, e.destination].join('/');
      check(!this.edges.has(k), 'ambiguous edge');
      this.edges.set(k, { ...e, entry: cat(bytes(e.rule, 32), u64(e.version)) });
      if (e.status === 1) {
        this.nodes.get(e.source).neighbors.add(e.destination);
        this.nodes.get(e.destination).neighbors.add(e.source);
      }
    }
    this.connections = new Map(r.connections.map(c => [c.rule, c]));
  }

  node(id, role = 0) {
    const n = this.nodes.get(id);
    check(n && n.status === 1 && (!role || (n.roles & role)) && !n.owner.equals(zero(20)), 'invalid node');
    return n;
  }

  identify(data, offset) {
    check(data.subarray(offset, offset + 24).equals(zero(24)), 'unknown NFT');
    const id = Number(data.readBigUInt64BE(offset + 24));
    check(this.nodes.has(id), 'unknown NFT');
    return id;
  }

  policy(p, src, dst, tc, length) {
    check(p && p.status === 1 && p.source === src && p.destination === dst &&
      p.source_epoch === this.node(src).epoch && p.destination_epoch === this.node(dst).epoch,
      'invalid policy');
    if (tc !== undefined) check((p.traffic_mask & (1 << tc)) && length <= p.max_ciphertext, 'policy denied');
    return p;
  }

  edge(src, dst, tc, length) {
    return this.policy(this.edges.get([src, dst].join('/')), src, dst, tc, length);
  }

  preferred(id, peer) {
    const a = this.node(id).neighbors.size, b = this.node(peer).neighbors.size;
    return a > b || (a === b && id < peer);
  }
}
