import { sign, verify } from 'node:crypto';
import { cat, check, hex, nft, sha, u8, u16, u64, zero } from './common.mjs';

export const HELLO = 1, CHALLENGE = 2, CONFIRM = 3, ROUTE = 4, DATA = 5, RECEIPT = 6;
export const EXPIRY = 2000000200;
const broadcast = Buffer.alloc(6, 255);
const etherType = u16(0x88b5);
const magic = Buffer.from('BCP0');
const domain = label => Buffer.from('IPvX-BCP/0.2/' + label + '\0', 'ascii');
const signed = (label, parts) => cat(domain(label), ...parts);
export const signature = (key, label, ...parts) => sign(null, signed(label, parts), key);
export function authenticate(key, sig, label, ...parts) {
  check(sig.length === 64 && verify(null, signed(label, parts), key, sig), 'authentication failed');
}
export const sessionId = (reg, transcript) => sha(domain('session'), reg.profile, transcript);
export const header = (reg, kind, size) =>
  cat(magic, u8(0), u8(2), u8(kind), zero(1), u16(size), zero(2), reg.profile);
export function frame(reg, from, to, h, body) {
  check(h.length === 44 && h.readUInt16BE(8) === h.length + body.length && 44 + body.length <= reg.params.mtu);
  const target = h[6] === HELLO ? broadcast : reg.node(to).mac;
  return { Peer: to, Frame: hex(cat(target, reg.node(from).mac, etherType, h, body)) };
}
export function control(reg, from, to, key, kind, body) {
  const h = header(reg, kind, 44 + body.length + 64);
  const label = [undefined, 'hello', 'challenge', 'confirm', 'route-link'][kind];
  return frame(reg, from, to, h, cat(body, signature(key, label, h, body)));
}

function reserved(body, offset, n) {
  check(body.subarray(offset, offset + n).equals(zero(n)), 'reserved field');
}
function path(reg, body, offset, count, stride, min) {
  check(min <= count && count <= reg.params.max_path_nodes, 'path count');
  const ids = Array.from({ length: count }, (_, i) => reg.identify(body, offset + i * stride));
  check(new Set(ids).size === count, 'repeated NFT');
  return ids;
}
export function unpack(reg, local, peer, raw) {
  check(raw.subarray(12, 14).equals(etherType), 'EtherType');
  const h = raw.subarray(14, 58), b = raw.subarray(58), kind = h[6];
  check(h.length === 44 && h.subarray(0, 4).equals(magic), 'bad magic');
  check(h[4] === 0 && h[5] === 2 && kind >= HELLO && kind <= RECEIPT, 'unsupported version or kind');
  const size = h.readUInt16BE(8);
  check(raw.length - 14 <= reg.params.mtu && size <= reg.params.mtu, 'oversize');
  check(size === raw.length - 14, 'bad length');
  reserved(h, 7, 1);
  reserved(h, 10, 2);
  if (kind === HELLO) reserved(b, 153, 1);
  else if (kind <= CONFIRM) reserved(b, 238, 2);
  else if (kind === ROUTE) reserved(b, 169, 3);
  else {
    reserved(b, 355, 1);
    reserved(b, 358, 2);
    reserved(b, b.length - 208 + 41, 7);
  }
  check(h.subarray(12).equals(reg.profile), 'profile');
  check(raw.subarray(6, 12).equals(reg.node(peer).mac) &&
    raw.subarray(0, 6).equals(kind === HELLO ? broadcast : reg.node(local).mac), 'Ethernet endpoints');
  const decoded = { kind, h, b };
  if (kind <= CONFIRM) {
    check(size === (kind === HELLO ? 268 : 388), 'control length');
  } else if (kind === ROUTE) {
    const count = b[168];
    check(size === 240 + 144 * count, 'route length');
    decoded.path = path(reg, b, 172, count, 40, 1);
    check(decoded.path[0] === peer && !decoded.path.includes(local), 'route endpoints');
  } else {
    const count = b[354], length = b.readUInt16BE(356);
    check(length >= 16 && size === 700 + 72 * count + length, 'packet length');
    const ids = path(reg, b, 360, count, 32, 2);
    const hop = b.subarray(-208), i = hop[40];
    check(i < count - 2 && ids[i] === peer && ids[i + 1] === local &&
      reg.identify(hop, 80) === peer && reg.identify(hop, 112) === local, 'transit hop');
    check(reg.identify(b, 100) === ids[0] && reg.identify(b, 152) === ids.at(-1), 'source/destination');
    Object.assign(decoded, { path: ids, hop, length, immutable: b.subarray(0, -208) });
  }
  return decoded;
}

export function transcript(reg, a, b, nonceA, nonceB) {
  const i = reg.node(a), r = reg.node(b);
  check(a !== b && !i.mac.equals(r.mac), 'looped transcript');
  return cat(nft(a), nft(b), u64(i.epoch), u64(r.epoch), nonceA, nonceB, i.mac, r.mac,
    reg.checkpoint, u8(i.roles), u8(r.roles), zero(2), u64(EXPIRY));
}

export function validateClock(reg, now, times, limit) {
  const issued = times.readBigUInt64BE(0), expiry = times.readBigUInt64BE(8);
  check(issued < expiry && expiry - issued <= BigInt(limit) &&
    issued <= BigInt(now + reg.params.clock_skew_seconds) && BigInt(now) <= expiry, 'packet lifetime');
  return Number(expiry);
}
export function validateState(reg, now, checkpoint) {
  check(checkpoint.equals(reg.checkpoint) && now >= reg.base &&
    now - reg.base <= reg.params.max_state_age_seconds, 'invalid checkpoint');
}

// Each signature covers a suffix, including the edges within that suffix.
export function routeInput(reg, common, nodes, edges) {
  return [reg.profile, common, u8(nodes.length / 40), nodes, edges];
}
export function validateRoute(reg, now, { b, path }) {
  const p = path.length;
  const common = b.subarray(40, 168);
  const nodes = b.subarray(172, 172 + p * 40);
  const edges = b.subarray(172 + p * 40, 132 + p * 80);
  const signatures = b.subarray(132 + p * 80, -64);
  for (let i = 0; i < p; i++) {
    authenticate(reg.nodes.get(path[i]).key, signatures.subarray(i * 64, (i + 1) * 64), 'route-node',
      ...routeInput(reg, common, nodes.subarray(i * 40), edges.subarray(i * 40)));
  }
  const expiry = validateClock(reg, now, common.subarray(112), reg.params.route_signature_lifetime_seconds);
  validateState(reg, now, common.subarray(0, 80));
  const short = p === 1;
  const issued = Number(common.readBigUInt64BE(112));
  check(expiry - issued === (short ? 2 : 30), 'route lifetime');
  if (short) check(now - 1 <= issued && issued <= now, 'return time');
  else check([1, 2].includes(path.at(-1)), 'unsupported origin');
  let cost = 0n;
  for (let i = 0; i < p; i++) {
    const n = reg.node(path[i], short || i + 1 < p ? 2 : 1);
    check(nodes.subarray(40 * i, 40 * i + 40).equals(n.entry), 'invalid route key epoch');
    if (i + 1 < p) {
      const e = reg.edge(path[i], path[i + 1]);
      check(edges.subarray(40 * i, 40 * i + 40).equals(e.entry), 'invalid route edge');
      cost += BigInt(e.cost);
    }
  }
  return { common, nodes, edges, signatures, cost, expiry };
}

export function validatePacket(reg, now, { h, kind, immutable, b, path, length }) {
  const src = path[0], dst = path.at(-1);
  authenticate(reg.nodes.get(src).key, immutable.subarray(-64), 'packet', h, immutable.subarray(0, -64));
  const ciphertext = immutable.subarray(-64 - length, -64);
  check(sha(ciphertext).equals(immutable.subarray(-96 - length, -64 - length)), 'ciphertext hash');
  validateClock(reg, now, b.subarray(336, 352), reg.params.max_packet_lifetime_seconds);
  validateState(reg, now, b.subarray(0, 80));
  const hops = b[352], tc = b[353];
  check(tc === kind - DATA && hops >= path.length - 1 && hops < reg.params.max_path_nodes, 'class or hops');
  check([1, 2].includes(src) && [1, 2].includes(dst), 'non-endpoint');
  const s = reg.node(src, 1), d = reg.node(dst, 1);
  check(b.subarray(80, 100).equals(s.owner) && b.subarray(132, 152).equals(d.owner) &&
    b.readBigUInt64BE(224) === BigInt(s.epoch) && b.readBigUInt64BE(232) === BigInt(d.epoch), 'endpoint binding');
  for (const id of path.slice(1, -1)) reg.node(id, 2);
  const c = reg.policy(reg.connections.get(hex(b.subarray(184,216))), src, dst, tc, length);
  check(b.readBigUInt64BE(216) === BigInt(c.version) && hops <= c.max_hops, 'connection version or hops');
  for (let i = 0; i + 1 < path.length; i++) {
    const e = reg.edge(path[i], path[i + 1], tc, length);
    const pos = 360 + 32 * path.length + 40 * i;
    check(b.subarray(pos, pos + 40).equals(e.entry) && c.allowed_edges.includes(e.rule), 'packet edge');
  }
}
