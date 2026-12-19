// Offline ROUTE-009 supplier. Node.js 22, no dependencies.
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash, createPublicKey, verify } from 'node:crypto';

const offered = 'be68dc5ec6cb9613d1a3553e73ddbc054a57f93d11e3f6294d7a02b712d0467b';
const cat = (...buffers) => Buffer.concat(buffers);
const sha = (...buffers) => createHash('sha256').update(cat(...buffers)).digest();
const hex = b => b.toString('hex');
const fromHex = s => Buffer.from(s, 'hex');
const prefix = label => Buffer.from('IPvX-BCP/0.2/' + label + '\0', 'ascii');
const one = i => Buffer.from([i]);
const u32 = i => { const b = Buffer.alloc(4); b.writeUInt32BE(i); return b; };
const u64 = i => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(i)); return b; };
const zero = b => b.equals(Buffer.alloc(b.length));
function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}
function match(got, expected, message) {
  requireThat(got.equals(expected), message);
}

class Cursor {
  constructor(bytes) { this.bytes = bytes; this.at = 0; }
  take(n) {
    requireThat(n >= 0 && this.at + n <= this.bytes.length, 'truncation at byte ' + this.at);
    const start = this.at;
    this.at += n;
    return this.bytes.subarray(start, this.at);
  }
  u8() { return this.take(1)[0]; }
  u16() { return this.take(2).readUInt16BE(); }
  u32() { return this.take(4).readUInt32BE(); }
  done() { requireThat(this.at === this.bytes.length, 'trailing bytes'); }
}

function load() {
  const names = ['START.md', 'links.md', 'registry.json', 'parameters.json',
                 'wire-format.json', 'registry-rules.md', 'policy.md'];
  const read = name => readFileSync('../task/' + name);
  const bytes = read('task.bin');
  const input = new Cursor(bytes);
  const id = input.take(32);
  requireThat(hex(id) === offered, 'wrong reviewer identifier');
  const docs = names.map(read);
  const parts = [...docs, bytes.subarray(32)];
  match(id, sha(...parts.flatMap(b => [u32(b.length), b])), 'task digest');
  const reg = JSON.parse(docs[2]);
  const { constants: limits } = JSON.parse(docs[3]);
  const wire = JSON.parse(docs[4]);
  const profile = input.take(32);
  match(profile, fromHex(reg.profile), 'task profile');
  requireThat(reg.utc === 2000000000, 'base UTC');
  return { id, input, reg, limits, wire, profile };
}

const stats = { rows: 0, frames: 0, signatures: 0, byDomain: {}, decisions: {} };
function count(table, key) { table[key] = (table[key] ?? 0) + 1; }
function signed(node, label, sig, ...parts) {
  const ok = verify(null, cat(prefix(label), ...parts), node.key, sig);
  requireThat(ok, 'bad ' + label + ' signature by ' + node.nft);
  stats.signatures++;
  count(stats.byDomain, label);
}

function fields(data, layout) {
  const result = {};
  for (const { name, offset, bytes } of layout) {
    requireThat(offset + bytes <= data.length, 'short field ' + name);
    const value = data.subarray(offset, offset + bytes);
    if (name.startsWith('reserved_zero') || name === 'flags_zero')
      requireThat(zero(value), 'nonzero ' + name);
    result[name] = value;
  }
  return result;
}

const byRule = (a, b) => Buffer.compare(fromHex(a.rule), fromHex(b.rule));
function register({ reg, input, profile }, seen) {
  const keyHex = () => {
    const b = input.take(32);
    const h = hex(b);
    requireThat(!zero(b) && !seen.has(h), 'zero or reused public key');
    seen.add(h);
    return h;
  };
  const nodes = [...reg.nodes].sort((a, b) => a.nft - b.nft);
  requireThat(nodes.length === 42, 'node count');
  const directory = new Map();
  const records = nodes.map(({ nft, owner, epoch, status, roles }, i) => {
    requireThat(nft === i + 1 && [0, 1, 2].includes(status), 'registry node');
    if (status === 1) requireThat([1, 2, 3].includes(roles), 'registry roles');
    const signing = keyHex(), encryption = keyHex();
    const key = createPublicKey({ format: 'jwk',
      key: { kty: 'OKP', crv: 'Ed25519', x: fromHex(signing).toString('base64url') } });
    const mac = fromHex(reg.interfaces.find(it => it.nft === nft).mac);
    const id = cat(Buffer.alloc(28), u32(nft));
    directory.set(nft, { nft, id, epoch, owner: fromHex(owner), status, roles, key, mac });
    return [nft, owner, epoch, signing, encryption, status, roles];
  });
  const base = r => [r.rule, r.source, r.destination, r.version, r.source_epoch, r.destination_epoch];
  const edges = [...reg.edges].sort(byRule).map(e =>
    [...base(e), e.cost, e.max_ciphertext, e.traffic_mask, e.status]);
  const connections = [...reg.connections].sort(byRule).map(c =>
    [...base(c), c.traffic_mask, c.max_hops, c.max_ciphertext, c.status, [...c.allowed_edges].sort()]);
  const root = sha(Buffer.from(JSON.stringify([records, edges, connections]), 'ascii'));
  const checkpoint = cat(u64(1), sha(profile, root), root, u64(reg.utc));
  function node(id, role) {
    const n = directory.get(id);
    requireThat(n?.status === 1 && (n.roles & role), 'inactive node or role ' + id);
    if (role === 1) requireThat(id === 1 || id === 2, 'endpoint outside policy');
    return n;
  }
  function lookup(bytes, role) {
    const n = node(bytes.readUInt32BE(28), role);
    match(bytes, n.id, 'NFT width');
    return n;
  }
  return { checkpoint, node, lookup };
}

function checkRule(rule, a, b, version) {
  requireThat(rule?.status === 1 && rule.source === a.nft && rule.destination === b.nft &&
    rule.source_epoch === a.epoch && rule.destination_epoch === b.epoch, 'directed policy or epoch');
  if (version) match(version, u64(rule.version), 'rule version');
}
function allow(rule, traffic, length) {
  requireThat((rule.traffic_mask & (1 << traffic)) && length <= rule.max_ciphertext,
    'traffic class or ciphertext limit');
}
function checkWindow(issue, end, now, duration, limits) {
  const from = issue.readBigUInt64BE(), to = end.readBigUInt64BE();
  requireThat(to - from === BigInt(duration) && from <= BigInt(now + limits.clock_skew_seconds)
    && BigInt(now) <= to, 'packet validity interval');
}
function checkEdges(reg, path, packed, packet) {
  const entries = new Cursor(packed);
  for (let i = 1; i < path.length; i++) {
    const rule = hex(entries.take(32));
    const edge = reg.edges.find(e => e.rule === rule);
    checkRule(edge, path[i - 1], path[i], entries.take(8));
    if (packet) {
      requireThat(packet.connection.allowed_edges.includes(rule), 'edge absent from connection');
      allow(edge, packet.traffic, packet.length);
    }
  }
  entries.done();
}
function pathSize(n, [min, max]) { requireThat(n >= min && n <= max, 'path count'); }
function unique(path) { requireThat(new Set(path).size === path.length, 'repeated NFT in path'); }

// Independent observer tables are created once per history and port.
function observer() { return { hellos: new Map(), sessions: new Map() }; }
const helloKey = (a, b, nonce) => [a.nft, b.nft, hex(nonce)].join('/');
function handshake(env, event) {
  const { wire, checkpoint, limits, profile } = env;
  const { kind, from, to, history, body, header, now, us } = event;
  if (kind === 1) {
    requireThat(body.length === wire.hello.body_bytes, 'HELLO size');
    const h = fields(body, wire.hello.fields);
    match(h.node_nft, from.id, 'HELLO sender');
    match(h.key_epoch, u64(from.epoch), 'HELLO epoch');
    match(h.checkpoint, checkpoint, 'HELLO checkpoint');
    match(h.roles, one(from.roles), 'HELLO roles');
    match(h.source_mac, from.mac, 'HELLO source MAC');
    signed(from, 'hello', h.signature, header, body.subarray(0, 160));
    history.hellos.set(helloKey(from, to, h.nonce), us);
    return { kind, nonce: h.nonce };
  }
  requireThat(body.length === wire.handshake.body_bytes, 'handshake size');
  const r = new Cursor(body);
  const transcript = r.take(wire.handshake.transcript_bytes);
  const session = r.take(32), sig = r.take(64);
  r.done();
  const t = fields(transcript, wire.handshake.transcript_fields);
  const [initiator, responder] = kind === 2 ? [to, from] : [from, to];
  for (const [name, n] of [['initiator', initiator], ['responder', responder]]) {
    match(t[name + '_nft'], n.id, name + ' identity');
    match(t[name + '_epoch'], u64(n.epoch), name + ' epoch');
    match(t[name + '_mac'], n.mac, name + ' MAC');
    match(t[name + '_roles'], one(n.roles), name + ' roles');
  }
  match(t.checkpoint, checkpoint, 'handshake checkpoint');
  const expires = 2000000200;
  match(t.session_expires_at, u64(expires), 'session expiry');
  requireThat(now < expires && expires - now <= limits.session_lifetime_seconds, 'session lifetime');
  match(session, sha(prefix('session'), profile, transcript), 'derived session');
  const nonce = t.initiator_nonce;
  const inTime = prior => requireThat(prior !== undefined && prior <= us &&
    us - prior <= limits.pending_handshake_seconds * 1000000, 'missing or stale predecessor');
  if (kind === 2) {
    inTime(history.hellos.get(helloKey(initiator, responder, nonce)));
    signed(responder, 'challenge', sig, header, transcript, session);
    history.sessions.set(hex(session), { us, transcript, expires });
  } else {
    const challenge = history.sessions.get(hex(session));
    inTime(challenge?.us);
    match(transcript, challenge.transcript, 'CONFIRM transcript');
    signed(initiator, 'confirm', sig, header, transcript, session);
  }
  return { kind, session, nonce };
}

function link(event, f) {
  const entry = event.history.sessions.get(hex(f.session_id));
  requireThat(entry && event.now < entry.expires, 'missing or expired public session transcript');
  return { kind: event.kind, session: f.session_id, sequence: f.link_sequence.readBigUInt64BE() };
}
function route(env, event) {
  const { reg, wire, limits, profile, checkpoint, lookup } = env;
  const { body, header, from, to, now } = event;
  const bytes = new Cursor(body);
  const f = fields(bytes.take(172), wire.route.fixed_fields);
  const n = f.path_count[0];
  pathSize(n, wire.route.path_count_range);
  const nodeEntries = bytes.take(40 * n), edgeEntries = bytes.take(40 * (n - 1));
  const signatures = Array.from({ length: n }, () => bytes.take(64));
  const signature = bytes.take(64);
  bytes.done();
  const info = link(event, f);
  signed(from, 'route-link', signature, header, body.subarray(0, -64));
  match(f.checkpoint, checkpoint, 'ROUTE checkpoint');
  checkWindow(f.issued_at, f.expires_at, now, n === 1 ? 2 : limits.route_signature_lifetime_seconds, limits);
  const nodes = new Cursor(nodeEntries);
  const path = Array.from({ length: n }, (_, i) => {
    const node = lookup(nodes.take(32), n > 1 && i === n - 1 ? 1 : 2);
    match(nodes.take(8), u64(node.epoch), 'ROUTE epoch');
    return node;
  });
  unique(path);
  requireThat(path[0] === from && !path.includes(to), 'ROUTE direction or loop');
  checkEdges(reg, path, edgeEntries);
  for (let i = 0; i < n; i++)
    signed(path[i], 'route-node', signatures[i], profile, checkpoint, f.advertisement_nonce,
      f.issued_at, f.expires_at, one(n - i), nodeEntries.subarray(40 * i), edgeEntries.subarray(40 * i));
  return { ...info, short: n === 1 };
}

function packet(env, event) {
  const { reg, wire, limits, checkpoint, lookup } = env;
  const { kind, from, to, outgoing, body, header, now } = event;
  const layout = wire.routed;
  const r = new Cursor(body);
  const core = r.take(layout.core_bytes);
  const c = fields(core, layout.core_fields);
  const n = c.path_count[0], traffic = c.traffic_class[0], length = c.ciphertext_len.readUInt16BE();
  pathSize(n, layout.path_count_range);
  requireThat(traffic === layout.traffic_class_by_kind[kind] && length >= 16, 'routed class or size');
  const path = Array.from({ length: n }, (_, i) =>
    lookup(r.take(32), i === 0 || i === n - 1 ? 1 : 2));
  unique(path);
  const edges = r.take(40 * (n - 1));
  r.take(32); // HPKE encapsulation is covered by the endpoint signature.
  const digest = r.take(32), ciphertext = r.take(length), sourceSig = r.take(64);
  const immutable = body.subarray(0, r.at);
  const hop = r.take(layout.hop_bytes);
  r.done();
  const h = fields(hop, layout.hop_fields);
  const i = h.hop_index[0];
  requireThat(i < n - 1 && path[i] === from && path[i + 1] === to, 'hop direction');
  const localIndex = outgoing ? i : i + 1;
  requireThat(localIndex > 0 && localIndex < n - 1, 'local node must be in transit');
  match(h.sender_nft, from.id, 'hop sender');
  match(h.next_nft, to.id, 'next hop');
  const info = link(event, h);
  signed(from, 'hop', h.hop_signature, header, hop.subarray(0, 144));
  match(h.immutable_hash, sha(immutable), 'immutable hash');
  const source = path[0], destination = path.at(-1);
  signed(source, 'packet', sourceSig, header, immutable.subarray(0, -64));
  match(digest, sha(ciphertext), 'ciphertext digest');
  checkWindow(c.issued_at, c.expires_at, now, limits.max_packet_lifetime_seconds, limits);
  match(core.subarray(0, 80), checkpoint, 'routed checkpoint');
  for (const [name, endpoint] of [['source', source], ['destination', destination]]) {
    match(c[name + '_nft'], endpoint.id, name + ' path endpoint');
    match(c[name + '_ipx'], endpoint.owner, name + ' owner');
    match(c[name + '_key_epoch'], u64(endpoint.epoch), name + ' epoch');
  }
  const connection = reg.connections.find(rule => rule.rule === hex(c.connection_rule_id));
  checkRule(connection, source, destination, c.connection_rule_version);
  allow(connection, traffic, length);
  const max = c.max_hops[0];
  requireThat(max >= n - 1 && max <= 7 && max <= connection.max_hops, 'hop bound');
  checkEdges(reg, path, edges, { connection, traffic, length });
  return info;
}

function checkFrame(env, frame, history, local, peer, outgoing, us) {
  const { wire, profile, reg, limits } = env;
  const now = reg.utc + Math.floor(us / 1000000);
  requireThat(now - reg.utc <= limits.max_state_age_seconds, 'stale checkpoint');
  const [from, to] = outgoing ? [local, peer] : [peer, local];
  requireThat(from !== to && !from.mac.equals(to.mac), 'identical link endpoints');
  const eth = wire.ethernet;
  const payload = frame.subarray(eth.header_bytes);
  requireThat(payload.length >= wire.header.bytes && payload.length <= eth.max_payload, 'frame dimensions');
  match(frame.subarray(12, 14), fromHex(eth.ethertype_hex), 'EtherType');
  const header = payload.subarray(0, wire.header.bytes), body = payload.subarray(wire.header.bytes);
  const h = fields(header, wire.header.fields);
  match(h.magic_BCP0, Buffer.from('BCP0'), 'header magic');
  requireThat(h.major_0[0] === 0 && h.minor_2[0] === 2, 'header version');
  requireThat(h.frame_len.readUInt16BE() === payload.length, 'frame length');
  match(h.profile_id, profile, 'header profile');
  const kind = h.kind[0];
  requireThat(kind >= 1 && kind <= 6, 'unrecognized frame kind');
  match(frame.subarray(6, 12), from.mac, 'source MAC');
  match(frame.subarray(0, 6), kind === 1 ? Buffer.alloc(6, 255) : to.mac, 'destination MAC');
  for (const [a, b] of [[from, to], [to, from]]) {
    const consent = reg.edges.find(e => e.source === a.nft && e.destination === b.nft);
    checkRule(consent, a, b);
  }
  const event = { now, us, kind, from, to, outgoing, history, header, body };
  if (kind <= 3) return handshake(env, event);
  if (kind === 4) return route(env, event);
  return packet(env, event);
}

// Device state has no access to the observer's transcripts.
function empty() {
  return { pending: null, installed: null, provisional: false, answered: false,
           sent: 0n, received: 0n };
}
class Device {
  reset(recovery, preferences) {
    this.recovery = recovery;
    this.preferences = preferences;
    this.ports = [empty(), empty()];
    this.owed = null;
    return 1;
  }
  preferred(i) { return !!(this.preferences & (1 << i)); }
  probe(i) {
    const p = this.ports[i];
    return this.recovery ? p.provisional || (!p.installed && !p.answered)
                         : !p.installed && this.preferred(i);
  }
  ready() { return this.ports.every(p => p.installed && !p.provisional); }
  apply(i, send, event) {
    const { kind, nonce, session, sequence, short } = event;
    const p = this.ports[i];
    const owed = this.owed;
    if (owed) {
      if (!send || i !== owed.port || kind !== owed.kind || (kind === 4 && !short)) return 0;
      if (!owed.binding.equals(kind === 2 ? nonce : session)) return 0;
    } else if (send && (kind === 2 || kind === 3 || short)) return 0;
    if (kind === 1) {
      if (send) {
        if (!this.probe(i)) return 0;
        p.pending = { kind: 2, binding: nonce };
      } else {
        if (this.recovery && this.preferred(i) && !p.installed) return 6;
        this.owed = { port: i, kind: 2, binding: nonce };
      }
      return 1;
    }
    const expects = (k, binding) => p.pending?.kind === k && p.pending.binding.equals(binding);
    if (kind === 2) {
      if (send) {
        p.pending = { kind: 3, binding: session };
        if (this.recovery && !this.preferred(i)) p.answered = true;
        this.owed = null;
      } else {
        if (!expects(2, nonce)) return 2;
        this.owed = { port: i, kind: 3, binding: session };
      }
      return 1;
    }
    if (kind === 3) {
      if (send && !expects(2, nonce)) return 0;
      if (!send && !expects(3, session)) return 2;
      this.owed = !send && (p.installed || this.recovery)
        ? { port: i, kind: 4, binding: session } : null;
      p.installed = session;
      p.pending = null;
      p.provisional = send && this.recovery;
      p.sent = p.received = 0n;
      return 1;
    }
    if (!p.installed?.equals(session)) return 3;
    if (send ? sequence !== p.sent + 1n : sequence <= p.received) return 4;
    if (short && (sequence !== 1n || (!send && !p.provisional))) return 0;
    if (kind === 4 && !send) {
      p.provisional = false;
      p.received = sequence;
      if (short) return 7;
      return this.ready() ? 1 : 5;
    }
    if (!short && !this.ready()) return 0;
    if (send) {
      p.sent = sequence;
      this.owed = null;
    } else p.received = sequence;
    return 1;
  }
  encode(code) {
    const out = Buffer.alloc(201);
    out[0] = code;
    out[1] = Number(this.ready());
    out[2] = Number(this.probe(0)) + 2 * Number(this.probe(1));
    if (this.owed) {
      out[3] = this.owed.kind;
      out[4] = this.owed.port;
      this.owed.binding.copy(out, 5);
    }
    this.ports.forEach((p, i) => {
      const start = 37 + 82 * i;
      if (p.pending) {
        out[start] = p.pending.kind;
        p.pending.binding.copy(out, start + 1);
      }
      p.installed?.copy(out, start + 33);
      out[start + 65] = Number(!!p.installed) + 2 * Number(p.provisional) + 4 * Number(p.answered);
      out.writeBigUInt64BE(p.sent, start + 66);
      out.writeBigUInt64BE(p.received, start + 74);
    });
    return out;
  }
}

function history(env, rows, localId, neighbours, preferences) {
  const device = new Device();
  const evidence = [observer(), observer()];
  const local = env.node(localId, 2);
  const input = env.input;
  const n = input.u16();
  requireThat(n >= 1 && n <= 1024, 'history count');
  let last = 0;
  for (let j = 0; j < n; j++) {
    const us = input.u32(), op = input.u8(), arg = input.u8(), length = input.u16();
    requireThat(us >= last, 'clock regression');
    last = us;
    requireThat(j === 0 ? op === 0 : op >= 1 && op <= 3, 'operation');
    let decision;
    if (op < 2) {
      requireThat(arg === preferences && length === 0, 'boot preferences or length');
      decision = device.reset(op === 1, arg);
    } else {
      requireThat(arg < 2 && length <= 1514, 'port or Ethernet length');
      const peer = env.node(neighbours[arg], 2);
      const event = checkFrame(env, input.take(length), evidence[arg], local, peer, op === 3, us);
      stats.frames++;
      decision = device.apply(arg, op === 3, event);
    }
    rows.push(device.encode(decision));
    stats.rows++;
    count(stats.decisions, decision);
  }
}

try {
  const task = load();
  const rows = [task.id];
  const seen = new Set();
  for (let section = 0; section < 41; section++) {
    const env = { ...task, ...register(task, seen) };
    history(env, rows, 7, [4, 13], 2);
    history(env, rows, 13, [7, 19], 0);
  }
  task.input.done();
  const answer = Buffer.concat(rows);
  requireThat(answer.length === 32 + 201 * stats.rows, 'output length');
  writeFileSync('answer.bin', answer, { flag: 'wx' });
  console.log(JSON.stringify({ exercise: hex(task.id), bytes: answer.length,
    answerSHA256: hex(sha(answer)), ...stats }, null, 2));
} catch (error) {
  console.error('First failing row (one-based):', stats.rows + 1, error.stack);
  console.error(JSON.stringify(stats));
  process.exitCode = 1;
}
