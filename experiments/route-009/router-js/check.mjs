import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { Router } from './router.mjs';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmdirSync, unlinkSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Registry, cat, hex, lines, load, nft, parse, sha, u8, u16, u64, write, zero
} from './common.mjs';
import {
  HELLO, CHALLENGE, CONFIRM, ROUTE, DATA, RECEIPT, authenticate, control, frame, header, routeInput,
  sessionId, signature, transcript, unpack, validatePacket, validateRoute
} from './wire.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const task = resolve(process.argv[2] || '../input');
const example = load(task, 'checkpoint-example.json');
const fixture = new Registry(task, example.roster);
assert.equal(hex(fixture.root), example.root);
assert.equal(hex(fixture.checkpoint), example.checkpoint);
for (const bad of ['{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '[null]', '1e2', '1.0', 'falsee']) {
  assert.throws(() => parse(Buffer.from(bad)));
}
const keys = [];
function generate(id) {
  const signing = generateKeyPairSync('ed25519');
  keys[id] = signing.privateKey;
  return [signing, generateKeyPairSync('x25519')].map(p =>
    hex(Buffer.from(p.publicKey.export({ format: 'jwk' }).x, 'base64url')));
}
const roster = Array.from({ length: 42 }, (_, i) => generate(i + 1));
const dirs = new Map(), workers = new Map();
let reg, us, resumed = false;

async function start(id) {
  if (!resumed) dirs.set(id, mkdtempSync(join(tmpdir(), 'route-nine-')));
  const child = spawn(process.execPath, [join(here, 'worker.mjs'), task, String(id), resumed ? 'resume' : 'initial'],
    { cwd: dirs.get(id), env: {}, stdio: ['pipe', 'pipe', 'ignore'] });
  const reader = lines(child.stdout);
  const closed = once(child, 'close');
  if (resumed) assert.notEqual(workers.get(id).child.pid, child.pid);
  workers.set(id, { child, reader, closed });
  const pair = (await reader.next()).value;
  if (resumed) assert.deepEqual(pair, roster[id - 1]);
  else roster[id - 1] = pair;
}
async function stop(id, kill) {
  const { child, reader, closed, idle, ready } = workers.get(id);
  assert.ok(ready && idle);
  if (kill) assert.ok(child.kill('SIGKILL'));
  else child.stdin.end();
  assert.ok((await reader.next()).done);
  assert.deepEqual(await closed, kill ? [null, 'SIGKILL'] : [0, null]);
}
async function event(node, op, peer = 0, input) {
  const w = workers.get(node);
  const e = { node, op, peer, us, frame: input?.Frame ?? '' };
  if (input) assert.equal(input.Peer, node);
  await write(w.child.stdin, op === 'boot' ? { event: e, roster, checkpoint: hex(reg.checkpoint) } : e);
  const { value } = await w.reader.next();
  assert.ok(value, 'worker unexpectedly stopped during ' + op);
  w.idle = value.idle;
  w.ready = value.reply.Ready;
  return value.reply;
}
const one = r => { assert.equal(r.Frames.length, 1); return r.Frames[0]; };
const rx = (id, peer, f) => event(id, 'rx', peer, f);
const decoded = (peer, f) => unpack(reg, f.Peer, peer, Buffer.from(f.Frame, 'hex'));
const now = () => reg.base + Math.floor(us / 1000000);
const ext = {};
function link(id, peer, kind, t) {
  return control(reg, id, peer, keys[id], kind, cat(t, sessionId(reg, t)));
}
async function inbound(id, peer) {
  const nonce = randomBytes(32);
  const n = reg.node(peer);
  const hello = control(reg, peer, id, keys[peer], HELLO,
    cat(n.entry, nonce, reg.checkpoint, u8(n.roles), zero(1), n.mac));
  const ch = decoded(id, one(await rx(id, peer, hello)));
  assert.equal(ch.kind, CHALLENGE);
  authenticate(reg.node(id).key, ch.b.subarray(-64), 'challenge', ch.h, ch.b.subarray(0, -64));
  const t = transcript(reg, peer, id, nonce, ch.b.subarray(112, 144));
  assert.deepEqual(ch.b.subarray(0, 248), t);
  ext[peer] = sessionId(reg, t);
  const answer = link(peer, id, CONFIRM, t);
  const reply = await rx(id, peer, answer);
  assert.equal(reply.Ready, true);
  assert.equal((await rx(id, peer, answer)).Disposition, 'superseded');
  assert.equal((await rx(id, peer, hello)).Code, 'POLICY_DENIED');
}

function advertisement(dest, ids, sequence, lifetime = ids.length === 1 ? 2 : 30) {
  const common = cat(reg.checkpoint, randomBytes(32), u64(now()), u64(now() + lifetime));
  const nodes = cat(...ids.map(i => reg.node(i).entry));
  const edges = cat(...ids.slice(1).map((id, i) => reg.edge(ids[i], id).entry));
  const sigs = ids.map((id, i) => signature(keys[id], 'route-node',
    ...routeInput(reg, common, nodes.subarray(i * 40), edges.subarray(i * 40))));
  return control(reg, ids[0], dest, keys[ids[0]], ROUTE,
    cat(ext[ids[0]], u64(sequence), common, u8(ids.length), zero(3), nodes, edges, ...sigs));
}

function opaquePacket(ids, kind, sequence) {
  const src = ids[0], dst = ids.at(-1), sender = ids[2], next = ids[3];
  const c = [...reg.connections.values()].find(c => c.source === src && c.destination === dst);
  const cipher = randomBytes(160);
  const h = header(reg, kind, 700 + 72 * ids.length + cipher.length);
  const core = cat(reg.checkpoint, reg.node(src).owner, nft(src), reg.node(dst).owner, nft(dst),
    Buffer.from(c.rule, 'hex'), u64(c.version), u64(1), u64(1), randomBytes(96), u64(now()), u64(now() + 30),
    u8(7), u8(kind - DATA), u8(ids.length), zero(1), u16(cipher.length), zero(2));
  const edges = cat(...ids.slice(1).map((id, i) => reg.edge(ids[i], id).entry));
  const unsigned = cat(core, ...ids.map(nft), edges, randomBytes(32), sha(cipher), cipher);
  const immutable = cat(unsigned, signature(keys[src], 'packet', h, unsigned));
  const hop = cat(ext[sender], u64(sequence), u8(2), zero(7), sha(immutable), nft(sender), nft(next));
  return frame(reg, sender, next, h, cat(immutable, hop, signature(keys[sender], 'hop', h, hop)));
}
async function relay(ids, kind, sequence) {
  const input = opaquePacket(ids, kind, sequence);
  const forwarded = one(await rx(ids[3], ids[2], input));
  const output = one(await rx(ids[4], ids[3], forwarded));
  const pkt = decoded(ids[4], output);
  validatePacket(reg, now(), pkt);
  assert.deepEqual(pkt.immutable, decoded(ids[2], input).immutable);
  assert.equal(pkt.hop[40], 4);
  assert.equal(pkt.hop.readBigUInt64BE(32), BigInt(sequence));
  authenticate(reg.node(ids[4]).key, pkt.hop.subarray(-64), 'hop', pkt.h, pkt.hop.subarray(0, 144));
  const corrupt = { ...pkt, immutable: Buffer.from(pkt.immutable) };
  corrupt.immutable[10] ^= 1;
  assert.throws(() => validatePacket(reg, now(), corrupt));
}

// Exercise boundaries outside the five schedules before the workers replace
// their public registrations. All fixture signatures use fresh local keys.
function boundaries() {
  reg = new Registry(task, roster);
  const boot = 20100500;
  const receive = (router, peer, packet) =>
    router.event({ node: 7, op: 'rx', peer, us, frame: packet.Frame });

  function recovering(delay = 0) {
    us = boot + 400000;
    const router = new Router(reg, 7, keys[7], true, boot);
    for (const peer of [13, 4]) {
      const probe = one(router.event({ node: 7, op: 'hello', peer, us, frame: '' }));
      const nonce = decoded(7, probe).b.subarray(40, 72);
      const t = transcript(reg, 7, peer, nonce, randomBytes(32));
      ext[peer] = sessionId(reg, t);
      if (peer === 4) us += delay;
      const reply = receive(router, peer, link(peer, 7, CHALLENGE, t));
      if (delay > 5000000 && peer === 4) {
        assert.equal(reply.Disposition, 'superseded');
        assert.equal(reply.Frames.length, 0);
        assert.equal(router.links[0].active, undefined);
      } else {
        assert.equal(decoded(7, one(reply)).kind, CONFIRM);
      }
    }
    return router;
  }

  recovering(5000001);
  const router = recovering(5000000);
  assert.equal(receive(router, 13, advertisement(7, [13], 1)).Ready, false);
  // The omitted short return used sequence one. A normal advertisement
  // with sequence two must both release this last link and be exported.
  const reply = receive(router, 4, advertisement(7, [4, 3, 1], 2));
  assert.equal(reply.Ready, true);
  assert.deepEqual(reply.Probes, []);
  assert.deepEqual(decoded(7, one(reply)).path, [7, 4, 3, 1]);
  router.advance(us + 5000000);
  assert.ok(router.routes.has(1));
  router.advance(us + 5000001);
  assert.ok(!router.routes.has(1));

  const wrongNumber = recovering();
  assert.throws(() => receive(wrongNumber, 4, advertisement(7, [4], 2)), /return scope/);
  assert.equal(wrongNumber.links[0].active.floor, 0n);
  assert.ok(wrongNumber.links[0].active.provisional);
  const ordinary = recovering();
  assert.throws(() => receive(ordinary, 4, advertisement(7, [4, 3, 1], 1, 29)), /route lifetime/);
  assert.ok(ordinary.links[0].active.provisional);
  const established = recovering();
  established.links[0].active.provisional = false;
  assert.throws(() => receive(established, 4, advertisement(7, [4], 1)), /return scope/);
}

async function exercise() {
  boundaries();
  await start(7);
  await start(13);
  reg = new Registry(task, roster);
  us = 0;
  assert.deepEqual((await event(7, 'boot')).Probes, [13]);
  assert.deepEqual((await event(13, 'boot')).Probes, []);
  us = 100000;
  const hello = one(await event(7, 'hello', 13));
  const challenge = one(await rx(13, 7, hello));
  const confirm = one(await rx(7, 13, challenge));
  assert.equal((await rx(13, 7, confirm)).Ready, false);
  await inbound(7, 4);
  us += 1000000;
  await inbound(13, 19);
  const ordinary = advertisement(7, [4, 3, 1], 1);
  const after7 = one(await rx(7, 4, ordinary));
  const after13 = one(await rx(13, 7, after7));
  const adv = decoded(13, after13);
  assert.deepEqual(adv.path, [13, 7, 4, 3, 1]);
  validateRoute(reg, now(), adv);
  authenticate(reg.node(13).key, adv.b.subarray(-64), 'route-link', adv.h, adv.b.subarray(0, -64));
  const ids = [1, 3, 4, 7, 13, 19, 22, 2];
  await relay(ids, DATA, 2);
  await relay(ids.toReversed(), RECEIPT, 1);
  await stop(7, true);
  await stop(13, true);

  resumed = true;
  await start(7);
  await start(13);
  us = 20100500;
  assert.deepEqual((await event(7, 'boot')).Probes, [4, 13]);
  assert.deepEqual((await event(13, 'boot')).Probes, [7, 19]);
  us += 400000;
  const h4 = one(await event(7, 'hello', 4));
  const h13 = one(await event(7, 'hello', 13));
  const h7 = one(await event(13, 'hello', 7));
  const h19 = one(await event(13, 'hello', 19));
  assert.equal((await rx(7, 4, ordinary)).Code, 'AUTH_FAILED');
  const ch = one(await rx(13, 7, h13));
  assert.equal((await rx(7, 13, h7)).Disposition, 'prefer');
  const co = one(await rx(7, 13, ch));
  const short = one(await rx(13, 7, co));
  for (const [id, peer, first] of [[7, 4, h4], [13, 19, h19]]) {
    let candidate = first;
    if (peer === 19) {
      // An omitted answer permits a new HELLO and supersedes the earlier nonce.
      us += 3200000;
      candidate = one(await event(id, 'hello', peer));
      const old = transcript(reg, id, peer, decoded(id, first).b.subarray(40, 72), randomBytes(32));
      assert.equal((await rx(id, peer, link(peer, id, CHALLENGE, old))).Disposition, 'superseded');
    }
    const t = transcript(reg, id, peer, decoded(id, candidate).b.subarray(40, 72), randomBytes(32));
    const reply = await rx(id, peer, link(peer, id, CHALLENGE, t));
    assert.deepEqual(reply.Probes, id === 7 ? [4, 13] : [19]);
    assert.equal(decoded(id, one(reply)).kind, CONFIRM);
    ext[peer] = sessionId(reg, t);
    if (id === 7) {
      assert.equal((await rx(id, peer, ordinary)).Code, 'AUTH_FAILED');
      const held = await rx(id, peer, advertisement(id, [peer, 3, 1], 1));
      assert.equal(held.Disposition, 'hold');
      assert.deepEqual(held.Probes, [13]);
      const released = await rx(7, 13, short);
      assert.ok(released.Ready);
      assert.deepEqual(released.Frames, []);
    } else assert.ok((await rx(id, peer, advertisement(id, [peer], 1))).Ready);
  }
  await stop(7, false);
  await stop(13, false);
}

try {
  await exercise();
  console.log('Passed checkpoint, handshake, routing, opaque transit and worker restart checks.');
} finally {
  for (const { child, closed } of workers.values()) {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await closed;
  }
  for (const dir of dirs.values()) {
    const file = join(dir, 'boot.json');
    if (existsSync(file)) unlinkSync(file);
    rmdirSync(dir);
  }
}
