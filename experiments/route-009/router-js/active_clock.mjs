// Active port checks with fresh test-only keys. Retain all terminal outcomes.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { ActiveRouter } from './active_router.mjs';
import { Registry, hex } from './common.mjs';

assert.equal(process.argv.length, 4, 'usage: active_clock.mjs TASK LOCAL_ROUTER.wasm');
const [task, modulePath] = process.argv.slice(2);
const ages = [4999999, 5000000, 5000001, 5001000];
const offsets = [0, 1, 500, 999];
const rows = [];

function pair(at) {
  const keys = new Map();
  const roster = Array.from({ length: 42 }, (_, i) => {
    const signing = generateKeyPairSync('ed25519');
    if (i === 6 || i === 12) keys.set(i + 1, signing.privateKey);
    return [signing, generateKeyPairSync('x25519')].map(p =>
      hex(Buffer.from(p.publicKey.export({ format: 'jwk' }).x, 'base64url')));
  });
  const registry = new Registry(task, roster);
  function launch(node, us, recovering) {
    const router = new ActiveRouter(registry, node, keys.get(node), recovering, us, roster, modulePath);
    router.event({ node, op: 'boot', peer: 0, us, frame: '' });
    return { router, node, restart: boot => launch(node, boot, true) };
  }
  return [7, 13].map(node => launch(node, at, false));
}
function event({ router, node }, us, frame) {
  return router.event({ node, op: frame ? 'rx' : 'hello', peer: 20 - node, us, frame: frame ?? '' });
}
function one(response, peer, kind) {
  assert.equal(response.Disposition, '');
  assert.equal(response.Code, '');
  assert.equal(response.Frames.length, 1);
  assert.equal(response.Frames[0].Peer, peer);
  const frame = response.Frames[0].Frame;
  assert.equal(Buffer.from(frame, 'hex')[20], kind);
  return frame;
}
function state(r) {
  return { idle: r.idle, ready: r.ready, probes: r.probes };
}

function trial(kind, offset, age, changed) {
  const start = 2000000 + offset;
  const at = start - (kind === 3 ? 100 : 0);
  const [initiator, responder] = pair(at - 100000);
  const hello = one(event(initiator, at), 13, 1);
  const challenge = one(event(responder, at + 100, hello), 7, 2);
  const raw = kind === 2 ? challenge : one(event(initiator, at + 200, challenge), 13, 3);
  const target = kind === 2 ? initiator : responder;
  const before = state(target.router);
  assert.equal(before.idle, false);
  const input = Buffer.from(raw, 'hex');
  if (changed) input[input.length - 1] ^= 1;
  let response;
  try {
    response = event(target, start + age, hex(input));
  } catch (error) {
    if (error.message !== 'guest step failed') throw error;
    return 'terminal';
  }
  if (changed || age > 5000000) {
    assert.equal(response.Frames.length, 0);
    assert.deepEqual(state(target.router), before);
    assert.equal(response.Disposition, changed ? 'reject' : 'superseded');
    assert.equal(response.Code, changed ? 'AUTH_FAILED' : '');
    // The interval replenished the full burst. One incoming control was charged.
    assert.equal(target.router.credit, 31000000);
    // Keep the receiver of the refusal alive. Only an initiator which
    // already sent CONFIRM needs a restart to re-open discovery.
    const retry = at + 6400000;
    const source = kind === 2 ? initiator : initiator.restart(retry - 400000);
    const fresh = one(event(source, retry), 13, 1);
    const reply = one(event(responder, retry + 100, fresh), 7, 2);
    const final = one(event(source, retry + 200, reply), 13, 3);
    const done = event(responder, retry + 300, final);
    assert.equal(done.Disposition, '');
    assert.equal(done.Frames.length, 0);
    assert(target.router.idle && source.router.idle && responder.router.idle);
    assert.notEqual(final.slice(612, 676), raw.slice(612, 676));
    return changed ? 'authentication' : 'superseded';
  }
  if (kind === 2) {
    const confirmation = Buffer.from(one(response, 13, 3), 'hex');
    assert(confirmation.subarray(58, 338).equals(input.subarray(58, 338)));
  } else {
    assert.equal(response.Disposition, '');
    assert.equal(response.Code, '');
    assert.equal(response.Frames.length, 0);
  }
  assert.equal(target.router.idle, true);
  assert.deepEqual(target.router.probes, []);
  return 'installed';
}

for (const kind of [2, 3]) for (const offset of offsets) for (const age of ages) {
  for (const changed of age > 5000000 ? [false, true] : [false]) {
    const result = trial(kind, offset, age, changed);
    rows.push({ kind, offset, age, changed, result });
  }
}
const counts = Object.fromEntries(['installed', 'superseded', 'authentication', 'terminal']
  .map(label => [label, rows.filter(row => row.result === label).length]));
console.log(JSON.stringify({ counts, rows }));
if (counts.terminal || [counts.installed, counts.superseded, counts.authentication].some(n => n !== 16))
  process.exitCode = 1;
