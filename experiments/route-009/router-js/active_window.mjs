// Fresh, offline inputs over the whole fixed session horizon.
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Router } from './router.mjs';
import { hex, sha } from './common.mjs';
import { announcement, event, expectHold, one, pair, state } from './active_fixture.mjs';

assert([4, 5].includes(process.argv.length), 'usage: active_window.mjs TASK LOCAL_ROUTER.wasm [NEW_ANSWERS]');
const [task, modulePath, output] = process.argv.slice(2);
if (output) mkdirSync(output, { mode: 0o700 });
const seen = new Set();
const session = reply => reply.slice(306 * 2, 338 * 2);

function quiet(response, disposition = '', code = '') {
  assert.equal(response.Disposition, disposition);
  assert.equal(response.Code, code);
  assert.deepEqual(response.Frames, []);
}
function late(target, us, frame) {
  const before = state(target.router);
  assert.equal(before.idle, false);
  quiet(event(target, us, frame), 'superseded');
  assert.deepEqual(state(target.router), before);
}
function held(target, us, frame, row) {
  expectHold(target, us, frame);
  row.holds++;
}

function discovery([a, b], row) {
  const replies = [];
  let us;
  for (let i = 0; i < 63; i++) {
    us = 100000 + i * 3200000;
    const hello = one(event(a, us), 13, 1);
    replies.push(one(event(b, us + 100, hello), 7, 2));
    row.attempts++;
  }
  assert.equal(new Set(replies.map(session)).size, 63);
  late(a, us + 200, replies[0]);
  late(a, us + 300, replies[61]);
  const final = one(event(a, us + 400, replies[62]), 13, 3);
  assert.equal(session(final), session(replies[62]));
  quiet(event(b, us + 500, final));
  assert(a.router.idle && b.router.idle);
  for (const target of [a, b]) held(target, us + 600, announcement(target, final, us + 600), row);
  return { superseded: 2, installed: 1 };
}

function renew([initial, b], row, complete) {
  const sessions = new Set();
  let firstMissing, previous, delayed, returns = 0;
  for (let i = 0; i < 200; i++) {
    const us = 100000 + i * 1000000;
    const a = i ? initial.restart(us - 400000) : initial;
    const hello = one(event(a, us), 13, 1);
    const reply = one(event(b, us + 100, hello), 7, 2);
    const final = one(event(a, us + 200, reply), 13, 3);
    assert.equal(session(final), session(reply));
    sessions.add(session(final));
    row.attempts++;
    if (!complete && i > 0) {
      if (i === 1) firstMissing = final;
      if (i === 20) {
        assert.equal(b.router.idle, false);
        held(b, us + 800, delayed, row);
      }
      if (i < 199) {
        previous = final;
        continue;
      }
      late(b, us + 300, firstMissing);
      late(b, us + 400, previous);
    }
    const accepted = event(b, us + 500, final);
    if (i) {
      const direct = one(accepted, 7, 4);
      assert.equal(direct.slice(116, 180), session(final));
      quiet(event(a, us + 600, direct));
      assert(!a.router.probes.includes(13));
      returns++;
    } else quiet(accepted);
    assert(a.router.idle && b.router.idle);
    held(b, us + 700, announcement(b, final, us + 700), row);
    if (!i && !complete) delayed = announcement(b, final, us + 800, 2);
  }
  assert.equal(sessions.size, 200);
  assert.equal(returns, complete ? 199 : 1);
  return { superseded: complete ? 0 : 2, installed: returns + 1, returns };
}

function crossed([initial, b], row) {
  const a = initial.restart(0);
  let tick = 400000;
  let sent = 0;
  for (let i = 0; i <= 200; i++) {
    const us = 400000 + (i < 200 ? i * 1000000 : 199100000);
    while (tick <= us) {
      for (const peer of [4, 13]) {
        one(a.dispatch({ node: 7, op: 'hello', peer, us: tick, frame: '' }), peer, 1);
        sent++;
      }
      tick += 3200000;
    }
    const hello = one(event(b.restart(us - 400000), us), 7, 1);
    const answer = event(a, us, hello);
    if (i < 200) {
      quiet(answer, 'prefer');
      row.attempts++;
    } else quiet(answer, 'reject', 'POLICY_DENIED');
    assert.deepEqual(a.router.probes, [4, 13]);
  }
  assert.equal(sent, 126);
  return { sent, preferred: row.attempts, denied: 1 };
}

// Number each session in first-observed order. Keys, nonces, signatures
// and actual session values are different in every case and placement.
function capture() {
  const events = [], ids = new Map();
  function describe(data) {
    if (!data) return null;
    const raw = Buffer.from(data, 'hex');
    const kind = raw[20];
    assert(kind >= 1 && kind <= 4);
    if (kind === 1) return [kind, raw.length];
    const id = kind === 4 ? data.slice(116, 180) : session(data);
    assert.equal(id.length, 64);
    if (!ids.has(id)) ids.set(id, ids.size + 1);
    return [kind, raw.length, ids.get(id), kind === 4 ? raw.readBigUInt64BE(90).toString() : null];
  }
  function observe(input, reply, idle) {
    const { node, op, peer, us, frame } = input;
    const { Ready, Probes, Disposition, Code, Frames } = reply;
    events.push([node, op, peer, us, describe(frame), Ready, Probes, idle, Disposition, Code,
      Frames.map(f => [f.Peer, describe(f.Frame)])]);
  }
  return { events, observe };
}

const cases = [
  ['discovery', discovery, 63, 2],
  ['pending', (nodes, row) => renew(nodes, row, false), 200, 3],
  ['renew', (nodes, row) => renew(nodes, row, true), 200, 200],
  ['crossed', crossed, 200, 0],
];
const results = [], placements = ['wasm/wasm', 'wasm/js', 'js/wasm', 'js/js'];
for (const [name, run, expected, holds] of cases) {
  let baseline;
  for (const placement of placements) {
    const implementation = node => placement.split('/')[node === 7 ? 0 : 1] === 'js' ? Router : null;
    const { events, observe } = capture();
    const row = { name, attempts: 0, holds: 0 };
    try {
      Object.assign(row, run(pair(task, modulePath, 0, { implementation, observe, seen }), row));
      assert.equal(row.attempts, expected);
      assert.equal(row.holds, holds);
      if (baseline) assert.deepEqual(events, baseline);
      else baseline = events;
      row.events = events.length;
      const raw = Buffer.from(JSON.stringify(events));
      row.digest = hex(sha(raw));
      if (output && placement === placements[0])
        writeFileSync(join(output, name + '.json'), raw, { flag: 'wx', mode: 0o600 });
      row.result = 'complete';
    } catch (error) {
      console.error(name, placement, 'after', events.length, 'events');
      throw error;
    }
    if (placement === placements[0]) results.push(row);
    else assert.deepEqual(row, results.at(-1));
  }
}
assert.equal(seen.size, 1344);
console.log(JSON.stringify({ module_sha256: hex(sha(readFileSync(modulePath))),
  placements, public_keys: seen.size, results }, null, 2));
