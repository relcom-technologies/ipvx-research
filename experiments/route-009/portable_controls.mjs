// Node.js 22. Only the first registration table and five local events are used.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

assert.equal(process.argv.length, 4, 'usage: node portable_controls.mjs MODULE.wasm PATH/task.bin');
const task = readFileSync(process.argv[3]);
assert.equal(createHash('sha256').update(task).digest('hex'),
  'dd8281529fda535d79e6e9e20b7315395d9b86ac21cc2803a1b0628e5b7ef8f9', 'unexpected task.bin');
const roster = task.subarray(64, 64 + 42 * 64);
let cursor = 64 + roster.length;
assert(task.readUInt16BE(cursor) >= 5);
cursor += 2;
const events = Array.from({ length: 5 }, () => {
  const start = cursor;
  cursor += 8 + task.readUInt16BE(start + 6);
  return task.subarray(start, cursor);
});
const [boot, hello, incoming, challenge, confirm] = events;
assert.deepEqual(events.map(r => [r[4], r[5], r[28] ?? 0]),
  [[0, 2, 0], [3, 1, 1], [2, 0, 1], [3, 0, 2], [2, 0, 3]]);
const header = 8 + 14, body = header + 44;
const profile = hello.subarray(header + 12, body);
const checkpoint = hello.subarray(body + 72, body + 152);
assert(profile.equals(task.subarray(32, 64)));

const module = new WebAssembly.Module(readFileSync(process.argv[2]));
assert.deepEqual(WebAssembly.Module.imports(module), [], 'guest requires imports');
const { memory, area, measure, provision, reset, process_record } = new WebAssembly.Instance(module).exports;
assert.equal(memory.buffer.byteLength, 262144);
assert.throws(() => memory.grow(1), RangeError, 'memory must be capped');
const sizes = [2688, 1522, 201, measure(0), measure(2)];
assert(sizes[3] > 0 && measure(1) === 4761 && sizes[4] === 1488, 'guest layout');
const offsets = sizes.map((_, i) => area(i));
for (const [i, offset] of offsets.entries()) {
  assert(offset >= 0 && offset + sizes[i] <= memory.buffer.byteLength, 'area out of bounds');
  for (let j = 0; j < i; ++j)
    assert(offset + sizes[i] <= offsets[j] || offsets[j] + sizes[j] <= offset, 'overlapping areas');
}
const view = i => Buffer.from(memory.buffer, offsets[i], sizes[i]);
const snapshot = i => Buffer.from(view(i));
const counts = () => [measure(3), measure(4), measure(5)];
const format = 1, policy = 3, time = 4;
let accepted = 0, refused = 0;

function record(bytes, expected = 0) {
  view(1).set(bytes);
  const before = snapshot(3), answer = snapshot(2), counters = counts();
  const result = process_record(bytes.length);
  assert.equal(result, expected, 'unexpected verification status');
  if (result !== 0) {
    assert(before.equals(view(3)), 'refusal changed observer');
    assert(answer.equals(view(2)), 'refusal changed answer');
    refused++;
  } else {
    assert.equal(view(2)[0], 1, 'unexpected device decision');
    accepted++;
  }
  // Public proof verification precedes the local deadline check in evidence.c.
  const verify = bytes[4] >= 2 && (expected === 0 || expected === time) ? 1 : 0;
  const hash = verify && bytes[28] > 1 ? 1 : 0;
  assert.deepEqual(counts().map((n, i) => n - counters[i]), [verify, verify, hash], 'frame calls');
  return snapshot(2);
}

function install(keys) {
  view(0).set(keys);
  assert.equal(provision(), 0, 'provisioning failed');
  record(boot, format); // Even a previously active guest needs a fresh reset.
  assert.equal(reset(7), 0);
  const registry = snapshot(4);
  assert(registry.subarray(0, 32).equals(profile));
  for (let i = 0; i < 42; ++i) {
    const offset = 112 + 32 * (i + 1);
    assert(registry.subarray(offset, offset + 32).equals(keys.subarray(64 * i, 64 * i + 32)));
  }
  return registry;
}

record(boot, format);
assert.equal(reset(7), format);
const original = install(roster);
assert(original.subarray(32, 112).equals(checkpoint), 'first HELLO checkpoint');
for (const fault of ['zero', 'duplicate']) {
  record(boot);
  const bad = Buffer.from(roster);
  if (fault === 'zero') bad.fill(0, 0, 32);
  else bad.set(roster.subarray(32, 64), bad.length - 32);
  view(0).set(bad);
  assert.equal(provision(), policy, fault + ' key');
  record(hello, format); // The prior registration must no longer authorize the next event.
  assert.equal(reset(7), format);
  record(boot, format);
  assert(install(roster).equals(original), 'registry restoration');
}

// Exchange only X25519 keys of nodes 1 and 2. All signing keys stay fixed.
const swapped = Buffer.from(roster);
swapped.set(roster.subarray(32, 64), 96);
swapped.set(roster.subarray(96, 128), 32);
const other = install(swapped);
assert(!original.subarray(72, 104).equals(other.subarray(72, 104)), 'unchanged registry root');
record(boot);
record(hello, policy);
assert(install(roster).equals(original), 'original registration not restored');
const ordinary = events.map(r => record(r));
assert(ordinary[4].subarray(70, 102).equals(confirm.subarray(body + 248, body + 280)), 'port 0 session');

// Compare the complete device rows when only the local timestamps change.
assert.equal(reset(7), 0);
for (let i = 0; i < 3; ++i) assert(record(events[i]).equals(ordinary[i]));
let at = incoming.readUInt32BE();
for (const [i, reply] of [challenge, confirm].entries()) {
  at += 5_000_000;
  const timed = Buffer.from(reply);
  timed.writeUInt32BE(at + 1);
  record(timed, time);
  timed.writeUInt32BE(at);
  assert(record(timed).equals(ordinary[i + 3]), 'different decision at inclusive deadline');
}
console.log(JSON.stringify({ node: 7, events: 5, accepted, refused, deadlines: ['CHALLENGE', 'CONFIRM'] }));
