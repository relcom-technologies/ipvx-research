// Node 22 host for the trusted, import-free ROUTE-009 wasm32 build.
// Only the module interprets registrations and verifies signed evidence.
import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, mkdirSync, openSync, readSync,
         renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const TASK_ID = 'be68dc5ec6cb9613d1a3553e73ddbc054a57f93d11e3f6294d7a02b712d0467b';
const TASK_SHA256 = 'dd8281529fda535d79e6e9e20b7315395d9b86ac21cc2803a1b0628e5b7ef8f9';
const RECORDS = 3989, ROW = 201, ROSTER = 42 * 64;
const digest = data => createHash('sha256').update(data).digest('hex');

function check(ok, reason) {
  if (!ok) throw new Error(reason);
}

function bounded(path, limit) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    check(stat.isFile() && stat.size > 0 && stat.size <= limit, 'bad input type or size');
    const data = Buffer.alloc(stat.size);
    for (let i = 0; i < data.length;) {
      const n = readSync(fd, data, i, data.length - i);
      check(n > 0, 'short read');
      i += n;
    }
    check(readSync(fd, Buffer.alloc(1), 0, 1) === 0, 'input grew');
    return data;
  } finally {
    closeSync(fd);
  }
}

function device(module) {
  const api = new WebAssembly.Instance(module).exports;
  check(api.memory instanceof WebAssembly.Memory, 'missing memory');
  const buffer = api.memory.buffer, memory_bytes = buffer.byteLength;
  check(buffer instanceof ArrayBuffer && memory_bytes === 262144, 'unexpected memory');
  function call(name, ...args) {
    const result = api[name](...args);
    check(api.memory.buffer === buffer && buffer.byteLength === memory_bytes, 'memory changed');
    return result;
  }
  const measure = i => call('measure', i);
  const observer_bytes = measure(0), policy_bytes = measure(1), registry_bytes = measure(2);
  check(policy_bytes === 4761 && registry_bytes === 1488 && observer_bytes > 0, 'unexpected ABI');
  const occupied = [];
  const [roster, input, output, observer, registry] =
    [ROSTER, 1522, ROW, observer_bytes, registry_bytes].map((size, index) => {
      const start = call('area', index), end = start + size;
      check(Number.isInteger(start) && start >= 0 && end <= memory_bytes &&
            occupied.every(([a, b]) => end <= a || start >= b), 'bad module area');
      occupied.push([start, end]);
      return Buffer.from(buffer, start, size);
    });
  const counters = () => ({
    verified: measure(3), verify_calls: measure(4), frame_sha256_calls: measure(5)
  });
  check(Object.values(counters()).every(v => v === 0), 'nonzero initial counters');
  return { call, counters, roster, input, output, observer, registry,
           layout: { memory_bytes, observer_bytes, policy_bytes, registry_bytes } };
}

function replay(module, task, paired) {
  const d = device(module);
  const answer = Buffer.alloc(32 + RECORDS * ROW);
  task.copy(answer, 0, 0, 32);
  const stats = { file: paired ? 'retry.bin' : 'answer.bin',
    rosters: 0, histories: 0, records: 0, boots: 0, frames: 0,
    frames_by_kind: {}, decisions: {}, refusals: { signature: 0, port: 0, source: 0 } };
  let pos = 64;
  function take(size) {
    check(pos + size <= task.length, 'incomplete task');
    pos += size;
    return task.subarray(pos - size, pos);
  }

  for (let section = 0; section < 41; ++section) {
    const publicKeys = take(ROSTER);
    d.roster.set(publicKeys);
    check(d.call('provision') === 0, `provision section ${section}`);
    const registry = Buffer.from(d.registry);
    check(registry.subarray(0, 32).equals(task.subarray(32, 64)), 'wrong provisioned profile');
    stats.rosters++;
    for (const node of [7, 13]) {
      const count = take(2).readUInt16BE();
      check(count >= 1 && count <= 1024, 'history count');
      check(d.call('reset', node) === 0, `reset section ${section} node ${node}`);
      stats.histories++;
      // A recovery boot goes to process_record like any other event. The
      // public observer survives such boots until the next local history.
      for (let event = 0; event < count; ++event) {
        const where = `${stats.file} section ${section} node ${node} event ${event} row ${stats.records}`;
        const size = 8 + task.readUInt16BE(pos + 6);
        check(size <= d.input.length && stats.records < RECORDS, where + ' bad length or count');
        const record = take(size);
        const op = record[4], kind = record[28];
        const src = op === 3 && kind === 1;
        const input = d.input.subarray(0, size);

        function invoke(data, expected, label) {
          input.set(data);
          const rc = d.call('process_record', size);
          check(rc === expected, `${where} ${label} returned ${rc}, expected ${expected}`);
          check(input.equals(data) && d.roster.equals(publicKeys) && d.registry.equals(registry),
                where + ' changed input or registry');
        }
        if (op < 2) {
          check(size === 8, where + ' boot length');
          stats.boots++;
        } else {
          check((op === 2 || op === 3) && kind >= 1 && kind <= 6, where + ' frame event');
          stats.frames++;
          stats.frames_by_kind[kind] = (stats.frames_by_kind[kind] ?? 0) + 1;
          if (paired) {
            const before = Buffer.from(d.observer);
            // A broadcast HELLO from this router does not distinguish its
            // two ports. Change the final Ethernet source octet in that case.
            for (const [label, offset, expected] of [['signature', size - 1, 6],
                 [src ? 'source' : 'port', src ? 19 : 5, 2]]) {
              const copy = Buffer.from(record);
              copy[offset] ^= 1;
              d.output.fill(expected === 6 ? 0x5a : 0xa5);
              const untouched = Buffer.from(d.output);
              invoke(copy, expected, label);
              check(d.observer.equals(before) && d.output.equals(untouched),
                    where + ' mutated observer or output on ' + label);
              stats.refusals[label]++;
            }
          }
        }
        // Different initial values make a skipped answer byte visible in the comparison.
        d.output.fill(paired ? 0xcc : 0x33);
        invoke(record, 0, 'original');
        const code = d.output[0];
        stats.decisions[code] = (stats.decisions[code] ?? 0) + 1;
        d.output.copy(answer, 32 + ROW * stats.records++);
      }
    }
  }
  check(pos === task.length && stats.rosters === 41 && stats.histories === 82 &&
        stats.records === RECORDS && stats.boots === 136 && stats.frames === 3853, 'event coverage');
  const { signature, port, source } = stats.refusals;
  check(!paired || (signature === 3853 && port === 3623 && source === 230), 'control coverage');
  const totals = d.counters();
  check(totals.verified === 10113 && totals.verify_calls === (paired ? 13966 : 10113) &&
        totals.frame_sha256_calls === (paired ? 4066 : 3345), 'provider counts ' + JSON.stringify(totals));
  return { answer, layout: d.layout, report: { ...stats, ...totals, answer_sha256: digest(answer) } };
}

function publish(dir, pass) {
  const path = join(dir, pass.report.file);
  writeFileSync(path + '.partial', pass.answer, { mode: 0o600, flag: 'wx', flush: true });
  renameSync(path + '.partial', path);
}

function main([modulePath, taskPath, directory]) {
  const task = bounded(taskPath, 8 << 20);
  // Pin the entire reviewed task.bin here. The fixed policy is part of the build.
  check(digest(task) === TASK_SHA256 && task.subarray(0, 32).toString('hex') === TASK_ID,
        'unexpected signed task');
  const binary = bounded(modulePath, 16 << 20);
  const module = new WebAssembly.Module(binary);
  check(WebAssembly.Module.imports(module).length === 0, 'module imports are forbidden');
  mkdirSync(directory, { mode: 0o700 });
  const first = replay(module, task, false);
  publish(directory, first);
  const retry = replay(module, task, true);
  check(first.answer.equals(retry.answer), 'answers differ after paired edits');
  publish(directory, retry);
  console.log(JSON.stringify({ engine: `Node ${process.versions.node} V8 ${process.versions.v8}`,
    task_id: TASK_ID, task_sha256: TASK_SHA256, module_sha256: digest(binary), module_bytes: binary.length, ...first.layout,
    passes: [first.report, retry.report] }));
}

try {
  check(process.argv.length === 5, 'usage: node portable_run.mjs MODULE.wasm PATH/task.bin NEW_OUTPUT_DIR');
  main(process.argv.slice(2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
