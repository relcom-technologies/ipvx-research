import { spawn } from 'node:child_process';
import { dirname, isAbsolute, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync } from 'node:fs';
import {
  Registry, bytes, check, fields, hex, lines, load, natural, ports, same, sha, validatePair, write
} from './common.mjs';

const layouts = new Map([['node7', [7]], ['node13', [13]], ['pair', [7, 13]]]);
const modes = ['single', 'passive', 'cross', 'answer', 'both'];
const worker = fileURLToPath(new URL('./worker.mjs', import.meta.url));

class Process {
  constructor(children, command, args, options = {}) {
    this.child = spawn(command, args, { stdio: ['pipe', 'pipe', 'ignore'], ...options });
    this.status = new Promise(resolve => {
      this.child.once('close', (code, signal) => resolve({ code, signal }));
    });
    this.child.on('error', () => { this.failed = true; });
    this.child.stdin.on('error', () => { this.failed = true; });
    this.messages = lines(this.child.stdout);
    children.push(this);
  }
  async receive() {
    const { done, value } = await this.messages.next();
    check(!done && !this.failed, 'premature EOF');
    return value;
  }
  async send(value, limit) {
    check(!this.failed);
    await write(this.child.stdin, value, limit);
  }
  async finish(signal = null) {
    if (signal) check(this.child.kill(signal), 'kill failed');
    else this.child.stdin.end();
    check((await this.messages.next()).done, 'trailing input');
    const s = await this.status;
    check(!this.failed && s.signal === signal && s.code === (signal ? null : 0), 'bad exit');
  }
  cancel() {
    if (this.child.exitCode === null && this.child.signalCode === null) this.child.kill('SIGKILL');
  }
}

function validateEvent(e, assigned, previous) {
  const halt = e.op === 'halt';
  fields(e, halt ? 'op node us' : 'op node peer us frame');
  check(assigned.includes(e.node) && natural(e.us) && e.us >= previous, 'bad node or time');
  if (halt) return;
  check(['boot', 'hello', 'rx'].includes(e.op));
  check(e.op === 'boot' ? e.peer === 0 : ports.get(e.node).includes(e.peer));
  if (e.op === 'rx') {
    check(typeof e.frame === 'string' && e.frame.length >= 28 && e.frame.length <= 3028 && e.frame.length % 2 === 0);
    bytes(e.frame, e.frame.length / 2);
  } else check(e.frame === '');
}

function validateResponse({ reply, idle }, e) {
  fields(reply, 'Ready Probes Disposition Code Frames');
  const { Ready, Probes, Disposition, Code, Frames } = reply;
  check(typeof idle === 'boolean' && typeof Ready === 'boolean');
  const links = ports.get(e.node);
  check(Array.isArray(Probes) && Probes.every(id => links.includes(id)) &&
    new Set(Probes).size === Probes.length && (!Ready || !Probes.length));
  check(Array.isArray(Frames) && Frames.length <= 1);
  for (const f of Frames) {
    fields(f, 'Peer Frame');
    check(links.includes(f.Peer) && typeof f.Frame === 'string' && f.Frame.length >= 28 &&
      f.Frame.length <= 3028 && f.Frame.length % 2 === 0);
    bytes(f.Frame, f.Frame.length / 2);
  }
  check(['', 'prefer', 'hold', 'superseded', 'reject'].includes(Disposition));
  check(!Disposition || (e.op === 'rx' && Frames.length === 0));
  check(Disposition === 'reject' ? ['POLICY_DENIED', 'AUTH_FAILED'].includes(Code) : Code === '');
}

function validateResult(result, mode, assigned, records, samples) {
  fields(result, 'done mode nodes restored samples readiness frames events trace evidence');
  check(result.done === true && result.mode === mode && same(result.nodes, assigned));
  check(result.samples === samples && natural(result.frames) && natural(result.events), 'counts');
  check(same(result.restored, assigned.filter(id => records.get(id).restarted)), 'restart discrepancy');
  for (const field of ['readiness', 'trace', 'evidence']) bytes(result[field], 32);
}

export async function trial([task, queueScript, mode, layout, output], counts) {
  const assigned = layouts.get(layout);
  check(assigned && modes.includes(mode) && [task, queueScript, output].every(isAbsolute) && !existsSync(output));
  const records = new Map(), children = [];
  let timeout = false;
  const timer = setTimeout(() => {
    timeout = true;
    for (const child of children) child.cancel();
  }, 120000);

  function start(id, dir, phase) {
    check(!timeout);
    return new Process(children, process.execPath, [worker, task, String(id), phase], { cwd: dir, env: {} });
  }

  try {
    const queue = new Process(children, 'python3', ['-I', '-B', queueScript, 'run', mode, layout, output]);
    const setup = await queue.receive();
    fields(setup, 'schema nodes profile');
    check(setup.schema === 'IPvX/ROUTE-009/port/1' && same(setup.nodes, assigned) &&
      setup.profile === load(task, 'registry.json').profile);
    const publicKeys = {};
    for (const id of assigned) {
      const dir = mkdtempSync(join(dirname(output), '.router-'));
      const r = { dir, booted: false, restarted: false, stopped: false, settled: false };
      records.set(id, r);
      r.process = start(id, dir, 'initial');
      const pair = await r.process.receive();
      validatePair(pair);
      publicKeys[id] = pair;
    }
    await queue.send(publicKeys, 1024);
    const roster = await queue.receive();
    const registry = new Registry(task, roster);
    const checkpoint = hex(registry.checkpoint);
    for (const id of assigned) check(same(publicKeys[id], roster[id - 1]), 'roster mismatch');

    let samples = 0, us = 0;
    for (;;) {
      const e = await queue.receive();
      check(!timeout);
      if (e.done === true) {
        validateResult(e, mode, assigned, records, samples);
        await queue.finish();
        for (const r of records.values()) {
          check(!r.stopped && r.settled, 'unfinished router');
          await r.process.finish();
          counts.cleanExits++;
        }
        const file = readFileSync(output);
        check(!timeout && file.at(-1) === 10 && hex(sha(file)) === e.evidence, 'evidence mismatch');
        return e;
      }
      validateEvent(e, assigned, us);
      us = e.us;
      const r = records.get(e.node);
      if (e.op === 'halt') {
        check(us === 13600000 && r.booted && !r.stopped && !r.restarted && r.settled, 'invalid halt');
        await r.process.finish('SIGKILL');
        r.stopped = true;
        counts.stops++;
        await queue.send(true, 4096);
        continue;
      }
      const boot = e.op === 'boot';
      check(boot === (!r.booted || r.stopped), 'unexpected boot state');
      const resume = boot && r.stopped;
      if (resume) {
        check(us === 20100500 && !r.restarted, 'invalid restart');
        const prior = r.process.child.pid;
        r.process = start(e.node, r.dir, 'resume');
        const pair = await r.process.receive();
        check(r.process.child.pid !== prior && same(pair, publicKeys[e.node]), 'invalid restart identity');
      }
      await r.process.send(boot ? { event: e, roster, checkpoint } : e);
      const message = await r.process.receive();
      fields(message, 'reply idle');
      validateResponse(message, e);
      await queue.send(message.reply, 4096);
      r.booted = true;
      r.stopped = false;
      r.settled = message.idle && message.reply.Ready;
      samples++;
      if (resume) {
        counts.restarts++;
        r.restarted = true;
      }
    }
  } finally {
    clearTimeout(timer);
    for (const child of children) child.cancel();
    await Promise.all(children.map(child => child.status));
    for (const r of records.values()) {
      const record = join(r.dir, 'boot.json');
      if (existsSync(record)) unlinkSync(record);
      rmdirSync(r.dir);
    }
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const counts = { stops: 0, restarts: 0, cleanExits: 0 };
  try {
    check(process.argv.length === 7);
    const result = await trial(process.argv.slice(2), counts);
    await write(process.stdout, result);
  } catch {
    process.exitCode = 1;
  } finally {
    await write(process.stderr, counts);
  }
}
