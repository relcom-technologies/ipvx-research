// Transport adapter for one trusted local router instance. The guest owns
// protocol state, authentication, signing and every forwarding decision.
import { KeyObject, randomFillSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { bytes, check, fields, hex, natural, ports, validatePair } from './common.mjs';

const memorySize = 262144;
const operations = ['boot', 'hello', 'rx'];
const replies = [
  null, ['', ''], ['prefer', ''], ['hold', ''], ['superseded', ''],
  ['reject', 'POLICY_DENIED'], ['reject', 'AUTH_FAILED']
];
const timestamp = us => natural(us) && us <= 0xffffffff;

function load(modulePath) {
  check(typeof modulePath === 'string' && modulePath.length > 0, 'missing router module');
  const module = new WebAssembly.Module(readFileSync(modulePath));
  check(WebAssembly.Module.imports(module).length === 0, 'unexpected router imports');
  const guest = new WebAssembly.Instance(module).exports;
  fields(guest, 'memory active_area boot step attr');
  check(guest.memory instanceof WebAssembly.Memory && guest.memory.buffer.byteLength === memorySize,
    'router memory size');
  for (const name of ['active_area', 'boot', 'step', 'attr'])
    check(typeof guest[name] === 'function', 'missing router export');

  const starts = [];
  const areas = [2688, 1514, 1514, 32, 32, 80].map((size, i) => {
    const start = guest.active_area(i);
    check(natural(start) && start + size <= memorySize, 'router area bounds');
    for (const [a, b] of starts) check(start + size <= a || start >= b, 'overlapping router areas');
    starts.push([start, start + size]);
    return Buffer.from(guest.memory.buffer, start, size);
  });
  return { guest, areas };
}

function flag(value) {
  check(value === 0 || value === 1, 'invalid router flag');
  return value === 1;
}

export class ActiveRouter {
  #guest;
  #input;
  #output;
  #nonce;
  #peers;
  #id;
  #bootUs;
  #lastUs;
  #failed = false;

  constructor(reg, id, key, recovering, bootUs, roster, modulePath) {
    check(ports.has(id) && typeof recovering === 'boolean' && timestamp(bootUs), 'router boot');
    check(Buffer.isBuffer(reg.checkpoint) && reg.checkpoint.length === 80, 'checkpoint size');
    check(key instanceof KeyObject && key.type === 'private' && key.asymmetricKeyType === 'ed25519',
      'invalid router key');
    check(Array.isArray(roster) && roster.length === 42, 'roster length');
    for (const pair of roster) validatePair(pair);
    const keys = roster.flat();
    check(new Set(keys).size === 84, 'duplicate public keys');

    const { guest, areas } = load(modulePath);
    const [publicKeys, input, output, seed, nonce, checkpoint] = areas;
    keys.forEach((value, i) => bytes(value, 32).copy(publicKeys, 32 * i));
    // Decode directly into the transfer slot, without a second seed buffer.
    const jwk = key.export({ format: 'jwk' });
    try {
      check(jwk.kty === 'OKP' && jwk.crv === 'Ed25519' &&
        jwk.x === bytes(roster[id - 1][0], 32).toString('base64url'), 'signing identity');
      check(typeof jwk.d === 'string' && jwk.d.length === 43 &&
        seed.write(jwk.d, 0, 32, 'base64url') === 32, 'invalid seed length');
      check(guest.boot(id, Number(recovering), bootUs) === 1, 'guest boot failed');
    } finally {
      jwk.d = undefined;
      seed.fill(0);
    }
    check(checkpoint.equals(reg.checkpoint), 'guest checkpoint mismatch');
    this.#guest = guest;
    this.#input = input;
    this.#output = output;
    this.#nonce = nonce;
    this.#peers = ports.get(id);
    this.#id = id;
    this.#bootUs = bootUs;
  }

  get credit() { return this.#guest.attr(6); }
  get ready() { return flag(this.#guest.attr(0)); }
  get idle() { return flag(this.#guest.attr(1)); }
  get probes() {
    const mask = this.#guest.attr(2);
    check(natural(mask) && mask <= 3, 'invalid probe mask');
    return this.#peers.filter((_, port) => mask & (1 << port));
  }

  event(event) {
    fields(event, 'op node peer us frame');
    const { node, op, peer, us, frame } = event;
    const code = operations.indexOf(op);
    check(!this.#failed && node === this.#id && code >= 0, 'invalid router event');
    check(timestamp(us) && us >= (this.#lastUs ?? this.#bootUs), 'invalid event time');
    check((code === 0) === (this.#lastUs === undefined), 'expected a single initial boot');
    if (code === 0) check(us === this.#bootUs && peer === 0, 'invalid boot event');
    const port = code === 0 ? 0 : this.#peers.indexOf(peer);
    check(port >= 0, 'unregistered port');
    let length = 0;
    if (op === 'rx') {
      check(typeof frame === 'string' && frame.length >= 28 && frame.length <= 3028 &&
        frame.length % 2 === 0, 'invalid Ethernet length');
      length = frame.length / 2;
      bytes(frame, length).copy(this.#input);
    } else check(frame === '', 'unexpected Ethernet input');

    // A trap or an invalid response invalidates this instance.
    this.#failed = true;
    randomFillSync(this.#nonce);
    const status = this.#guest.step(code, port, us, length);
    if (!natural(status) || !replies[status]) {
      console.error('active event failed', node, op, peer, us, this.#guest.attr(5));
      throw new Error('guest step failed');
    }
    check(this.#guest.memory.buffer === this.#input.buffer &&
      this.#input.buffer.byteLength === memorySize, 'router memory changed');
    const [Disposition, Code] = replies[status];
    const Ready = this.ready, Probes = this.probes, Frames = [];
    check(!Ready || !Probes.length, 'inconsistent readiness');
    const size = this.#guest.attr(3);
    check(size === 0 || (natural(size) && size >= 14 && size <= this.#output.length),
      'invalid guest output length');
    check(!Disposition || (op === 'rx' && size === 0), 'invalid guest disposition');
    if (size) {
      const Peer = this.#guest.attr(4);
      check(this.#peers.includes(Peer), 'invalid output peer');
      Frames.push({ Peer, Frame: hex(this.#output.subarray(0, size)) });
    }
    this.#lastUs = us;
    this.#failed = false;
    return { Ready, Probes, Disposition, Code, Frames };
  }
}
