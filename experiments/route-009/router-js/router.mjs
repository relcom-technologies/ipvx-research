import { randomBytes } from 'node:crypto';
import { bytes, cat, check, nft, ports, sha, u8, u64, zero } from './common.mjs';
import {
  HELLO, CHALLENGE, CONFIRM, ROUTE, EXPIRY,
  authenticate, control, frame, routeInput, sessionId, signature, transcript, unpack,
  validatePacket, validateRoute, validateState
} from './wire.mjs';

function fresh() {
  const nonce = randomBytes(32);
  check(!nonce.equals(zero(32)), 'empty nonce');
  return nonce;
}
const send = f => ({ Frames: [f] });
const reject = Code => ({ Disposition: 'reject', Code });

export class Router {
  constructor(reg, id, key, recovering, bootUs) {
    this.reg = reg;
    this.id = id;
    this.key = key;
    this.recovering = recovering;
    this.bootUs = this.us = bootUs;
    this.lastHello = -Infinity;
    this.credits = reg.params.control_burst * 1000000;
    this.routes = new Map();
    const local = reg.node(id, 2);
    check(local.neighbors.size === ports.get(id).length && local.neighbors.size <= reg.params.max_neighbors);
    this.links = ports.get(id).map(peer => {
      check(local.neighbors.has(peer));
      reg.edge(id, peer);
      reg.edge(peer, id);
      return { peer, preferred: reg.preferred(id, peer), answered: false,
        active: undefined, pending: undefined };
    });
  }

  get now() { return this.reg.base + Math.floor(this.us / 1000000); }
  get ready() { return this.links.every(l => l.active && !l.active.provisional); }
  get idle() { return this.links.every(l => !l.pending); }
  probe(l) {
    return this.recovering ? (l.active ? l.active.provisional : !l.answered) : (!l.active && l.preferred);
  }
  get probes() { return this.links.filter(l => this.probe(l)).map(l => l.peer); }

  advance(us) {
    check(us >= this.us, 'clock reversal');
    const p = this.reg.params;
    this.credits = Math.min(p.control_burst * 1000000, this.credits + (us - this.us) * p.control_frames_per_second);
    this.us = us;
    for (const l of this.links) {
      if (l.pending && us > l.pending.until) l.pending = undefined;
      if (l.active && this.now > EXPIRY) l.active = undefined;
    }
    for (const [origin, route] of this.routes) {
      if (this.now > route.expiry || us > route.until) this.routes.delete(origin);
    }
  }

  event({ node, op, peer, us, frame: data }) {
    check(node === this.id);
    this.advance(us);
    let response = {};
    if (op === 'boot') {
      check(peer === 0 && us === this.bootUs && data === '');
      validateState(this.reg, this.now, this.reg.checkpoint);
    } else {
      const l = this.links.find(link => link.peer === peer);
      check(l, 'unregistered port');
      if (op === 'hello') {
        const first = this.recovering ? 400000 : 100000;
        const age = us - this.bootUs;
        check(data === '' && age >= first && (age - first) % 3200000 === 0 && this.probe(l), 'unexpected timer');
        response = this.hello(l);
      } else {
        check(op === 'rx' && data.length <= 3028);
        const packet = unpack(this.reg, this.id, peer, bytes(data, data.length / 2));
        if (packet.kind <= ROUTE) {
          this.credits -= 1000000;
          check(this.credits >= 0, 'ingress budget');
        }
        if (packet.kind === HELLO) response = this.receiveHello(l, packet);
        else if (packet.kind <= CONFIRM) response = this.answer(l, packet);
        else if (packet.kind === ROUTE) response = this.route(l, packet);
        else response = this.forward(l, packet);
      }
    }
    return { Ready: this.ready, Probes: this.probes, Disposition: '', Code: '', Frames: [], ...response };
  }

  expect(l, kind, binding) {
    l.pending = { kind, binding, until: this.us + this.reg.params.pending_handshake_seconds * 1000000 };
  }

  hello(l) {
    const n = this.reg.node(this.id);
    const nonce = fresh();
    this.expect(l, CHALLENGE, nonce);
    const body = cat(n.entry, nonce, this.reg.checkpoint, u8(n.roles), zero(1), n.mac);
    return send(control(this.reg, this.id, l.peer, this.key, HELLO, body));
  }

  receiveHello(l, { h, b }) {
    const reg = this.reg, peer = reg.node(l.peer);
    authenticate(peer.key, b.subarray(160), 'hello', h, b.subarray(0, 160));
    validateState(reg, this.now, b.subarray(72, 152));
    check(b.subarray(0, 40).equals(peer.entry) && b[152] === peer.roles &&
      b.subarray(154, 160).equals(peer.mac), 'invalid HELLO identity');
    if (this.us - this.lastHello < 1000000) return reject('POLICY_DENIED');
    this.lastHello = this.us;
    if (this.recovering && l.preferred && !l.active && l.pending?.kind === CHALLENGE) {
      return { Disposition: 'prefer' };
    }
    const t = transcript(reg, l.peer, this.id, b.subarray(40, 72), fresh());
    const sid = sessionId(reg, t);
    this.expect(l, CONFIRM, sid);
    if (this.recovering && !l.preferred) l.answered = true;
    return send(control(reg, this.id, l.peer, this.key, CHALLENGE, cat(t, sid)));
  }

  answer(l, { h, b, kind }) {
    const reg = this.reg;
    const initiating = kind === CHALLENGE;
    const t = b.subarray(0, 248), sid = b.subarray(248, 280);
    authenticate(reg.node(l.peer).key, b.subarray(280), initiating ? 'challenge' : 'confirm', h, t, sid);
    check(sessionId(reg, t).equals(sid), 'session binding');
    check(this.now < EXPIRY && EXPIRY - this.now <= reg.params.session_lifetime_seconds, 'session lifetime');
    validateState(reg, this.now, t.subarray(156, 236));
    const a = initiating ? this.id : l.peer, r = initiating ? l.peer : this.id;
    check(t.equals(transcript(reg, a, r, t.subarray(80, 112), t.subarray(112, 144))), 'transcript');
    reg.edge(a, r);
    reg.edge(r, a);
    const binding = initiating ? t.subarray(80, 112) : sid;
    if (l.pending?.kind !== kind || !l.pending.binding.equals(binding)) return { Disposition: 'superseded' };

    const replaced = !!l.active;
    l.pending = undefined;
    l.active = { sid, sent: 0n, floor: 0n, provisional: initiating && this.recovering };
    for (const [origin, entry] of this.routes) if (entry.peer === l.peer) this.routes.delete(origin);
    if (initiating) return send(control(reg, this.id, l.peer, this.key, CONFIRM, cat(t, sid)));
    if (!this.recovering && !replaced) return {};
    const common = cat(reg.checkpoint, fresh(), u64(this.now), u64(this.now + 2));
    return this.announce(l, common, zero(0), zero(0), zero(0));
  }

  sequence(l) {
    check(l.active && this.now <= EXPIRY && l.active.sent < 0xffffffffffffffffn, 'send session');
    return cat(l.active.sid, u64(++l.active.sent));
  }
  incoming(l, link) {
    check(l.active && l.active.sid.equals(link.subarray(0, 32)) && this.now <= EXPIRY, 'receive session');
    const seq = link.readBigUInt64BE(32);
    check(seq > l.active.floor, 'replayed sequence');
    return seq;
  }

  announce(l, common, suffix, edges, signatures) {
    const nodes = cat(this.reg.node(this.id).entry, suffix);
    const count = nodes.length / 40;
    check(count <= this.reg.params.max_path_nodes, 'path limit');
    const sig = signature(this.key, 'route-node', ...routeInput(this.reg, common, nodes, edges));
    const body = cat(this.sequence(l), common, u8(count), zero(3), nodes, edges, sig, signatures);
    return send(control(this.reg, this.id, l.peer, this.key, ROUTE, body));
  }

  route(l, packet) {
    const { h, b, path } = packet;
    const stale = this.recovering && (!l.active || l.active.provisional) &&
      !l.active?.sid.equals(b.subarray(0, 32));
    const seq = stale ? undefined : this.incoming(l, b);
    authenticate(this.reg.node(l.peer).key, b.subarray(-64), 'route-link', h, b.subarray(0, -64));
    if (stale) return reject('AUTH_FAILED');
    const r = validateRoute(this.reg, this.now, packet);
    if (path.length === 1) check(l.active.provisional && seq === 1n, 'return scope');
    l.active.floor = seq;
    l.active.provisional = false;
    if (path.length === 1) return {};
    if (!this.ready) return { Disposition: 'hold' };

    const origin = path.at(-1), out = this.links[origin === 1 ? 1 : 0];
    check(out !== l && !path.includes(out.peer), 'announcement direction');
    const e = this.reg.edge(this.id, l.peer);
    const cost = BigInt(e.cost) + r.cost;
    const packed = cat(nft(this.id), ...path.map(nft));
    const current = this.routes.get(origin);
    if (!current || cost < current.cost || (cost === current.cost && packed.compare(current.packed) <= 0)) {
      this.routes.set(origin, { peer: l.peer, cost, packed, expiry: r.expiry,
        until: this.us + this.reg.params.local_route_lifetime_seconds * 1000000 });
    }
    return this.announce(out, r.common, r.nodes, cat(e.entry, r.edges), r.signatures);
  }

  forward(l, packet) {
    const { h, hop, immutable, path } = packet;
    const seq = this.incoming(l, hop);
    authenticate(this.reg.node(l.peer).key, hop.subarray(144), 'hop', h, hop.subarray(0, 144));
    const digest = sha(immutable);
    check(hop.subarray(48, 80).equals(digest), 'immutable hash');
    l.active.floor = seq;
    validatePacket(this.reg, this.now, packet);
    const index = hop[40] + 1;
    const out = this.links.find(link => link.peer === path[index + 1]);
    check(out && this.ready, 'no ready output');
    const newHop = cat(this.sequence(out), u8(index), zero(7), digest, nft(this.id), nft(out.peer));
    const sig = signature(this.key, 'hop', h, newHop);
    return send(frame(this.reg, this.id, out.peer, h, cat(immutable, newHop, sig)));
  }
}
