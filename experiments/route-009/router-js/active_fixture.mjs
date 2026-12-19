// Shared synthetic registrations, signed inputs and observable port checks.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { ActiveRouter } from './active_router.mjs';
import { Registry, cat, hex, u8, u64, zero } from './common.mjs';
import { control, ROUTE, routeInput, signature } from './wire.mjs';

export function pair(task, modulePath, at, { implementation, observe, seen } = {}) {
  const keys = new Map();
  const roster = Array.from({ length: 42 }, (_, i) => {
    const signing = generateKeyPairSync('ed25519');
    keys.set(i + 1, signing.privateKey);
    return [signing, generateKeyPairSync('x25519')].map(p =>
      hex(Buffer.from(p.publicKey.export({ format: 'jwk' }).x, 'base64url')));
  });
  if (seen) for (const key of roster.flat()) {
    assert(!seen.has(key), 'public key reused across cases');
    seen.add(key);
  }
  const registry = new Registry(task, roster);
  function launch(node, us, recovering) {
    const Device = implementation?.(node) ?? ActiveRouter;
    const router = new Device(registry, node, keys.get(node), recovering, us, roster, modulePath);
    function dispatch(input) {
      const response = router.event(input);
      observe?.(input, response, router.idle);
      return response;
    }
    dispatch({ node, op: 'boot', peer: 0, us, frame: '' });
    return { router, node, registry, keys, dispatch, restart: boot => launch(node, boot, true) };
  }
  return [7, 13].map(node => launch(node, at, false));
}
export function event({ dispatch, node }, us, frame) {
  return dispatch({ node, op: frame ? 'rx' : 'hello', peer: 20 - node, us, frame: frame ?? '' });
}
export function one(response, peer, kind) {
  assert.equal(response.Disposition, '');
  assert.equal(response.Code, '');
  assert.equal(response.Frames.length, 1);
  assert.equal(response.Frames[0].Peer, peer);
  const frame = response.Frames[0].Frame;
  assert.equal(Buffer.from(frame, 'hex')[20], kind);
  return frame;
}
export function state(r) {
  return { idle: r.idle, ready: r.ready, probes: r.probes };
}

// The other port is empty. A hold is possible only after the new
// session and incoming sequence of this signed path were accepted.
export function announcement(target, handshake, us, sequence = 1) {
  const { registry, keys, node } = target;
  const ids = node === 7 ? [13, 19, 22, 2] : [7, 4, 3, 1];
  const sid = Buffer.from(handshake, 'hex').subarray(58 + 248, 58 + 280);
  const now = registry.base + Math.floor(us / 1000000);
  const common = cat(registry.checkpoint, randomBytes(32), u64(now), u64(now + 30));
  const nodes = cat(...ids.map(i => registry.node(i).entry));
  const edges = cat(...ids.slice(1).map((id, i) => registry.edge(ids[i], id).entry));
  const signatures = ids.map((id, i) => signature(keys.get(id), 'route-node',
    ...routeInput(registry, common, nodes.subarray(i * 40), edges.subarray(i * 40))));
  const packet = control(registry, ids[0], node, keys.get(ids[0]), ROUTE,
    cat(sid, u64(sequence), common, u8(ids.length), zero(3), nodes, edges, ...signatures));
  return packet.Frame;
}
export function expectHold(target, us, frame) {
  const response = event(target, us, frame);
  assert.equal(response.Disposition, 'hold');
  assert.equal(response.Code, '');
  assert.equal(response.Ready, false);
  assert.deepEqual(response.Frames, []);
}
