// One router generation per process. Configure its two ports before
// loading the unchanged worker and either router implementation.
import { check, load, natural, ports } from './common.mjs';

const [dir, number, phase, modulePath] = process.argv.slice(2);
const id = Number(number);
check((process.argv.length === 5 || (process.argv.length === 6 && modulePath)) &&
  dir && natural(id) && String(id) === number && ['initial', 'resume'].includes(phase),
  'usage: placements.mjs TASK NODE initial|resume [LOCAL_ROUTER.wasm]');

const { nodes, edges } = load(dir, 'registry.json');
check(Array.isArray(nodes) && nodes.length === 42 && Array.isArray(edges), 'registry size');
const graph = new Map();
for (const n of nodes) {
  check(natural(n.nft) && n.nft > 0 && n.nft <= nodes.length && !graph.has(n.nft) &&
    n.status === 1 && (n.roles === 1 || n.roles === 2), 'invalid registration');
  graph.set(n.nft, { ...n, peers: new Set() });
}
for (const e of edges) {
  const a = graph.get(e.source), b = graph.get(e.destination);
  check(a && b && a !== b && e.status === 1 && e.source_epoch === a.epoch &&
    e.destination_epoch === b.epoch && !a.peers.has(b.nft), 'invalid directed edge');
  a.peers.add(b.nft);
}
for (const { nft, peers } of graph.values()) {
  for (const peer of peers) check(graph.get(peer).peers.has(nft), 'missing reverse edge');
}

const local = graph.get(id);
check(local?.roles === 2 && local.peers.size === 2, 'expected a two-port router');
const peers = [...local.peers].sort((a, b) => a - b);
check(peers.every(p => graph.get(p).roles === 2) &&
  peers.filter(p => graph.get(p).peers.size === 2).length === 1, 'expected a transit pair');

// Each router derives its own discovery preference from the full registry.
// The worker still checks the live roster and checkpoint on boot.
ports.clear();
ports.set(id, peers);
await import('./worker.mjs');
