// Read all 23 ABI results from the same in-memory EVM as the registration.
// This captures fixture state only. It cannot establish a finalized header.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

export function packetKeys() {
  const { keys } = JSON.parse(readFileSync(new URL('../../integration/bcp02/tests/contract-reads.json', import.meta.url)));
  const pair = id => ['signing', 'encryption'].map(k => '0x' + keys[id][k].public_key_hex);
  return { A: pair(1), R: pair(2), B: pair(3), rotatedA: pair(101) };
}

export async function captureReads(evm, contracts, ids, edges, connections) {
  const { NodeRegistry: registry, TransitPolicy: transit, ConnectionPolicy: connection } = contracts;
  const e = Object.values(edges), c = Object.values(connections);
  const views = [
    [transit, 'registry', []], [connection, 'registry', []], [connection, 'transit', []],
    ...ids.flatMap(id => [[registry, 'node', [id]], [registry, 'ownerOf', [id]]]),
    ...e.map(id => [transit, 'edge', [id]]),
    ...c.map(id => [connection, 'connection', [id]]),
    ...c.flatMap(id => e.map(edge => [connection, 'allowsEdge', [id, edge]])),
  ];
  const reads = {};
  for (const [contract, name, args] of views) {
    const result = await evm.attempt(contract, name, args);
    assert.ok(!result.exceptionError, name);
    const data = contract.iface.encodeFunctionData(name, args);
    reads[contract.address + ':' + data] = '0x' + Buffer.from(result.returnValue).toString('hex');
  }
  assert.equal(Object.keys(reads).length, 23);
  return reads;
}
