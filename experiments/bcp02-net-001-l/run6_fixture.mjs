// Install the archived REG-001 run 6 runtime identities in a fresh local EVM.
// Three occupied test IDs exercise allocation above the start of the registry.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { MemoryEVM } from '../../contracts/bcp02/test/evm.mjs';
import { key } from '../../contracts/bcp02/reg001/runner.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { createAddressFromString: address, hexToBytes } = require('@ethereumjs/util');
const { keccak256 } = require('ethers');
export const pins = JSON.parse(readFileSync(new URL('../bcp02-reg-001-lc/protocol.json', import.meta.url))).contracts;

export async function freshRun6() {
  const evm = await MemoryEVM.create();
  const state = evm.evm.stateManager;
  const contracts = {};
  for (const [i, name] of pins.names.entries()) {
    const built = await evm.construct(name, pins.addresses.slice(0, i));
    const target = pins.addresses[i].toLowerCase();
    await state.putCode(address(target), await state.getCode(address(built.address)));
    await copyStorage(state, built.address, state, address(target));
    assert.equal(keccak256(await state.getCode(address(target))), pins.runtime_keccak256[i]);
    contracts[name] = { ...built, address: target };
  }
  for (let i=0; i<3; i++) {
    const [n] = await evm.call(contracts.NodeRegistry, 'register', [key(41+i), key(51+i), 1]);
    assert.equal(n, BigInt(i+1));
  }
  return { evm, contracts };
}

// The fixture's SimpleStateManager stores constructor and registry state by address.
export async function copyStorage(source, from, destination, to) {
  const prefix = from+'_';
  for (const [slot, value] of [...source.topStorageStack()]) {
    if (slot.startsWith(prefix)) await destination.putStorage(to, hexToBytes(slot.slice(prefix.length)), value);
  }
}
