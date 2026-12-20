// Offline fee rehearsal on a private chain. No provider, RPC, live keys or broadcast.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { readSepoliaHeader } from '../proof.mjs';
import { registration } from '../registry.mjs';
import { freshRun6, copyStorage, pins } from '../run6_fixture.mjs';
import { archiveDigest, receipts, setupRows } from '../reg001_archive.mjs';
import { key } from '../../../contracts/bcp02/reg001/runner.mjs';

const require = createRequire(import.meta.url);
const { createBlock } = require('@ethereumjs/block');
const { Hardfork, Sepolia, createCustomCommon } = require('@ethereumjs/common');
const { createFeeMarket1559Tx } = require('@ethereumjs/tx');
const { Account, bytesToHex, createAddressFromString, hexToBytes } = require('@ethereumjs/util');
const { buildBlock, createVM, runBlock } = require('@ethereumjs/vm');
const contractsRequire = createRequire(new URL('../../../contracts/bcp02/package.json', import.meta.url));
const { Wallet, keccak256 } = contractsRequire('ethers');

async function rehearse() {
  const { evm, contracts } = await freshRun6();
  const common = createCustomCommon({ name: 'ipvx-local', chainId: 31337 }, Sepolia, { hardfork: Hardfork.Amsterdam });
  const vm = await createVM({ common });
  const source = evm.evm.stateManager, state = vm.stateManager;
  for (const [i, name] of pins.names.entries()) {
    const target = createAddressFromString(contracts[name].address);
    await state.putAccount(target, new Account(1n, 0n));
    await state.putCode(target, await source.getCode(target));
    await copyStorage(source, target.toString(), state, target);
    assert.equal(keccak256(await state.getCode(target)), pins.runtime_keccak256[i]);
  }
  const funded = 10n**18n;
  const signers = { W1: Wallet.createRandom(), W2: Wallet.createRandom() };
  const costs = { W1: 0n, W2: 0n };
  for (const signer of Object.values(signers)) {
    await state.putAccount(createAddressFromString(signer.address), new Account(0n, funded));
  }
  const gasLimit = 60000000n;
  const header = { number: 1n, timestamp: 1800000000n, gasLimit, baseFeePerGas: 7n, slotNumber: 1n };
  const parentBlock = createBlock({ header: { ...header, number: 0n, timestamp: header.timestamp-12n, slotNumber: 0n } }, { common });
  await state.getStateRoot(); // Flush the complete pre-state before the independent execution pass.
  const replay = await vm.shallowCopy();
  const builder = await buildBlock(vm, { parentBlock, headerData: header, blockOpts: { putBlockIntoBlockchain: false } });
  const keys = { A: [key(1),key(2)], R: [key(3),key(4)], B: [key(5),key(6)], rotatedA: [key(7),key(8)] };
  const driver = registration('public-gas-fixture', keys);
  let current = driver.next(), cumulative = 0n;
  const calls = [];
  while (!current.done) {
    const { stage, wallet, contract, method, args } = current.value;
    const c = contracts[contract], signer = signers[wallet];
    const payer = createAddressFromString(signer.address), before = await state.getAccount(payer);
    const balance = before.balance, nonce = before.nonce;
    const tx = createFeeMarket1559Tx({ chainId: common.chainId(), nonce, gasLimit: 2000000n,
      maxPriorityFeePerGas: 1n, maxFeePerGas: 10n, value: 0n, to: c.address,
      data: c.iface.encodeFunctionData(method, args) }, { common }).sign(hexToBytes(signer.privateKey));
    assert.equal(tx.getSenderAddress().toString(), payer.toString());
    const result = await builder.addTransaction(tx);
    assert.equal(result.execResult.exceptionError, undefined, method);
    assert.equal(result.receipt.status, 1);
    const paid = result.totalGasSpent;
    assert.ok(paid > 0n && paid <= tx.gasLimit);
    const after = await state.getAccount(payer);
    assert.equal(after.nonce, nonce+1n);
    assert.equal(balance-after.balance, paid*8n);
    assert.equal(result.amountSpent, balance-after.balance);
    cumulative += paid;
    costs[wallet] += paid;
    const events = result.receipt.logs.map(([address, topics, data]) => {
      assert.equal(bytesToHex(address), c.address);
      return c.iface.parseLog({ topics: topics.map(bytesToHex), data: bytesToHex(data) });
    });
    const [returned] = c.iface.decodeFunctionResult(method, result.execResult.returnValue);
    if (method === 'register') {
      assert.deepEqual(events.map(e => e.name), ['Transfer', 'NodeChanged']);
      assert.equal(returned, events[0].args.tokenId);
    } else {
      const expected = { propose: 'Proposed', consent: 'Consented', withdraw: 'Withdrawn', setKeys: 'NodeChanged' };
      assert.deepEqual(events.map(e => e.name), [expected[method]]);
      if (method === 'propose') assert.equal(returned, events[0].args.ruleId);
    }
    calls.push({ stage, wallet, contract, method, gas: Number(paid) });
    current = driver.next(returned);
  }
  assert.equal(calls.length, 24);
  assert.deepEqual(current.value.nfts, { A: 4n, R: 5n, B: 6n });
  const { block } = await builder.build();
  // runBlock tracks cumulative payer charges separately from block gas. Execute
  // the exact signed transactions from the original pre-state and check every receipt.
  let executed;
  replay.events.once('afterBlock', data => { executed = data.block; });
  const result = await runBlock(replay, { block, generate: true, skipHeaderValidation: true });
  assert.equal(result.receipts.length, calls.length);
  let charged = 0n;
  for (const [i, receipt] of result.receipts.entries()) {
    charged += BigInt(calls[i].gas);
    assert.equal(receipt.status, 1);
    assert.equal(receipt.cumulativeBlockGasUsed, charged);
    assert.equal(result.results[i].totalGasSpent, BigInt(calls[i].gas));
  }
  assert.equal(result.gasUsed, block.header.gasUsed);
  assert.deepEqual(executed.header.receiptTrie, result.receiptsRoot);
  const parsed = readSepoliaHeader(bytesToHex(executed.header.serialize()));
  assert.equal(parsed.values.length, 23);
  assert.equal(parsed.values[21], bytesToHex(result.blockLevelAccessList.hash()));
  assert.equal(BigInt(parsed.values[22]), header.slotNumber);
  assert.ok(charged <= parsed.maxCumulativeGas);
  assert.ok(cumulative > block.header.gasUsed);
  for (const [wallet, signer] of Object.entries(signers)) {
    const payer = createAddressFromString(signer.address);
    const expected = funded - costs[wallet] * 8n;
    assert.equal((await state.getAccount(payer)).balance, expected);
    assert.equal((await replay.stateManager.getAccount(payer)).balance, expected);
  }
  const recorded = setupRows.map(r => { assert.equal(r.status, 1); return Number(r.gas); });
  const sum = rows => rows.reduce((a,b) => a+b, 0);
  return { scope: 'Offline private-chain rehearsal; no live fee quote or spending authority.',
    vm: '@ethereumjs/vm@10.2.0', fork: common.hardfork(), chain_id: Number(common.chainId()),
    block_gas_limit: Number(gasLimit), per_call_test_gas_limit: 2000000, effective_test_wei_per_gas: '8',
    archive: { sha256: archiveDigest, setup_calls: recorded.length, setup_gas: sum(recorded),
      transit_proposals_in_archive_order: setupRows.filter(r=>r.contract==='TransitPolicy' && r.fn==='propose').map(r=>Number(r.gas)),
      connection_proposals_in_archive_order: setupRows.filter(r=>r.contract==='ConnectionPolicy' && r.fn==='propose').map(r=>Number(r.gas)),
      withdraw_receipts: receipts.filter(r=>r.fn==='withdraw').length },
    calls, setup_gas: sum(calls.slice(0,21).map(c=>c.gas)), paid_gas: Number(cumulative),
    block_gas_used: Number(block.header.gasUsed), gas_by_payer: { W1: Number(costs.W1), W2: Number(costs.W2) } };
}

const result = await rehearse();
if (process.argv.length === 2) {
  console.log(JSON.stringify(result, null, 2));
} else {
  assert.deepEqual(process.argv.slice(2), ['--check']);
  assert.deepEqual(result, JSON.parse(readFileSync(new URL('./result.json', import.meta.url))));
  console.log(`24 calls, ${result.paid_gas} payer gas, ${result.block_gas_used} block gas`);
}
