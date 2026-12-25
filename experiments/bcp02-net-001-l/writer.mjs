// Derive the journal fields from the candidate or its provisional mined receipt.
// The Python writer owns the reviewed plan, prior results and the durable slot.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { checkCall, checkInclusion, inclusionInterface } from './inclusion.mjs';
import { registration } from './registry.mjs';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { Transaction, encodeRlp, keccak256, toBeHex } = require('ethers');

function quantity(value) {
  assert.ok(typeof value === 'string' && /^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/.test(value));
  return BigInt(value);
}

function index(value) {
  const n = Number(quantity(value));
  assert.ok(Number.isSafeInteger(n));
  return n;
}

function replay(plan, results, onSetup) {
  assert.ok(Array.isArray(results) && results.length <= 24);
  const calls = registration(plan.run_id, plan.public_keys, onSetup);
  let current = calls.next();
  for (const result of results) {
    const { method } = current.value;
    if (method === 'register') {
      assert.match(result, /^[1-9][0-9]{0,77}$/);
      current = calls.next(BigInt(result));
    } else {
      if (method !== 'propose') assert.equal(result, null);
      current = calls.next(result);
    }
  }
  return current;
}

export function inspect({ plan, deployment, results, preview, signed, nonce, receipt }) {
  const current = replay(plan, results);
  assert.equal(current.done, false);
  const step = current.value;
  if (preview === true) {
    return { stage: step.stage, payer: step.wallet, chainId: 11155111, type: 2, value: '0x0',
      from: plan.wallets[step.wallet], to: deployment[step.contract],
      data: inclusionInterface(step.contract).encodeFunctionData(step.method, step.args) };
  }
  assert.ok(typeof signed === 'string' && signed.length <= 2+2*131072 && /^0x(?:[0-9a-f]{2})+$/.test(signed));
  const tx = Transaction.from(signed);
  assert.ok(tx.isSigned() && tx.type === 2 && tx.serialized === signed);
  assert.ok(Number.isSafeInteger(nonce) && nonce >= 0);
  assert.equal(tx.nonce, nonce);
  assert.ok(tx.maxPriorityFeePerGas <= tx.maxFeePerGas);
  const reserved = { gasLimit: tx.gasLimit, maxFeePerGas: tx.maxFeePerGas };
  checkCall({ wallets: plan.wallets, deployment, step, reserved, tx });
  const reservation = { stage: step.stage, payer: step.wallet, transaction: tx.hash.slice(2),
    gas: String(tx.gasLimit), fee: String(tx.maxFeePerGas) };
  if (receipt === undefined) return reservation;

  // RPC receipt metadata is provisional until the hash and exact charge are
  // authenticated at the stage checkpoint. Its consensus encoding excludes
  // block and transaction metadata and the derived effective gas price.
  assert.equal(quantity(receipt.type), 2n);
  assert.equal(quantity(receipt.status), 1n);
  assert.match(receipt.logsBloom, /^0x[0-9a-f]{512}$/);
  assert.ok(Array.isArray(receipt.logs) && receipt.logs.length <= 2);
  const block = { blockNumber: index(receipt.blockNumber), blockHash: receipt.blockHash,
    index: index(receipt.transactionIndex) };
  assert.ok(block.index < 65536);
  const gasUsed = quantity(receipt.gasUsed), gasPrice = quantity(receipt.effectiveGasPrice);
  assert.ok(gasPrice >= tx.maxPriorityFeePerGas);
  const cumulative = quantity(receipt.cumulativeGasUsed);
  assert.ok(cumulative >= gasUsed && cumulative < 2n**64n);
  if (block.index === 0) assert.equal(cumulative, gasUsed);
  const logs = receipt.logs.map(log => ({ ...log, index: index(log.logIndex),
    blockNumber: index(log.blockNumber), transactionIndex: index(log.transactionIndex) }));
  const result = checkInclusion({ wallets: plan.wallets, deployment, step,
    submittedHash: tx.hash, reserved,
    tx: { ...block, hash: tx.hash, from: tx.from, to: tx.to, chainId: tx.chainId, value: tx.value,
      data: tx.data, ...reserved },
    receipt: { ...block, hash: receipt.transactionHash, from: receipt.from, to: receipt.to,
      status: 1, gasUsed, gasPrice, logs } });
  const value = result?.toString() ?? null;
  let setup;
  replay(plan, [...results, value], candidate => { if (results.length === 20) setup = candidate; });
  const fields = ['0x01', toBeHex(cumulative), receipt.logsBloom,
    logs.map(log => [log.address, log.topics, log.data])];
  return { ...reservation, receipt: keccak256('0x02'+encodeRlp(fields).slice(2)).slice(2),
    gas_used: String(gasUsed), gas_price: String(gasPrice), result: value, setup,
    block: block.blockNumber, block_hash: block.blockHash, index: block.index };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    let size = 0;
    const chunks = [];
    for await (const chunk of process.stdin) {
      size += chunk.length;
      assert.ok(size <= 524288);
      chunks.push(chunk);
    }
    process.stdout.write(JSON.stringify(inspect(JSON.parse(Buffer.concat(chunks)))));
  } catch {
    // Received bytes can still be broadcast. Do not copy them into diagnostics.
    process.stderr.write('invalid registry call or receipt\n');
    process.exitCode = 1;
  }
}
