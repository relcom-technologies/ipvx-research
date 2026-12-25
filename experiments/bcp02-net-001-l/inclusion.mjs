// Offline consistency check for a Sepolia transaction and mined receipt.
// The caller supplies the approved wallet/deployment map, sent hash and step.
// A receipt is not a proof of finality or authority to make the next call.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(new URL('../../contracts/bcp02/package.json', import.meta.url));
const { AbiCoder, Interface, getAddress, id, keccak256, ZeroAddress, ZeroHash } = require('ethers');

// The reader has a six-second publication budget. Avoid compiling Solidity
// on every checkpoint. The offline suite compares all declarations against
// the pinned contracts, including indexed fields and result types.
const policy = [
  'event Consented(bytes32 indexed ruleId, uint64 version, uint256 indexed partyNft, uint64 epoch)',
  'event Proposed(bytes32 indexed ruleId, uint64 version, uint256 source, uint256 destination, uint64 sourceEpoch, uint64 destinationEpoch)',
  'event Withdrawn(bytes32 indexed ruleId, uint64 version, uint256 indexed partyNft)',
  'function consent(bytes32 ruleId, uint64 expectedVersion, uint256 partyNft)',
  'function withdraw(bytes32 ruleId, uint64 expectedVersion, uint256 partyNft)',
];
const bindings = new Map([
  ['NodeRegistry', new Interface([
    'event NodeChanged(uint256 indexed tokenId, address indexed owner, uint64 keyEpoch, bytes32 signingKey, bytes32 encryptionKey, uint8 status, uint8 roles)',
    'event Transfer(address indexed from, address indexed to, uint256 indexed tokenId)',
    'function register(bytes32 signingKey, bytes32 encryptionKey, uint8 roles) returns (uint256 tokenId)',
    'function setKeys(uint256 tokenId, bytes32 signingKey, bytes32 encryptionKey, uint8 roles)',
  ])],
  ['TransitPolicy', new Interface([...policy,
    'function propose(uint256 fromNft, uint256 toNft, bytes32 salt, uint32 cost, uint16 maxCiphertext, uint32 trafficMask) returns (bytes32 ruleId)',
  ])],
  ['ConnectionPolicy', new Interface([...policy,
    'function propose(uint256 sourceNft, uint256 destinationNft, bytes32 salt, uint32 trafficMask, uint8 maxHops, uint16 maxCiphertext, bytes32[] allowedEdges) returns (bytes32 ruleId)',
  ])],
]);

export function inclusionInterface(contract) {
  assert.ok(bindings.has(contract));
  return bindings.get(contract);
}

function address(value) {
  const result = getAddress(value);
  assert.notEqual(result, ZeroAddress);
  return result;
}

function hash(value) {
  assert.match(value, /^0x[0-9a-f]{64}$/);
  assert.notEqual(value, ZeroHash);
  return value;
}

function proposal(contract, to, args) {
  const domain = { TransitPolicy: 'transit', ConnectionPolicy: 'connection' }[contract];
  assert.ok(domain);
  return keccak256(AbiCoder.defaultAbiCoder().encode(
    ['bytes32', 'uint256', 'address', 'uint256', 'uint256', 'bytes32'],
    [id('IPvX-BCP/0.2/' + domain + '-rule'), 11155111n, to, ...args.slice(0, 3)]));
}

export function checkCall({ wallets, deployment, step, reserved, tx }) {
  const { contract, wallet, method, args } = step;
  const abi = inclusionInterface(contract);
  const from = address(wallets[wallet]), to = address(deployment[contract]);
  assert.notEqual(address(wallets.W1), address(wallets.W2));
  assert.equal(tx.chainId, 11155111n);
  assert.equal(tx.value, 0n);
  for (const limit of [reserved.gasLimit, reserved.maxFeePerGas]) {
    assert.ok(typeof limit === 'bigint' && limit > 0n && limit < (1n << 64n));
  }
  assert.equal(tx.gasLimit, reserved.gasLimit);
  assert.equal(tx.maxFeePerGas, reserved.maxFeePerGas);
  assert.equal(tx.data, abi.encodeFunctionData(method, args));
  assert.equal(address(tx.from), from);
  assert.equal(address(tx.to), to);
}

export function checkInclusion({ wallets, deployment, step, submittedHash, reserved, tx, receipt }) {
  checkCall({ wallets, deployment, step, reserved, tx });
  const { contract, wallet, method, args } = step;
  const abi = inclusionInterface(contract);
  const from = address(wallets[wallet]), to = address(deployment[contract]);
  assert.ok(typeof receipt.gasUsed === 'bigint' && receipt.gasUsed > 0n && receipt.gasUsed <= tx.gasLimit);
  assert.ok(typeof receipt.gasPrice === 'bigint' && receipt.gasPrice >= 0n && receipt.gasPrice <= tx.maxFeePerGas);
  assert.equal(receipt.status, 1);
  assert.ok(Number.isSafeInteger(receipt.blockNumber) && receipt.blockNumber > 0);
  assert.ok(Number.isSafeInteger(receipt.index) && receipt.index >= 0);
  hash(receipt.blockHash);
  for (const item of [tx, receipt]) {
    assert.equal(item.hash, hash(submittedHash));
    assert.equal(address(item.from), from);
    assert.equal(address(item.to), to);
    assert.equal(item.blockHash, receipt.blockHash);
    assert.equal(item.blockNumber, receipt.blockNumber);
    assert.equal(item.index, receipt.index);
  }
  assert.equal(receipt.logs.length, method === 'register' ? 2 : 1);
  let index = -1;
  for (const log of receipt.logs) {
    assert.equal(address(log.address), to);
    assert.equal(log.removed, false);
    assert.equal(log.transactionHash, submittedHash);
    assert.equal(log.transactionIndex, receipt.index);
    assert.equal(log.blockNumber, receipt.blockNumber);
    assert.equal(log.blockHash, receipt.blockHash);
    assert.ok(Number.isSafeInteger(log.index) && log.index >= 0);
    if (index >= 0) assert.equal(log.index, index + 1);
    index = log.index;
  }
  function expect(position, event, values) {
    const { topics, data } = abi.encodeEventLog(abi.getEvent(event), values);
    assert.deepEqual([...receipt.logs[position].topics], topics);
    assert.equal(receipt.logs[position].data, data);
  }
  switch (method) {
    case 'register': {
      const nft = BigInt(hash(receipt.logs[0].topics[3]));
      expect(0, 'Transfer', [ZeroAddress, from, nft]);
      expect(1, 'NodeChanged', [nft, from, 1, args[0], args[1], 1, args[2]]);
      return nft;
    }
    case 'setKeys':
      expect(0, 'NodeChanged', [args[0], from, 2, args[1], args[2], 1, args[3]]);
      break;
    case 'propose': {
      const rule = proposal(contract, to, args);
      expect(0, 'Proposed', [rule, 1, args[0], args[1], 1, 1]);
      return rule;
    }
    case 'consent':
      expect(0, 'Consented', [...args, 1]);
      break;
    case 'withdraw':
      // BilateralPolicy increments the version before emitting Withdrawn.
      expect(0, 'Withdrawn', [args[0], args[1] + 1n, args[2]]);
      break;
    default:
      assert.fail('unknown registry step');
  }
}
