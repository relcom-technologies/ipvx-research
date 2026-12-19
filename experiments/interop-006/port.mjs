// Offline INTEROP-004 reader. Run with Node.js 22.20 or newer.
import { createHash, createPublicKey, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { deserialize, serialize } from 'node:v8'

const MAX_TIME = (1n << 64n) - 1n
const WINDOW = 120n
const AGE_LIMIT = 1800n

class Invalid extends Error {}
function requireValid(value) {
  if (!value) throw new Invalid('Invalid port observation')
}

// Convert only expected format and verification failures to protocol outcomes.
function validated(fn) {
  try {
    return fn()
  } catch (error) {
    if (error instanceof Invalid) return null
    throw error
  }
}

function time(value) {
  requireValid(typeof value === 'bigint' && value >= 0n && value <= MAX_TIME)
  return value
}

const hex = b => b.toString('hex')
const nonzero = b => b.some(byte => byte !== 0)
const tagged = (tag, body) => Buffer.concat([Buffer.from(tag + '\0', 'ascii'), body])

function digest(...parts) {
  const hash = createHash('sha256')
  for (const part of parts) hash.update(part)
  return hash.digest()
}

function binary(text, ...lengths) {
  requireValid(typeof text === 'string' && lengths.includes(text.length / 2))
  requireValid(/^[0-9a-f]+$/.test(text))
  return Buffer.from(text, 'hex')
}

function magic(bytes, word) {
  requireValid(bytes.subarray(0, word.length).equals(Buffer.from(word, 'ascii')))
}

function keys(bytes) {
  const result = []
  for (let i = 0; i < bytes.length; i += 32) result.push(bytes.subarray(i, i + 32))
  return result
}

function distinct(group) {
  requireValid(group.every(nonzero) && new Set(group.map(hex)).size === group.length)
}

const groupHash = bytes => digest('IPvX/BOOTSTRAP-004/keys\0', bytes)

function provision({ local, policy, slot }) {
  requireValid(Number.isInteger(slot) && slot >= 1 && slot <= 4)
  const pins = binary(local, 312)
  const plan = binary(policy, 116)
  magic(pins, 'IXP3')
  magic(plan, 'IXP4')
  const registry = pins.subarray(36, 56)
  const witnesses = keys(pins.subarray(56, 184))
  const fingerprints = keys(pins.subarray(184))
  requireValid(nonzero(pins.subarray(4, 36)) && nonzero(registry))
  distinct([...witnesses, ...fingerprints])
  const profile = digest('IPvX/BOOTSTRAP-003/profile\0', pins.subarray(4, 184))
  const start = digest('IPvX/BOOTSTRAP-003/start\0', profile, pins.subarray(184))
  requireValid(plan.subarray(4, 36).equals(digest(pins)) && plan.readBigUInt64BE(36) === 1n)
  const initial = plan.subarray(44, 76)
  const change = plan.readBigUInt64BE(76)
  const incoming = plan.subarray(84)
  requireValid(change > 0n && change <= MAX_TIME - WINDOW)
  requireValid(nonzero(initial) && nonzero(incoming))
  return {
    slot, registry, witnesses, fingerprints, profile, start, initial, change, incoming,
    retiring: groupHash(pins.subarray(56, 184)),
    binding: hex(digest(pins, plan, Buffer.from([slot]))),
  }
}

// Return the first byte after the bitmap and every listed signature.
function quorum(packet, offset, witnesses, message) {
  const mask = packet[offset++]
  requireValid([7, 11, 13, 14, 15].includes(mask))
  for (let i = 0; i < 4; i++) {
    if (!(mask & (1 << i))) continue
    requireValid(offset + 64 <= packet.length)
    const key = createPublicKey({
      format: 'jwk',
      key: { kty: 'OKP', crv: 'Ed25519', x: witnesses[i].toString('base64url') },
    })
    requireValid(verify(null, message, key, packet.subarray(offset, offset + 64)))
    offset += 64
  }
  return offset
}

function certificate(text, plan, old) {
  const packet = binary(text, 702, 766, 830)
  const body = packet.subarray(0, 316)
  magic(body, 'IXR4')
  requireValid(body.subarray(4, 36).equals(plan.profile))
  requireValid(body.subarray(36, 68).equals(plan.start))
  requireValid(body.readBigUInt64BE(68) === 1n && body.subarray(76, 108).equals(plan.initial))
  requireValid(body.readUInt32BE(108) === 0 && body.readUInt32BE(112) === 1)
  requireValid(body.subarray(116, 148).equals(plan.retiring))
  const group = body.subarray(148, 276)
  requireValid(groupHash(group).equals(plan.incoming))
  const witnesses = keys(group)
  distinct([...witnesses, ...plan.witnesses, ...plan.fingerprints])
  distinct([...witnesses, ...keys(old.roster)])
  const head = body.subarray(284)
  requireValid(body.readBigUInt64BE(276) === plan.change && nonzero(head) && !head.equals(plan.initial))
  const offset = quorum(packet, 316, plan.witnesses, tagged('IPvX/BOOTSTRAP-004/old', body))
  requireValid(quorum(packet, offset, witnesses, tagged('IPvX/BOOTSTRAP-004/new', body)) === packet.length)
  return { head, witnesses }
}

const parent = (left, right) => digest(Buffer.of(1), left, right)
const empty = [digest(Buffer.of(2))]
while (empty.length < 256) empty.push(parent(empty.at(-1), empty.at(-1)))
const bit = (bytes, i) => (bytes[31 - (i >> 3)] >> (i & 7)) & 1

function membership(proof, plan, root, now, name, slot) {
  requireValid(proof.length === 150 && proof[0] === 1 && proof[1] === 1)
  const path = digest('IPvX/NAME-001/key\0', plan.profile, plan.registry, name)
  const mask = proof.subarray(2, 34)
  const record = proof.subarray(34, 118)
  const supplied = proof.subarray(118)
  const target = Buffer.alloc(32)
  target[31] = slot
  const owner = digest('STACK-001/test owner', target).subarray(0, 20)
  const from = record.readBigUInt64BE(8)
  requireValid(record.readBigUInt64BE(0) > 0n && from > 0n)
  requireValid(from <= now && now < record.readBigUInt64BE(16))
  requireValid(record.subarray(24, 56).equals(target) && record.subarray(56, 76).equals(owner))
  requireValid(record.readBigUInt64BE(76) === 1n)

  let current = digest(Buffer.of(0), path, record)
  let used = false
  for (let level = 0; level < 256; level++) {
    let sibling = empty[level]
    if (bit(mask, level)) {
      requireValid(!used && !sibling.equals(supplied))
      sibling = supplied
      used = true
    }
    current = bit(path, level) ? parent(sibling, current) : parent(current, sibling)
  }
  requireValid(used && current.equals(root))
}

function registryHash(roster, plan) {
  const publicKeys = keys(roster)
  distinct([...publicKeys, ...plan.witnesses])
  const registrations = []
  for (let i = 0; i < 4; i++) {
    const pair = publicKeys.slice(2 * i, 2 * i + 2)
    requireValid(digest(...pair).equals(plan.fingerprints[i]))
    registrations.push(pair.map(hex))
  }
  return digest(JSON.stringify({
    allowed: [[1,3,2], [1,4,2], [2,3,1], [2,4,1]],
    links: [[1,3,1], [3,2,1], [2,4,2], [4,1,2]],
    registrations,
    schema: 'STACK-001',
    withdrawn: null,
  }))
}

function frame(text, plan, now, change = null) {
  const packet = binary(text, 939, 1003)
  const address = slot => Buffer.of(2, 1, 0, 0, 0, slot)
  requireValid(packet.subarray(0, 6).equals(address(plan.slot)))
  requireValid(packet.subarray(6, 12).equals(address(5)) && packet.readUInt16BE(12) === 0x88b5)
  magic(packet.subarray(14), 'IXU2')
  requireValid(packet[18] === plan.slot && packet[19] === 0)
  const size = packet.readUInt16BE(20)
  requireValid(22 + size + 256 + 300 === packet.length)
  const statement = packet.subarray(22, 22 + size)
  const body = statement.subarray(0, 168)
  magic(body, 'IXB1')
  const message = tagged('IPvX/BOOTSTRAP-001', body)
  const head = change ? change.cert.head : plan.initial
  const witnesses = change ? change.cert.witnesses : plan.witnesses
  requireValid(digest(message).equals(head))
  requireValid(quorum(statement, 168, witnesses, message) === size)
  requireValid(body.subarray(4, 36).equals(plan.profile))
  requireValid(body.readBigUInt64BE(36) === (change ? 2n : 1n))
  requireValid(body.subarray(52, 84).equals(change ? plan.initial : plan.start))
  const timestamp = body.readBigUInt64BE(44)
  requireValid(timestamp > 0n && timestamp <= now && now - timestamp <= AGE_LIMIT)
  if (change) {
    requireValid(timestamp === plan.change)
  } else {
    requireValid(timestamp < plan.change && plan.change - timestamp <= WINDOW)
  }

  const support = packet.subarray(22 + size)
  const roster = support.subarray(0, 256)
  const root = body.subarray(136)
  requireValid(body.subarray(116, 136).equals(plan.registry))
  if (change) {
    requireValid(roster.equals(change.old.roster) && root.equals(change.old.root))
  }
  requireValid(registryHash(roster, plan).equals(body.subarray(84, 116)))
  membership(support.subarray(256, 406), plan, root, now, 'one.lab', 1)
  membership(support.subarray(406), plan, root, now, 'two.lab', 2)
  return { roster, root }
}

function commission(plan, history) {
  const floor = time(history.commissioned)
  requireValid(floor < plan.change)
  frame(history.old, plan, floor)
  return {
    binding: plan.binding, floor, old: history.old,
    proof: '', conflict: '', installed: '',
  }
}

const decision = (code, head = null) => ({ code, head: head ? hex(head) : '' })
const reject = () => decision('REJECT')

function observe(plan, state, event) {
  requireValid(state.binding === plan.binding && !state.conflict && event.trusted === true)
  // Invalid text has no equivalent byte event, so it cannot change the clock.
  for (const text of [event.proof, event.successor]) {
    requireValid(typeof text === 'string' && text.length % 2 === 0 && !/[^0-9a-f]/.test(text))
  }
  const now = time(event.now)
  requireValid(now >= state.floor)
  // Even a later validation failure must commit this observation's time.
  state.floor = now
  const old = frame(state.old, plan, now < plan.change ? now : plan.change)
  if (now < plan.change) {
    requireValid(event.proof === '' && event.successor === '')
    return decision('INITIAL', plan.initial)
  }

  const prior = state.proof ? certificate(state.proof, plan, old) : null
  const fresh = event.proof === '' ? null : certificate(event.proof, plan, old)
  if (prior && fresh && !fresh.head.equals(prior.head)) {
    state.conflict = event.proof
    return decision('CONFLICT')
  }
  const cert = prior ?? fresh
  if (!state.installed) {
    if (now > plan.change + WINDOW) return decision('EXPIRED')
    if (!cert) return decision('WAIT_CERTIFICATE')
    if (!prior) state.proof = event.proof
    if (!validated(() => frame(event.successor, plan, now, { old, cert }))) {
      return decision('WAIT_STATE')
    }
    state.installed = event.successor
  } else {
    frame(state.installed, plan, now, { old, cert })
    if (event.successor !== '') frame(event.successor, plan, now, { old, cert })
  }
  return decision('ACTIVE', cert.head)
}

function historyAnswer(history) {
  const plan = validated(() => provision(history))
  let state = plan && validated(() => commission(plan, history))
  let snapshot = state && serialize(state)
  const steps = history.events.map(event => {
    if (!snapshot) return reject()
    if (event.restart === true) state = deserialize(snapshot)
    const answer = validated(() => observe(plan, state, event)) ?? reject()
    snapshot = serialize(state)
    return answer
  })
  return { id: history.id, steps }
}

function readRequest(bytes) {
  // Read the original decimal tokens directly to avoid IEEE-754 rounding.
  const input = JSON.parse(bytes.toString('utf8'), (name, value, context) => {
    if (name !== 'now' && name !== 'commissioned') return value
    return typeof value === 'number' && /^[0-9]+$/.test(context.source)
      ? BigInt(context.source) : null
  })
  return {
    request_sha256: hex(digest(bytes)),
    answers: input.cases.map(historyAnswer),
  }
}

const file = process.argv[2]
const output = readRequest(readFileSync(file === '-' ? 0 : file))
process.stdout.write(JSON.stringify(output) + '\n')
