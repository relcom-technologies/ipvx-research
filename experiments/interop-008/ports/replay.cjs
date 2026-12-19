'use strict';
// Offline INTEROP-008 audit. All fixture values are public test data.
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { createHash, createHmac, createDecipheriv, timingSafeEqual } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');

const TOTAL = 40961, BATCH = 10240, CHUNK = 1280;
const hash = bytes => createHash('sha256').update(bytes).digest();
const hex = bytes => bytes.toString('hex');
const check = (ok, field) => { if (!ok) throw Error(field); };

function fileBytes(sender) {
  const seed = Buffer.from(sender === 'python' ? '000102030405060708090a0b0c0d0e0f'
    : '0f0e0d0c0b0a09080706050403020100', 'hex');
  const chunks = [];
  for (let b = 0; b < TOTAL; b += BATCH) {
    const start = Buffer.alloc(4);
    start.writeUInt32BE(b);
    chunks.push(createHash('shake256', { outputLength: Math.min(BATCH, TOTAL - b) })
      .update(seed).update(start).digest());
  }
  return Buffer.concat(chunks);
}

function audit(dir, sender, fault, label) {
  check(typeof label === 'string' && /^[a-f0-9]{32}$/.test(label), 'label');
  const bytes = readFileSync(join(dir, sender + '-' + fault + '.pcap'));
  const trace = { pcap_sha256: hex(hash(bytes)), data: 0, acks: 0, edges: 0, octets: 0 };
  const routes = [[1,3,4,7,13,19,22,2], [1,23,24,27,33,39,42,2]];
  if (sender === 'python') routes.forEach(nodes => nodes.reverse());
  const keys = routes.map((_, lane) => Array.from({ length: 17 }, (_, role) =>
    hash(Buffer.concat([Buffer.from('IPvX INTEROP-008 ports\0', 'ascii'),
      Buffer.from(label, 'hex'), Buffer.from([lane, role])]))));
  const seq = new Map(), used = new Set();
  const expires = [4000000, 4000000];
  const source = fileBytes(sender);
  const digest = hash(source);
  const file = Buffer.alloc(TOTAL);
  let cursor = 0;
  function take(n) {
    check(cursor + n <= bytes.length, 'truncation at byte ' + cursor);
    cursor += n;
    return bytes.subarray(cursor - n, cursor);
  }
  check(hex(take(24)) === 'd4c3b2a1020004000000000000000000ea05000001000000', 'pcap header');

  function group(lane, time, first, count, offset, ack, expected) {
    const keysHere = keys[lane], nodes = routes[lane];
    let sealed, aad;
    for (let hop = 0; hop < 7; hop++) {
      const tag = 'frame ' + (++trace.edges) + ' ';
      const packet = take(16);
      const n = packet.readUInt32LE(8);
      check(packet.readUInt32LE(0) === Math.floor(time / 1000000) &&
        packet.readUInt32LE(4) === time % 1000000 && time < expires[lane], tag + 'time/grant');
      check(n === 138 + expected.length && n === packet.readUInt32LE(12), tag + 'length');
      const raw = take(n);
      trace.octets += n;
      const i = ack ? 6 - hop : hop;
      const from = nodes[ack ? i+1 : i], to = nodes[ack ? i : i+1];
      check(raw.subarray(0,14).equals(Buffer.from([2,0,0,0,0,to,2,0,0,0,0,from,0x88,0xb6])), tag + 'Ethernet');
      const key = keysHere[(ack ? 8 : 1) + i];
      const mac = createHmac('sha256', key).update(raw.subarray(0,-32)).digest();
      check(timingSafeEqual(mac, raw.subarray(-32)), tag + 'HMAC');
      const h = raw.subarray(14,78);
      const edge = from + '/' + to;
      const number = (seq.get(edge) || 0n) + 1n;
      seq.set(edge, number);
      check(hex(h.subarray(0,4)) === '49584232' && h[4] === (ack ? 2 : 1) &&
        h[5] === hop && h.readUInt16BE(6) === count && h.subarray(8,40).equals(keysHere[0]) &&
        h.readBigUInt64BE(40) === BigInt(first) && h.readBigUInt64BE(48) === BigInt(offset) &&
        h.readBigUInt64BE(56) === number, tag + 'IXB2');
      if (!hop) {
        sealed = raw.subarray(78,-32);
        aad = Buffer.concat([h.subarray(0,5), h.subarray(6,56)]);
      } else check(sealed.equals(raw.subarray(78,-32)), tag + 'sealed bytes');
    }
    const key = keysHere[ack ? 16 : 15], nonce = sealed.subarray(0,12);
    const id = hex(key) + '/' + hex(nonce);
    check(!used.has(id), 'duplicate nonce');
    used.add(id);
    const open = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    open.setAAD(aad);
    open.setAuthTag(sealed.subarray(-16));
    const data = Buffer.concat([open.update(sealed.subarray(12,-16)), open.final()]);
    check(data.equals(expected), 'content at ' + offset);
    trace[ack ? 'acks' : 'data']++;
    return data;
  }

  // Model delivery after the seventh hop. Storage here is an in-memory reconstruction.
  const attempts = [];
  let p = 0, f = 0, compared = 0, accepted = 0, lane = 0, time = 1000;
  for (let first = 0; first < TOTAL;) {
    const end = Math.min(first + BATCH, TOTAL);
    const count = Math.ceil((end - first) / CHUNK);
    for (let offset = first; offset < end; offset += CHUNK) {
      const data = group(lane, time, first, count, offset, false,
        source.subarray(offset, Math.min(offset + CHUNK, end)));
      if (fault === 'prefix7' && lane === 0 && offset === 29440) continue;
      check(offset === p && p <= f, 'position');
      if (p === f) {
        file.set(data, p);
        f += data.length;
      } else {
        check(data.equals(file.subarray(p, Math.min(f, p + data.length))), 'retry');
        compared += data.length;
      }
      p += data.length;
    }
    const ack = p === end;
    const delivered = ack && !(fault === 'final' && lane === 0 && end === TOTAL);
    if (ack) {
      if (end === TOTAL) {
        check(f === TOTAL && hash(file).equals(digest), 'recovered file');
        trace.sha256 = hex(hash(file));
      }
      group(lane, time+1, first, count, end, true, end === TOTAL ? digest : Buffer.alloc(0));
    }
    attempts.push({ lane, time_us: time, first, p, f, ack: ack ? end : null, delivered });
    if (delivered) {
      accepted++;
      first = end;
      time += 1000;
    } else {
      check(lane === 0 && (first === f || first === Math.floor((f-1)/BATCH)*BATCH), 'switch');
      lane = 1;
      p = first;
      if (fault === 'final') {
        check(time < 2000000 && 2000000 < expires[1], 'renewal');
        expires[1] = 6000000;
        time += 5000000;
      } else time += 1000000;
    }
  }
  check(cursor === bytes.length && lane === 1 && p === TOTAL && f === TOTAL, 'completion');
  const summary = { sender, fault, label, file_sha256: hex(digest), trace,
    accepted_acks: accepted, compared_bytes: compared };
  return { summary, unique_bytes: f, attempts };
}

function main(dir) {
  check(process.argv.length === 3, 'usage: node replay.cjs PATH_TO_EVIDENCE_DIRECTORY');
  const rows = JSON.parse(readFileSync(join(dir, 'results.json'), 'utf8'));
  check(Array.isArray(rows) && rows.length === 4, 'expected four summaries');
  const cases = [];
  for (const sender of ['python','go']) for (const fault of ['prefix7','final']) {
    const row = rows.find(r => r.sender === sender && r.fault === fault);
    try {
      check(row, 'missing label');
      cases.push(audit(dir, sender, fault, row.label));
    } catch (e) { cases.push({ sender, fault, error: e.message }); }
  }
  for (const result of cases) {
    const actual = result.summary;
    if (!actual) continue;
    const expected = rows.find(r => r.sender === actual.sender && r.fault === actual.fault);
    result.match = isDeepStrictEqual(actual, expected);
    if (!result.match) result.expected = expected;
  }
  return { ok: cases.every(c => c.match), cases };
}
let report;
try { report = main(process.argv[2]); }
catch (e) { report = { ok: false, error: e.message }; }
console.log(JSON.stringify(report));
if (!report.ok) process.exitCode = 1;
