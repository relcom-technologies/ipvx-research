'use strict';
// Offline INTEROP-008 exercise. Run from a private scratch directory.
// Usage: node client.cjs [path/to/cases.json] [path/to/new-answer.json]
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const BATCH = 10240, CHUNK = 1280;
const STOP = Object.freeze({code: 'STOP', p: null, f: null, ack: null, digest: null});
const hash = data => crypto.createHash('sha256').update(data).digest('hex');

function transfer(op, fd, data, position) {
  let n = 0;
  while (n < data.length) {
    const done = op(fd, data, n, data.length - n, position + n);
    if (!done) throw new Error('incomplete file operation');
    n += done;
  }
}

function openReceiver(file, total, expected) {
  let fd = fs.openSync(file, 'wx+', 0o600);
  let p = 0, f = 0, active = 0, verified = null, stopped = false;

  function close() {
    if (fd !== null) {
      const current = fd;
      fd = null;
      fs.closeSync(current);
    }
  }

  function discard() {
    stopped = true;
    try { close(); } finally { fs.unlinkSync(file); }
    return STOP;
  }

  function verify() {
    fs.fsyncSync(fd);
    close();
    fs.chmodSync(file, 0o400);
    fd = fs.openSync(file, 'r');
    if (fs.fstatSync(fd).size !== total) return false;
    const h = crypto.createHash('sha256');
    const buf = Buffer.alloc(65536);
    for (let at = 0; at < total; at += buf.length) {
      const part = buf.subarray(0, Math.min(buf.length, total - at));
      transfer(fs.readSync, fd, part, at);
      h.update(part);
    }
    const result = h.digest('hex');
    if (result !== expected) return false;
    verified = result;
    return true;
  }

  function processRecord(lane, first, offset, bytes) {
    if (!Number.isSafeInteger(total) || total < 1 || total > 1e9 ||
        (lane !== 0 && lane !== 1) ||
        !Number.isSafeInteger(first) || first < 0 || first >= total || first % BATCH !== 0 ||
        !Number.isSafeInteger(offset) || offset < first || offset % CHUNK !== 0) return STOP;
    const end = Math.min(first + BATCH, total);
    if (offset >= end || !Buffer.isBuffer(bytes) ||
        bytes.length !== Math.min(CHUNK, end - offset)) return STOP;

    if (lane !== active) {
      if (lane !== 1 || offset !== first) return STOP;
      if (first !== f && !(f > 0 && first === Math.floor((f - 1) / BATCH) * BATCH)) return STOP;
      active = lane;
      p = first;
    }
    if (p !== offset || p > f) return STOP;

    let code;
    if (p < f) {
      if (p + bytes.length > f) return STOP;
      const previous = Buffer.alloc(bytes.length);
      transfer(fs.readSync, fd, previous, p);
      if (!crypto.timingSafeEqual(previous, bytes)) return STOP;
      code = 'MATCH';
    } else {
      if (verified !== null) return STOP;
      transfer(fs.writeSync, fd, bytes, f);
      f += bytes.length;
      code = 'STORE';
    }
    p += bytes.length;
    const ack = p === end ? end : null;
    if (ack === total && verified === null && !verify()) return STOP;
    return {code, p, f, ack, digest: ack === total ? verified : null};
  }

  return {
    accept(lane, first, offset, bytes) {
      if (stopped) return STOP;
      let result;
      try {
        result = processRecord(lane, first, offset, bytes);
      } catch (e) {
        if (!e.syscall) throw e;
        console.error('File error:', e.message);
        result = STOP;
      }
      return result === STOP ? discard() : result;
    },
    finish() {
      if (stopped) return;
      if (verified === null) discard();
      else close();
    }
  };
}

const input = fs.readFileSync(process.argv[2] || 'experiments/interop-008/cases.json');
const cases_sha256 = hash(input);
if (cases_sha256 !== '7ca410886cab0d5d5f2ad3ce4a6d0b2a19b0ea841e8add22729cb4d16801b3f1')
  throw new Error('input hash differs from published digest');
const {schema, cases, chunks} = JSON.parse(input.toString('utf8'));
if (schema !== 1) throw new Error('unknown schema');
const dir = fs.mkdtempSync(path.resolve('files-'));
const answers = cases.map(({id, total, sha256, records}, i) => {
  const receiver = openReceiver(path.join(dir, String(i + 1)), total, sha256);
  try {
    const steps = records.map(({lane, first, offset, chunk}) => {
      const literal = chunks[chunk];
      const bytes = Number.isSafeInteger(chunk) && typeof literal === 'string' &&
        /^(?:[0-9a-fA-F]{2})*$/.test(literal) ? Buffer.from(literal, 'hex') : null;
      return receiver.accept(lane, first, offset, bytes);
    });
    return {id, steps};
  } finally { receiver.finish(); }
});
const output = JSON.stringify({cases_sha256, answers}, null, 2) + '\n';
if (Buffer.byteLength(output) > 262144) throw new Error('answer exceeds limit');
const answer = process.argv[3] || 'client-answer.json';
fs.writeFileSync(answer, output, {flag: 'wx', mode: 0o600});
console.log(hash(output), answer);
