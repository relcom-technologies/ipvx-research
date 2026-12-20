#!/usr/bin/env node
import { createPublicKey, verify } from 'node:crypto';
import { readSync, writeSync } from 'node:fs';

const HEADER = 208;
const RECORD = 102;
const DOMAIN = Buffer.from('IPvX/BOOTSTRAP-013/time\0', 'ascii');
// DER SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key.
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');

function check(condition) {
  if (!condition) throw new Error('Rejected frame');
}

function readFrame() {
  // Reserve one extra octet to detect overlong input without reading to EOF.
  const buffer = Buffer.alloc(HEADER + 4 * RECORD + 1);
  let length = 0;
  while (length < buffer.length) {
    const n = readSync(0, buffer, length, buffer.length - length, null);
    if (n === 0) return buffer.subarray(0, length);
    length += n;
  }
  throw new Error('Excess input');
}

function estimate(replies, rtt, age, floor) {
  let lower = Infinity;
  let upper = -Infinity;
  for (const omitted of replies) {
    let left = 0;
    let right = Infinity;
    for (const reply of replies) {
      if (reply === omitted) continue;
      left = Math.max(left, reply.low);
      right = Math.min(right, reply.high + rtt);
    }
    if (left <= right) {
      lower = Math.min(lower, left);
      upper = Math.max(upper, right);
    }
  }
  check(lower <= upper);
  lower += age;
  upper += age;
  check(floor <= lower && upper <= 30000);
  return { lower, upper };
}

function assess(frame) {
  const count = frame[207];
  check((count === 3 || count === 4) && frame.length === HEADER + count * RECORD);
  check(frame.subarray(0, 4).equals(Buffer.from('IXT3')));

  const pins = [];
  for (let offset = 4; offset < 132; offset += 32) {
    const pin = frame.subarray(offset, offset + 32);
    check(pin.some(Boolean) && !pins.some(other => other.equals(pin)));
    pins.push(pin);
  }

  const request = frame.subarray(132, 201);
  check(frame.subarray(132, 136).equals(Buffer.from('IQT3')));
  check(frame.subarray(136, 168).some(Boolean));
  check(frame[168] === 3 || frame[168] === 4);
  check(frame.subarray(169, 201).some(Boolean));
  const rtt = frame.readUInt16BE(201);
  const age = frame.readUInt16BE(203);
  const floor = frame.readUInt16BE(205);
  check(rtt <= 250 && age <= 5000 && floor <= 30000);

  const checkpoint = frame.subarray(HEADER + 1, HEADER + 34);
  check(checkpoint[0] >= 1 && checkpoint[0] <= 8 && checkpoint.subarray(1).some(Boolean));
  const seen = new Set();
  const replies = [];
  for (let p = HEADER; p < frame.length; p += RECORD) {
    const slot = frame[p];
    check(slot >= 1 && slot <= 4 && !seen.has(slot));
    seen.add(slot);
    check(frame.subarray(p + 1, p + 34).equals(checkpoint));
    const low = frame.readUInt16BE(p + 34);
    const high = frame.readUInt16BE(p + 36);
    check(low <= high && high <= 30000 && high - low <= 100);

    const key = createPublicKey({
      key: Buffer.concat([SPKI, pins[slot - 1]]),
      format: 'der',
      type: 'spki',
    });
    const message = Buffer.concat([DOMAIN, request, frame.subarray(p, p + 38)]);
    check(verify(null, message, key, frame.subarray(p + 38, p + RECORD)));
    replies.push({ low, high });
  }

  const { lower, upper } = estimate(replies, rtt, age, floor);
  const output = Buffer.alloc(37);
  checkpoint.copy(output);
  output.writeUInt16BE(lower, 33);
  output.writeUInt16BE(upper, 35);
  return output;
}

try {
  check(process.argv.length === 2);
  const output = assess(readFrame());
  writeSync(1, output);
} catch {
  writeSync(2, 'REJECT\n');
  process.exitCode = 1;
}
