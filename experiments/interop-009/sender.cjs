'use strict';

const { readFileSync } = require('node:fs');
const { createHash } = require('node:crypto');

const bytes = readFileSync(process.argv[2]);
const cases_sha256 = createHash('sha256').update(bytes).digest('hex');
if (cases_sha256 !== '04b230e0c8fec34cca57d2ac6cfdf109f06758570b6ec72760b9a5c9947931fe') {
  throw new Error('Unexpected INTEROP-009 cases file');
}
const { total, sha256, cases } = JSON.parse(bytes.toString('utf8'));

function runCase({ id, events }) {
  const expiry = [4_000_000, 4_000_000];
  let lane = 0;
  let confirmed = 0;
  let clock = 0;
  let started = null;
  let phase = 'ready';

  function report(code, offsets = []) {
    return { code, lane, confirmed, offsets };
  }

  function stop() {
    phase = 'stopped';
    return report('STOP');
  }

  function step(event) {
    const { op, now } = event;
    if (phase === 'stopped' || phase === 'done' || now < clock) return stop();
    clock = now;

    const end = Math.min(confirmed + 10_240, total);
    const final = end === total;
    const normal = final ? 5_000_000 : 1_000_000;
    const recovery = final ? 7_000_000 : 2_000_000;
    const elapsed = started === null ? 0 : now - started;

    switch (op) {
      case 'grant': {
        const { lane: target, until } = event;
        const limit = Math.min(now + 4_500_000, 190_000_000);
        if (!(now < expiry[target] && expiry[target] < until && until <= limit)) return stop();
        expiry[target] = until;
        return report('GRANT');
      }
      case 'send': {
        if (now >= expiry[lane] || confirmed >= total) return stop();
        if (phase === 'ready') {
          started = now;
          phase = 'waiting';
        } else if (phase === 'retry' && elapsed < recovery) {
          phase = 'waiting-retry';
        } else {
          return stop();
        }
        const offsets = [];
        for (let at = confirmed; at < end; at += 1_280) offsets.push(at);
        return report('SEND', offsets);
      }
      case 'timeout':
        if (phase !== 'waiting' || lane !== 0 || elapsed < normal ||
            elapsed >= recovery || now >= expiry[1]) return stop();
        lane = 1;
        phase = 'retry';
        return report('SWITCH');
      case 'ack': {
        if (phase !== 'waiting' && phase !== 'waiting-retry') return stop();
        const deadline = phase === 'waiting-retry' ? recovery : normal;
        if (event.lane !== lane || now >= expiry[lane] || elapsed >= deadline ||
            event.first !== confirmed || event.end !== end ||
            event.digest !== (final ? sha256 : '')) return stop();
        confirmed = end;
        started = null;
        phase = 'ready';
        return report('ACK');
      }
      case 'finish':
        if (phase !== 'ready' || confirmed !== total) return stop();
        phase = 'done';
        return report('DONE');
      default:
        return stop();
    }
  }

  return { id, steps: events.map(step) };
}

const answers = cases.map(runCase);
process.stdout.write(JSON.stringify({ cases_sha256, answers }) + '\n');
