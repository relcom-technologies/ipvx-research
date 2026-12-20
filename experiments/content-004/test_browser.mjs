import test from 'node:test';
import {strict as assert} from 'node:assert';
import {readFile} from 'node:fs/promises';
import {hash, digest} from '../content-002/endpoint.mjs';
import {Permit} from './permit.mjs';

const read = file => readFile(new URL(file, import.meta.url));
const bytes = await read('evidence/result.json');
const log = JSON.parse(bytes);
const net = JSON.parse(await read('evidence/network.json'));
const paths = [['/',200], ['/away',200], ['/stream',200]];
const primed = [['/','network'], ['/','cache'], ['/away','network'], ['/stream','network']];
const denied = [['/','network'], ['/stream','network']];
const reject = [403, hash(Buffer.from('Access withdrawn.\n'))];

test('the sanitized network ledger distinguishes six cache reads from 16 HTTP responses', async () => {
    assert.equal(hash(await read('../content-001/page.html')), digest);
    assert.deepEqual(net, {schema:'CONTENT-004/net/1', result:hash(bytes), loopbackAttempts:17,
        visits:[...primed, ['/','cache'], ['/','cache'], ...primed, ...denied, ...primed,
                ...denied, ...primed]});
    assert.equal(log.schema, 'CONTENT-004/browser/1');
    assert.equal(log.namedDNS, 0);
    assert.equal(log.rows.length, 4);
    assert.match(log.version, /^\d+(\.\d+){3}$/);
});

test('all four outcomes match the original signed records and transfer frontiers', async () => {
    for (const [i, row] of log.rows.entries()) {
        const mode = ['data','data','ack','keep'][i];
        const raw = await read('../stream-004/evidence/a-0-data-'+mode+'/run.json');
        const {initial, revision} = JSON.parse(raw);
        const gate = new Permit(initial);
        assert.equal(row.mode, mode);
        assert.equal(gate.install(revision), mode);
        assert.equal(row.signed, hash(Buffer.from(revision, 'hex')));
        assert.equal(row.guard, i !== 0);
        assert.equal(row.finished, gate.allowed);
        assert.equal(row.sent, gate.allowed ? 40961 : 20480);
        assert.equal(row.primeRequests, 1);
        for (const n of [row.verify_us, row.transportClose_us])
            assert(Number.isSafeInteger(n) && n >= 0);
        const expected = row.guard && !gate.allowed ? [...paths, ['/',403], ['/stream',403]] : paths;
        assert.deepEqual(row.requests, expected);
    }
});

test('closing the response alone leaves an open article and two cached views', () => {
    const [row] = log.rows;
    assert.equal(row.openVisible, true);
    assert.equal(row.historyVisible, true);
    assert.equal(row.historyRequests, 0);
    assert.equal(row.revisitStatus, 200);
    assert.equal(row.revisitVisible, true);
    assert.equal(row.revisitRequests, 0);
});

test('both withdrawals destroy three protected tabs and deny new visits', () => {
    for (const row of log.rows.slice(1, 3)) {
        assert.equal(row.tabsClosed, 3);
        assert(Number.isSafeInteger(row.disposed_us) && row.disposed_us >= row.transportClose_us);
        assert.deepEqual(row.cleanVisits, [reject, reject]);
    }
    const body = 'IPvX protected start\n'.padEnd(20480, 'a')+'IPvX protected end\n'.padEnd(20481, 'b');
    assert.equal(log.rows[3].received, hash(Buffer.from(body)));
});
