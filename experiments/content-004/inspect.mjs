// Reduce a PRIVATE NetLog to a fixed vocabulary. No raw parameters leave this process.
import {strict as assert} from 'node:assert';
import {readFile} from 'node:fs/promises';
import {hash, origin} from '../content-002/endpoint.mjs';

assert.equal(process.argv.length, 4, 'expected private-network.json and result.json');
const {events, constants: {logEventTypes: ids}} = JSON.parse(await readFile(process.argv[2], 'utf8'));
const result = await readFile(process.argv[3]);
const log = JSON.parse(result);
assert.equal(log.schema, 'CONTENT-004/browser/1');
for (const k of ['DNS_TRANSACTION', 'TCP_CONNECT_ATTEMPT', 'URL_REQUEST_START_JOB',
                 'HTTP_CACHE_READ_DATA', 'HTTP_TRANSACTION_READ_RESPONSE_HEADERS'])
    assert(Number.isInteger(ids[k]));
const dns = new Set(Object.entries(ids).filter(([k]) => k.startsWith('DNS_TRANSACTION')).map(([,v]) => v));
const jobs = new Map();
let tcp = 0;
for (const {type, phase, params, source} of events) {
    if (dns.has(type)) assert(!JSON.stringify(params ?? {}).includes('.lab.invalid'));
    if (type === ids.TCP_CONNECT_ATTEMPT && phase === 1) {
        assert(/^127\.0\.0\.1:[0-9]+$/.test(params.address), 'nonlocal connection attempt');
        tcp++;
    }
    if (type === ids.URL_REQUEST_START_JOB && params?.url?.startsWith(origin)) {
        const path = params.url.slice(origin.length-1);
        assert(['/', '/away', '/stream'].includes(path) && !jobs.has(source.id));
        jobs.set(source.id, {path, cache:false, network:false});
    }
    const job = jobs.get(source.id);
    if (!job) continue;
    if (type === ids.HTTP_CACHE_READ_DATA && phase === 1) job.cache = true;
    if (type === ids.HTTP_TRANSACTION_READ_RESPONSE_HEADERS) job.network = true;
}
const visits = [...jobs.values()];
assert(visits.every(j => j.cache !== j.network), 'ambiguous browser job');
assert.deepEqual(visits.filter(j => j.network).map(j => j.path),
    log.rows.flatMap(row => row.requests.map(([path]) => path)));
const out = {schema:'CONTENT-004/net/1', result:hash(result), loopbackAttempts:tcp,
    visits:visits.map(j => [j.path, j.cache ? 'cache' : 'network'])};
console.log(JSON.stringify(out, null, 2));
