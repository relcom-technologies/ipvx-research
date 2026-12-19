// Browser harness. No route interception, content injection or DNS setup on the OS.
import {strict as assert} from 'node:assert';
import {execFile} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {digest, endpoint, hash, missing, origin, refused, untrusted} from './endpoint.mjs';

const {chromium} = createRequire(import.meta.url)('playwright');
const invoke = promisify(execFile);
const tool = fileURLToPath(new URL('dispatch.py', import.meta.url));
const [destination, image, mode] = process.argv.slice(2);
const cold = mode === '--cold';
assert(process.argv.length === (cold ? 5 : 4) && destination && /^sha256:[a-f0-9]{64}$/.test(image));
const root = resolve(destination);
const visits = [
    ['first', origin, 200],
    ['interrupted', origin, 409],
    ['reopened', origin, 200],
    ...(cold ? [['untrusted', origin, 503]] : []),
    ['name', 'http://missing.lab.invalid/', 404],
    ['path', origin + 'other', 404]
];

async function network(log) {
    // The full NetLog stays in the private run directory. Emit aggregate counts only.
    const {events, constants: {logEventTypes: types}} = JSON.parse(await readFile(log, 'utf8'));
    assert(Number.isInteger(types.DNS_TRANSACTION) && Number.isInteger(types.URL_REQUEST_START_JOB));
    const dns = new Set(Object.entries(types).filter(([k]) => k.startsWith('DNS_TRANSACTION')).map(([,v]) => v));
    const jobs = events.filter(e => e.type === types.URL_REQUEST_START_JOB && e.params?.url)
        .map(e => e.params.url).filter(u => visits.some(([,url]) => url === u));
    assert.deepEqual(jobs, visits.map(([,u]) => u));
    const lookups = events.filter(e => dns.has(e.type) && JSON.stringify(e.params ?? {}).includes('.lab.invalid'));
    assert.equal(lookups.length, 0);
    return {jobs: jobs.length, dns_transactions_for_test_names: lookups.length,
            dns_transaction_events_total: events.filter(e => dns.has(e.type)).length};
}

async function run(worker) {
    const dir = join(root, 'evidence', worker);
    const log = join(root, worker + '.private.json');
    await mkdir(dir, {recursive: true, mode: 0o700});
    const key = randomBytes(32).toString('hex');
    const bridge = endpoint(key, async (step, request, resource) => {
        console.log(worker, step, 'starting local transfer');
        const {stdout} = await invoke('python3', ['-I', '-B', tool, root, worker, image, step, request, resource,
            ...(cold ? ['--cold'] : [])],
            {encoding: 'buffer', timeout: 135000, maxBuffer: 8192});
        return stdout;
    }, cold);
    const {server, history} = bridge;
    const seen = [], outcomes = [];
    let browser, version;
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        const {port} = server.address();
        browser = await chromium.launch({
            executablePath: process.env.CHROME,
            headless: true, chromiumSandbox: true,
            args: ['--disable-background-networking', '--disable-quic', '--no-proxy-server',
                   '--disable-sync', '--disable-component-update', '--no-first-run',
                   '--host-resolver-rules=MAP *.lab.invalid 127.0.0.1:' + port + ', MAP * ~NOTFOUND',
                   '--log-net-log=' + log]
        });
        version = browser.version();
        const context = await browser.newContext({
            javaScriptEnabled: false, serviceWorkers: 'block', acceptDownloads: false,
            viewport: {width: 1200, height: 900}, extraHTTPHeaders: {'X-Lab-Access': key}
        });
        context.on('request', req => seen.push([req.method(), req.url(), req.resourceType()]));
        const page = await context.newPage();
        page.setDefaultNavigationTimeout(145000);
        for (const [step, url, status] of visits) {
            const response = step !== 'first' && url === origin
                ? await page.reload() : await page.goto(url);
            bridge.check();
            assert.equal(response.status(), status, step);
            assert.equal(response.url(), url);
            assert.equal(page.url(), url);
            assert.equal(response.fromServiceWorker(), false);
            assert.equal(response.request().redirectedFrom(), null);
            const addr = await response.serverAddr();
            assert(addr?.ipAddress === '127.0.0.1' && addr.port === port, 'expected loopback response');
            const headers = response.headers();
            assert.equal(headers['cache-control'], 'no-store');
            const type = (status === 200 ? 'text/html' : 'text/plain') + '; charset=utf-8';
            assert.equal(headers['content-type'], type);
            const request = headers['x-ipvx-request'] ?? null;
            assert.equal(request, status === 404 ? null : history.at(-1).request);
            assert.equal(history.length, Math.min(cold ? 4 : 3, outcomes.length+1));
            const raw = await response.body();
            const count = await page.locator('article').count();
            assert.equal(count, status === 200 ? 3 : 0);
            let screenshot = null;
            if (status === 200) {
                assert.equal(hash(raw), digest);
                assert.equal(await page.locator('h1').innerText(), 'Как имя находит узел');
                screenshot = hash(await page.screenshot({fullPage:true, path:join(root, worker+'-'+step+'.png')}));
            } else {
                const expected = status === 409 ? refused : status === 503 ? untrusted : missing;
                assert(raw.equals(Buffer.from(expected)));
                assert.equal(await page.locator('h1').count(), 0);
                assert.equal((await page.locator('body').innerText()).trim(), expected.trim());
            }
            outcomes.push({step, url, status, request, bytes: raw.length, sha256: hash(raw),
                           articles: count, screenshot, loopback: true, no_store: true});
            console.log(worker, step, status, count);
        }
        assert.equal(outcomes[0].screenshot, outcomes[2].screenshot);
        assert.deepEqual(seen, visits.map(([,url]) => ['GET', url, 'document']));
        await context.close();
    } finally {
        try {
            if (browser) await browser.close();
        } finally {
            server.closeAllConnections();
            server.close();
        }
    }
    const result = {worker, version, history, outcomes, netlog: await network(log)};
    await writeFile(join(dir, 'browser.json'), JSON.stringify(result, null, 2)+'\n', {flag:'wx'});
    console.log(worker, result.netlog);
}

process.umask(0o077);
await mkdir(root, {mode: 0o700});
for (const worker of ['python', 'go']) await run(worker);
