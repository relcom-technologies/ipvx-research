// CONTENT-004. Synthetic, isolated browser exercise. No user profile or OS proxy.
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {createRequire} from 'node:module';
import {join, resolve} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {hash, digest, origin} from '../content-002/endpoint.mjs';
import {Permit} from './permit.mjs';

const {chromium} = createRequire(import.meta.url)('playwright');
const root = resolve(process.argv[2] || '.');
assert.equal(process.argv.length, 3);
const article = await readFile(new URL('../content-001/page.html', import.meta.url));
assert.equal(hash(article), digest);
const first = 'IPvX protected start\n'.padEnd(20480, 'a');
const tail = 'IPvX protected end\n'.padEnd(20481, 'b');
const denial = 'Access withdrawn.\n';
const now = () => Number(process.hrtime.bigint() / 1000n);

async function waitForPrefix(tab) {
    const until = now() + 10_000_000;
    while (now() < until) {
        const bytes = await tab.locator('pre').textContent({timeout: 3000});
        if (bytes === first) return;
        assert(first.startsWith(bytes));
        await delay(20);
    }
    throw Error('browser did not display the paused document prefix');
}

async function visibleArticle(tab) {
    return (await tab.locator('body').textContent()).includes('CONTENT-001 · IPvX');
}

async function trial(browser, server, guard, mode) {
    const fixture = new URL('../stream-004/evidence/a-0-data-' + mode + '/run.json', import.meta.url);
    const {initial, revision} = JSON.parse(await readFile(fixture, 'utf8'));
    const gate = new Permit(initial);
    assert(gate.allowed);
    const token = randomBytes(32).toString('hex');
    const requests = [];
    let pending, ended, sent = 0, closed = 0;
    function handler(req, res) {
        const headers = req.headersDistinct;
        if (req.method !== 'GET' || headers.host?.length !== 1 || headers.host[0] !== 'one.lab.invalid' ||
            headers['x-lab-access']?.length !== 1 || headers['x-lab-access'][0] !== token ||
            headers.cookie || headers.authorization || headers.range || headers['transfer-encoding'] ||
            headers['content-length'] || !['/', '/away', '/stream'].includes(req.url)) {
            res.writeHead(400, {'Cache-Control': 'no-store'}).end();
            requests.push(['unexpected', 400]);
            return;
        }
        const ok = gate.allowed;
        const status = ok ? 200 : 403;
        const streaming = ok && req.url === '/stream';
        const cached = ok && req.url === '/';
        const body = !ok ? denial : cached ? article : 'Separate document.\n';
        requests.push([req.url, status]);
        res.writeHead(status, {
            'Content-Type': (cached ? 'text/html' : 'text/plain') + '; charset=utf-8',
            'Content-Length': streaming ? first.length+tail.length : Buffer.byteLength(body),
            'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox",
            'Cache-Control': cached ? 'private, max-age=3600' : 'no-store',
            'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Connection': 'close'
        });
        if (!streaming) {
            res.end(body);
            return;
        }
        assert(!pending);
        pending = res;
        ended = new Promise(resolve => res.once('close', () => {
            closed = now();
            resolve(res.writableFinished);
        }));
        pending.write(first);
        sent += first.length;
    }
    server.on('request', handler);
    async function context() {
        return browser.newContext({javaScriptEnabled: false, serviceWorkers: 'block',
            acceptDownloads: false, extraHTTPHeaders: {'X-Lab-Access': token}});
    }
    let scope = await context();
    const counts = () => requests.filter(([p]) => p === '/').length;
    try {
        const open = await scope.newPage();
        const history = await scope.newPage();
        const load = await scope.newPage();
        for (const tab of [open, history]) {
            assert.equal((await tab.goto(origin)).status(), 200);
            assert(await visibleArticle(tab));
        }
        const primeRequests = counts();
        assert.equal((await history.goto(origin+'away')).status(), 200);
        assert.equal((await load.goto(origin+'stream', {waitUntil:'commit'})).status(), 200);
        await waitForPrefix(load);
        assert(pending && !pending.writableFinished && !pending.destroyed);
        const start = now();
        const installed = gate.install(revision);
        const applied = now();
        const row = {mode:installed, guard, primeRequests, signed:hash(Buffer.from(revision, 'hex')),
                     verify_us:applied-start};
        if (!gate.allowed) {
            pending.destroy();
            if (guard) {
                await scope.close();
                row.disposed_us = now()-applied;
                assert([open, history, load].every(p => p.isClosed()));
                row.tabsClosed = 3;
                scope = await context();
            }
        } else {
            pending.end(tail);
            sent += tail.length;
        }
        const finished = await ended;
        assert.equal(finished, gate.allowed);
        assert.equal(sent, gate.allowed ? 40961 : 20480);
        assert.equal(installed, mode);
        Object.assign(row, {sent, finished, transportClose_us:closed-applied});
        assert(closed >= applied);
        if (gate.allowed) {
            await load.waitForLoadState('load');
            const value = await load.locator('pre').textContent();
            assert.equal(value, first+tail);
            assert(await visibleArticle(open));
            row.received = hash(Buffer.from(value));
        } else if (guard) {
            row.cleanVisits = [];
            for (const path of ['', 'stream']) {
                const tab = await scope.newPage();
                const response = await tab.goto(origin+path);
                assert.equal(response.status(), 403);
                assert.equal(await tab.locator('pre').textContent(), denial);
                assert(!await visibleArticle(tab));
                row.cleanVisits.push([response.status(), hash(await response.body())]);
            }
        } else {
            row.openVisible = await visibleArticle(open);
            const beforeBack = counts();
            await history.goBack();
            row.historyVisible = await visibleArticle(history);
            row.historyRequests = counts()-beforeBack;
            const another = await scope.newPage();
            const beforeNew = counts();
            const response = await another.goto(origin);
            row.revisitStatus = response.status();
            row.revisitVisible = await visibleArticle(another);
            row.revisitRequests = counts()-beforeNew;
        }
        assert(!requests.some(([p]) => p === 'unexpected'));
        return {...row, requests};
    } finally {
        pending?.destroy();
        await scope.close();
        server.off('request', handler);
    }
}

await mkdir(root, {mode:0o700});
const server = createServer();
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const log = join(root, 'private-network.json');
let browser;
const rows = [];
try {
    browser = await chromium.launch({
        executablePath: process.env.CHROME,
        headless: true, chromiumSandbox: true,
        args: ['--disable-background-networking', '--disable-quic', '--no-proxy-server',
               '--disable-sync', '--disable-component-update', '--no-first-run',
               '--host-resolver-rules=MAP *.lab.invalid 127.0.0.1:' + server.address().port + ', MAP * ~NOTFOUND',
               '--log-net-log=' + log]
    });
    const version = browser.version();
    for (const [guard, mode] of [[false, 'data'], [true, 'data'], [true, 'ack'], [true, 'keep']]) {
        const row = await trial(browser, server, guard, mode);
        rows.push(row);
        console.log(JSON.stringify(row));
    }
    await browser.close();
    browser = undefined;
    const {events, constants: {logEventTypes: types}} = JSON.parse(await readFile(log, 'utf8'));
    assert(Number.isInteger(types.DNS_TRANSACTION));
    const dns = new Set(Object.entries(types).filter(([k]) => k.startsWith('DNS_TRANSACTION')).map(([,v]) => v));
    const namedDNS = events.filter(e => dns.has(e.type) && JSON.stringify(e.params ?? {}).includes('.lab.invalid'));
    assert.equal(namedDNS.length, 0);
    const result = {schema:'CONTENT-004/browser/1', version, namedDNS:namedDNS.length, rows};
    await writeFile(join(root, 'result.json'), JSON.stringify(result, null, 2)+'\n', {flag:'wx'});
} finally {
    await browser?.close();
    server.closeAllConnections();
    server.close();
}
