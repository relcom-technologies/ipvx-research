import test from 'node:test';
import {strict as assert} from 'node:assert';
import {readFile} from 'node:fs/promises';
import {endpoint, missing, refused, untrusted} from './endpoint.mjs';

const key = '32'.repeat(32);
const page = await readFile(new URL('../content-001/page.html', import.meta.url));
const request = (url = '/', headers = {}, method = 'GET') => ({
    method, url, headersDistinct: {host: ['one.lab.invalid'], 'x-lab-access': [key], ...headers}
});

test('refuse unsupported requests before starting any transfer', async () => {
    let calls = 0;
    const bridge = endpoint(key, () => { calls++; });
    for (const [req, status] of [
        [request('/', {'x-lab-access': []}), 403],
        [request('/', {'x-lab-access': ['other']}), 403],
        [request('/', {'x-lab-access': [key, key]}), 403],
        [request('/', {host: ['one.lab.invalid', 'foreign.invalid']}), 400],
        [request('/', {host: ['foreign.invalid']}), 404],
        [request('/', {host: ['one.lab.invalid:80']}), 404],
        [request('/', {host: ['one.lab.invalid.']}), 404],
        [request('/', {}, 'POST'), 400], [request('/', {}, 'CONNECT'), 400],
        ...['cookie','range','authorization','content-length','transfer-encoding','expect']
            .map(field => [request('/', {[field]: ['1']}), 400]),
        ...['/?', '/#', '//', '/x', '/%2e/', 'http://one.lab.invalid/', '/favicon.ico']
            .map(path => [request(path), 404])
    ]) {
        const reply = await bridge.handle(req);
        assert.equal(reply.status, status);
        if (status === 404) assert.equal(reply.body.toString(), missing);
        assert.equal(reply.request, null);
    }
    assert.equal(calls, 0);
});

test('serve verified bytes only, bind a fresh ID and close after three', async () => {
    const bridge = endpoint(key, (step, id, resource) => {
        assert.match(id, /^[0-9a-f]{32}$/);
        assert.equal(resource, 'one.lab/');
        return step === 'interrupted' ? Buffer.alloc(0) : page;
    });
    for (const status of [200, 409, 200, 503]) {
        const reply = await bridge.handle(request());
        assert.equal(reply.status, status);
        if (status === 409) assert.equal(reply.body.toString(), refused);
        if (status === 200) assert.deepEqual(reply.body, page);
    }
    bridge.check();
    assert.equal(new Set(bridge.history.map(row => row.request)).size, 3);
});

test('a verification error never exposes an old or partial page', async () => {
    for (const wrong of [page, page.subarray(0,128), undefined]) {
        const bridge = endpoint(key, step => step === 'first' ? page : wrong);
        assert.equal((await bridge.handle(request())).status, 200);
        const result = await bridge.handle(request());
        assert.equal(result.status, 502);
        assert.equal(result.body.toString(), 'Verification failed\n');
        assert.equal((await bridge.handle(request())).status, 503);
        assert.throws(() => bridge.check());
    }
});

test('refuse overlapping navigations', async () => {
    let done;
    const bridge = endpoint(key, () => new Promise(resolve => { done = resolve; }));
    const first = bridge.handle(request());
    assert.equal((await bridge.handle(request())).status, 503);
    done(page);
    assert.equal((await first).status, 200);
    assert.equal(bridge.history.length, 1);
});

test('cold rejection has its own response and releases no transfer bytes', async () => {
    for (const extra of [true, false]) {
        const bridge = endpoint(key, step => {
            if (step === 'interrupted' || (step === 'untrusted' && !extra)) return Buffer.alloc(0);
            return page;
        }, true);
        for (const code of [200, 409, 200])
            assert.equal((await bridge.handle(request())).status, code);
        const result = await bridge.handle(request());
        if (extra) {
            assert.equal(result.status, 502);
            assert.throws(() => bridge.check());
        } else {
            assert.equal(result.status, 503);
            assert.equal(result.body.toString(), untrusted);
            assert.equal(bridge.history.at(-1).bytes, 0);
            bridge.check();
        }
    }
});
