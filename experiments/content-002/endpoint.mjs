// HTTP is confined to the browser's loopback interface. This is not a proxy.
import {createHash, randomBytes} from 'node:crypto';
import {createServer} from 'node:http';

export const hash = data => createHash('sha256').update(data).digest('hex');
export const digest = '19fa8e0887596976fd5aa94216171aa2a42754756fe85a5f309352ab1dad3ed8';
export const origin = 'http://one.lab.invalid/';
export const refused = 'IPvX: conflict. Incomplete document withheld.\n';
export const missing = 'IPvX: unknown name or path.\n';
export const untrusted = 'IPvX: registry proof refused. No data session.\n';

function result(status, body, request = null) {
    return {status, body: Buffer.from(body), request};
}

function respond(res, {status, body, request}) {
    res.writeHead(status, {
        'Content-Type': (status === 200 ? 'text/html' : 'text/plain') + '; charset=utf-8',
        'Content-Length': body.length,
        'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox",
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store',
        'Connection': 'close',
        ...(request ? {'X-IPvX-Request': request} : {})
    });
    res.end(body);
}

export function endpoint(key, transfer, cold = false) {
    const steps = ['first', 'interrupted', 'reopened'];
    if (cold) steps.push('untrusted');
    if (!/^[0-9a-f]{64}$/.test(key)) throw Error('expected a temporary local key');
    const history = [];
    let busy = false, fault = null;

    async function handle({method, url, headersDistinct: h}) {
        if (h['x-lab-access']?.length !== 1 || h['x-lab-access'][0] !== key)
            return result(403, 'Denied\n');
        if (method !== 'GET' || h.host?.length !== 1 || h['content-length'] ||
            h['transfer-encoding'] || h.cookie || h.authorization || h.range || h.expect)
            return result(400, 'Invalid request\n');
        const host = h.host[0];
        if (host !== 'one.lab.invalid' || url !== '/') return result(404, missing);
        if (busy || fault || history.length >= steps.length) return result(503, 'Unavailable\n');
        busy = true;
        try {
            const step = steps[history.length];
            const resource = host.slice(0, -'.invalid'.length) + url;
            const request = randomBytes(16).toString('hex');
            if (/^0+$/.test(request) || history.some(row => row.request === request))
                throw Error('invalid or reused request ID');
            const received = await transfer(step, request, resource);
            if (!Buffer.isBuffer(received)) throw Error('expected verified bytes');
            const cut = step === 'interrupted', bad = step === 'untrusted';
            if ((cut || bad) ? received.length !== 0 : hash(received) !== digest)
                throw Error('response does not match the test case');
            const answer = bad ? result(503, untrusted, request)
                : cut ? result(409, refused, request) : result(200, received, request);
            history.push({step, request, resource, status: answer.status, bytes: received.length});
            return answer;
        } catch (error) {
            fault = error;
            return result(502, 'Verification failed\n');
        } finally {
            busy = false;
        }
    }

    const server = createServer({maxHeaderSize: 16384, requestTimeout: 5000, headersTimeout: 5000},
        async (req, res) => {
            if (req.socket.remoteAddress !== '127.0.0.1') return res.destroy();
            respond(res, await handle(req));
        });
    server.on('connect', (_, socket) => socket.destroy());
    server.on('upgrade', (_, socket) => socket.destroy());
    server.on('checkContinue', (_, res) => respond(res, result(400, 'Invalid request\n')));
    return {handle, history, server, check() { if (fault) throw fault; }};
}
