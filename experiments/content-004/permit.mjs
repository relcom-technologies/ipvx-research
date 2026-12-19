// CONTENT-004 replays public STREAM-004 test records for source 1.
// The lab signing seed is public. These records grant no live access.
import {createHash, createPublicKey, verify} from 'node:crypto';

const bytes = hex => Buffer.from(hex, 'hex');
const hash = data => createHash('sha256').update(data).digest();
const domain = Buffer.from('IPvX/STREAM-004/revision\0');
const issuer = createPublicKey({
    format: 'jwk',
    key: {kty: 'OKP', crv: 'Ed25519',
        x: bytes('843214900fcfa7000de49a10a7f6e359830969cc3b45256afe6b5151032ddd5e').toString('base64url')}
});

function u64(n) {
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(BigInt(n));
    return b;
}

function checkpoint(n, parent, root) {
    const block = hash(Buffer.concat([parent, root]));
    return Buffer.concat([u64(n), block, root, u64(2_000_000_000)]);
}

function rule(from, status) {
    const id = hash('IPvX/ROUTE-003/connection/' + from + '/' + (3 - from));
    return Buffer.concat([id, u64(status), Buffer.of(status)]);
}

// Pin the full fixture, including the direction of each changed root.
// Only the two OPEN contexts vary between sessions.
const profile = hash('IPvX/ROUTE-003/profile');
const unchanged = bytes('1ab4a1ac79af450368f095077b88ef1eb7166acb8cb7d7f6069d5ff73649f642');
const dataRevoked = bytes('903d3acce3f8db155636887dde7d3c6b3ddaf1dac67e0525669d78993c671680');
const ackRevoked = bytes('15d17091a5b5031996488a331499b355112c5ca14abf36fe230b03ddad3ce65a');
const base = checkpoint(1, profile, unchanged);
const scope = Buffer.concat([Buffer.from('IXR4'), profile, base, Buffer.of(1)]);
const opening = Buffer.concat([u64(1), base, rule(1, 1), rule(2, 1)]);

function successor(root, data, ack) {
    const latest = checkpoint(2, base.subarray(8, 40), root);
    return Buffer.concat([u64(2), latest, rule(1, data), rule(2, ack)]);
}

const changes = [
    ['keep', successor(unchanged, 1, 1)],
    ['data', successor(dataRevoked, 2, 1)],
    ['ack', successor(ackRevoked, 1, 2)]
];

function read(hex) {
    if (typeof hex !== 'string' || hex.length !== 830 || /[^0-9a-f]/.test(hex))
        throw Error('expected a canonical 415-byte notice');
    const raw = bytes(hex);
    const message = Buffer.concat([domain, raw.subarray(0, 351)]);
    if (!verify(null, message, issuer, raw.subarray(351))) throw Error('invalid notice signature');
    if (!raw.subarray(0, 117).equals(scope)) throw Error('wrong notice scope');
    return {pair: raw.subarray(117, 181), projection: raw.subarray(181, 351)};
}

export class Permit {
    #pair;
    #state = 'closed';

    constructor(initialHex) {
        const {pair, projection} = read(initialHex);
        const first = pair.subarray(0, 32), second = pair.subarray(32);
        if (!first.some(Boolean) || !second.some(Boolean) || first.equals(second))
            throw Error('invalid OPEN contexts');
        if (!projection.equals(opening)) throw Error('invalid initial projection');
        this.#pair = pair;
        this.#state = 'base';
    }

    get allowed() {
        return this.#state === 'base' || this.#state === 'keep';
    }

    install(revisionHex) {
        // Close before decoding. A failed replacement consumes the one
        // transition, including a duplicate following a valid keep.
        const initial = this.#state === 'base';
        this.#state = 'closed';
        if (!initial) throw Error('notice transition already consumed');
        const {pair, projection} = read(revisionHex);
        if (!pair.equals(this.#pair)) throw Error('different OPEN contexts');
        for (const [mode, expected] of changes) {
            if (projection.equals(expected)) {
                this.#state = mode;
                return mode;
            }
        }
        throw Error('invalid successor projection');
    }
}
