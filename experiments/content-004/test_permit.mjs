import test from 'node:test';
import {strict as assert} from 'node:assert';
import {createHash, createPrivateKey, sign} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {Permit} from './permit.mjs';

const records = {};
for (const mode of ['keep', 'data', 'ack']) {
    const file = new URL('../stream-004/evidence/a-0-data-' + mode + '/run.json', import.meta.url);
    const {initial, revision} = JSON.parse(await readFile(file, 'utf8'));
    records[mode] = {initial, revision};
}
const {initial, revision} = records.keep;

// Re-sign changes with the published synthetic issuer seed so the tests
// reach the field checks even for records with a valid Ed25519 signature.
const seed = createHash('sha256').update('IPvX/STREAM-004/issuer').digest();
const issuer = createPrivateKey({
    format: 'der', type: 'pkcs8',
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed])
});

function signed(record, change, domain = 'IPvX/STREAM-004/revision\0') {
    const body = Buffer.from(record, 'hex').subarray(0, 351);
    change(body);
    const signature = sign(null, Buffer.concat([Buffer.from(domain), body]), issuer);
    return Buffer.concat([body, signature]).toString('hex');
}

function reject(permit, bad, reason) {
    assert.throws(() => permit.install(bad), reason);
    assert.equal(permit.allowed, false);
    for (const replay of [initial, revision]) {
        assert.throws(() => permit.install(replay), /consumed/);
        assert.equal(permit.allowed, false);
    }
}

test('replay the three signed outcomes from STREAM-004', () => {
    for (const [mode, record] of Object.entries(records)) {
        const permit = new Permit(record.initial);
        assert.equal(permit.allowed, true);
        assert.equal(permit.install(record.revision), mode);
        assert.equal(permit.allowed, mode === 'keep');
        reject(permit, record.revision, /consumed/);
        assert.throws(() => new Permit(record.revision), /initial/);
    }
});

test('reject malformed or noncanonical text and broken signatures', () => {
    for (const bad of [null, 1, {}, Buffer.from(initial, 'hex'), '', initial.slice(2),
        revision + '00', initial.toUpperCase(), revision.slice(0, -1) + '\n', 'gg' + initial.slice(2)]) {
        assert.throws(() => new Permit(bad), /canonical/);
        reject(new Permit(initial), bad, /canonical/);
    }
    const broken = hex => hex.slice(0, -2) + (hex.endsWith('00') ? 'ff' : '00');
    assert.throws(() => new Permit(broken(initial)), /signature/);
    reject(new Permit(initial), broken(revision), /signature/);
    reject(new Permit(initial), signed(revision, () => {}, 'IPvX/STREAM-004/revision'), /signature/);
});

test('pin source, profile, opening checkpoint and two distinct nonzero contexts', () => {
    for (const i of [0, 4, 43, 44, 76, 115, 116]) {
        const flip = body => { body[i] ^= 1; };
        assert.throws(() => new Permit(signed(initial, flip)), /scope/);
        reject(new Permit(initial), signed(revision, flip), /scope/);
    }
    for (const change of [b => b.fill(0, 117, 149), b => b.fill(0, 149, 181),
        b => b.copy(b, 149, 117, 149)]) {
        assert.throws(() => new Permit(signed(initial, change)), /contexts/);
    }
    for (const other of [records.data, records.ack])
        reject(new Permit(initial), other.revision, /contexts/);
    for (const i of [117, 149])
        reject(new Permit(initial), signed(revision, b => { b[i] ^= 1; }), /contexts/);
});

test('validate both checkpoints and every directional rule field after signature verification', () => {
    for (const i of [181, 188, 196, 197, 229, 268, 269, 308, 309, 310, 349, 350]) {
        const flip = body => { body[i] ^= 1; };
        assert.throws(() => new Permit(signed(initial, flip)), /projection/);
        reject(new Permit(initial), signed(revision, flip), /projection/);
    }
    // A valid changed checkpoint for the wrong direction must also fail.
    const wrong = signed(records.data.revision, b =>
        Buffer.from(records.ack.revision, 'hex').copy(b, 189, 189, 269));
    reject(new Permit(records.data.initial), wrong, /projection/);
});

test('old, conflicting or duplicate decisions permanently close this session', () => {
    reject(new Permit(initial), initial, /projection/);
    const revoke = signed(records.data.revision, b => Buffer.from(initial, 'hex').copy(b, 117, 117, 181));
    for (const [first, second] of [[revision, initial], [revision, revoke], [revoke, revision]]) {
        const permit = new Permit(initial);
        assert.equal(permit.install(first), first === revoke ? 'data' : 'keep');
        reject(permit, second, /consumed/);
    }
});
