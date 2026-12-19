import { generateKeyPairSync, createPrivateKey, createPublicKey } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { Registry, bytes, check, fields, hex, lines, parse, ports, same, write } from './common.mjs';
import { Router } from './router.mjs';

const algorithms = ['ed25519', 'x25519'];
const record = 'boot.json';
const publicHex = key => hex(Buffer.from(createPublicKey(key).export({ format: 'jwk' }).x, 'base64url'));

function restore() {
  const fd = openSync(record, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd);
    check(stat.isFile() && stat.nlink === 1 && (stat.mode & 0o777) === 0o600 && stat.size <= 1024);
    const saved = parse(readFileSync(fd));
    fields(saved, 'keys checkpoint');
    check(Array.isArray(saved.keys) && saved.keys.length === 2);
    const keys = saved.keys.map((data, i) => {
      const key = createPrivateKey({ key: bytes(data, data.length / 2), type: 'pkcs8', format: 'der' });
      check(key.asymmetricKeyType === algorithms[i] && encode(key) === data, 'wrong key type');
      return key;
    });
    return { keys, checkpoint: bytes(saved.checkpoint, 80) };
  } finally {
    closeSync(fd);
  }
}
function encode(key) {
  return hex(key.export({ type: 'pkcs8', format: 'der' }));
}
function persist(keys, checkpoint) {
  const fd = openSync(record, 'wx', 0o600);
  try {
    writeFileSync(fd, JSON.stringify({ keys: keys.map(encode), checkpoint: hex(checkpoint) }));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

async function serve() {
  process.umask(0o077);
  const [dir, number, phase, modulePath] = process.argv.slice(2);
  check(process.argv.length === 5 || (process.argv.length === 6 && modulePath));
  const id = Number(number), recovering = phase === 'resume';
  check(ports.has(id) && (recovering || phase === 'initial'));
  const { keys, checkpoint } = recovering ? restore() :
    { keys: algorithms.map(type => generateKeyPairSync(type).privateKey) };
  const pub = keys.map(publicHex);
  await write(process.stdout, pub);
  let router;
  for await (const request of lines(process.stdin)) {
    let event = request;
    if (!router) {
      fields(request, 'event roster checkpoint');
      event = request.event;
      check(event.op === 'boot' && same(pub, request.roster[id - 1]));
      const reg = new Registry(dir, request.roster);
      check(hex(reg.checkpoint) === request.checkpoint, 'checkpoint mismatch');
      if (recovering) check(checkpoint.equals(reg.checkpoint), 'storage mismatch');
      else persist(keys, reg.checkpoint);
      if (modulePath) {
        const { ActiveRouter } = await import('./active_router.mjs');
        router = new ActiveRouter(reg, id, keys[0], recovering, event.us, request.roster, modulePath);
      } else {
        router = new Router(reg, id, keys[0], recovering, event.us);
      }
    } else {
      check(event.op !== 'boot' && event.op !== 'halt');
    }
    fields(event, 'op node peer us frame');
    const reply = router.event(event);
    await write(process.stdout, { reply, idle: router.idle });
  }
  check(router?.ready && router.idle, 'unclean shutdown');
}

serve().catch(() => { process.exitCode = 1; process.stdin.destroy(); });
