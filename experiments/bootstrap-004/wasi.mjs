// Use only the verifier compiled from this checkout and public lab inputs.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { WASI } from 'node:wasi'

const [binary, directory, n, mode] = process.argv.slice(2)
if (process.argv.length !== 6 || !/^[1-4]$/.test(n) ||
    !['match', 'slot', 'early', 'late', 'no-clock'].includes(mode)) {
  throw new Error('usage: wasi.mjs VERIFIER.wasm TEST_DIRECTORY SLOT MODE')
}
const slot = mode === 'slot' ? String(Number(n) % 4 + 1) : n
const now = mode === 'early' ? '2000000059' : mode === 'late' ? '2000000181' : '2000000060'
const args = ['provision', 'rotate', '/test/local.bin', '/test/policy.bin',
  '/test/old-' + n + '.bin', '/test/next-' + n + '.bin', '/test/certificate.bin', slot, now]
if (mode !== 'no-clock') args.push('--trusted-test-clock')
const wasi = new WASI({ version: 'preview1', args, env: {}, preopens: { '/test': resolve(directory) } })
const module = await WebAssembly.compile(readFileSync(binary))
const instance = await WebAssembly.instantiate(module, wasi.getImportObject())
process.exitCode = wasi.start(instance)
