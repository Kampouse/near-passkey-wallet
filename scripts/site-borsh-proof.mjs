// Prove the site's borsh matches the deployed wasm's traced preimage.
// Extracts borshRequestMessageWithSessionActions into a .ts file with local
// stubs, then runs it under node --experimental-strip-types.
import fs from 'node:fs'
import { execFileSync } from 'node:child_process'
import { sha256 } from '@noble/hashes/sha2.js'

const src = fs.readFileSync('src/lib/borsh.ts', 'utf8')
const start = src.indexOf('export function borshRequestMessageWithSessionActions')
const end = src.indexOf('export function', start + 10)
const body = src.slice(start, end)
const stub = `
const enc = new TextEncoder()
function borshU32(n: number): Uint8Array { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b }
function borshU64(n: bigint | number): Uint8Array { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b }
function borshU128(n: bigint | number): Uint8Array { const lo = BigInt(n) & ((1n << 64n) - 1n), hi = BigInt(n) >> 64n; const b = new Uint8Array(16); new DataView(b.buffer).setBigUint64(0, lo, true); new DataView(b.buffer).setBigUint64(8, BigInt(hi), true); return b }
function borshString(s: string): Uint8Array { const e = enc.encode(s); return new Uint8Array([...borshU32(e.length), ...e]) }
function concat(...a: any[]): Uint8Array { let l = 0; for (const x of a) l += x.length; const o = new Uint8Array(l); let p = 0; for (const x of a) { o.set(x, p); p += x.length } return o }
${body.replace('export function', 'function')}
const bytes = borshRequestMessageWithSessionActions({
  chain_id: 'mainnet',
  signer_id: 'g3rg3gl3k4gl34lg4l3.testnet',
  nonce: 123456789,
  created_at: 1793498809,
  timeout: 600,
  then: [{ receiver_id: 'pool7.clmm5-51fe5a.testnet', actions: [{ action: 'transfer', deposit: '0' }] }],
})
const { createHash } = require('node:crypto')
console.log('site-borsh:', Buffer.from(bytes).toString('hex'))
console.log('sha256:', createHash('sha256').update(bytes).digest('hex'))
`
fs.writeFileSync('/tmp/site_borsh_extract.ts', stub)
const out = execFileSync(process.execPath, ['--experimental-strip-types', '/tmp/site_borsh_extract.ts'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
const lines = out.trim().split('\n')
const hex = lines[0].split(': ')[1]
const digest = lines[1].split(': ')[1]
const expected = '070000006d61696e6e65741b0000006733726733676c336b34676c33346c67346c332e746573746e657415cd5b07b99ee66a580200000000000000000000010000001a000000706f6f6c372e636c6d6d352d3531666535612e746573746e657400010000000300000000000000000000000000000000'
console.log('site borsh    :', hex)
console.log('contract trace:', expected)
console.log('BYTE-MATCH:', hex === expected)
console.log('sha256(borsh):', digest)
