// Reproduce bunker-do near.ts buildSessionRequest EXACTLY and compare digest vs the failed tx.
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { base58 } from '@scure/base'
import { readFileSync } from 'node:fs'

const CHAIN_ID = 'mainnet'
const keys = JSON.parse(readFileSync('/tmp/keys_dump.json', 'utf8'))
const sessionSecret = new Uint8Array(keys.exec_sk_hex.split(',').map(Number))
const walletAccountId = keys.wallet_account_id

// ── verbatim from bunker-do/src/near.ts ──
const bstr = (s) => { const b = new TextEncoder().encode(s); return concat(u32(b.length), b) }
const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b }
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b }
const u128 = (n) => { const b = new Uint8Array(16); let v = BigInt(n); for (let i = 0; i < 16; i++) { b[i] = Number(v & 0xffn); v >>= 8n } return b }
const concat = (...arrs) => { const t = []; for (const a of arrs) t.push(...a); return new Uint8Array(t) }

function requestMessageBytes(msg) {
  const head = concat(
    bstr(msg.chain_id), bstr(msg.signer_id), u32(msg.nonce), u32(msg.created_at), u32(msg.timeout),
    u32(0), u32(0), u32(msg.then.length),
  )
  const thenParts = []
  for (const p of msg.then) {
    thenParts.push(bstr(p.receiver_id))
    thenParts.push(new Uint8Array([0]))
    thenParts.push(u32(p.actions.length))
    for (const a of p.actions) {
      if (a.action === 'function_call') {
        thenParts.push(new Uint8Array([2]))
        thenParts.push(bstr(a.function_name || ''))
        const args = a.args ? Uint8Array.from(atob(a.args), c => c.charCodeAt(0)) : new Uint8Array(0)
        thenParts.push(u32(args.length)); thenParts.push(args)
        thenParts.push(u128(BigInt(a.deposit || '0')))
        thenParts.push(u64(BigInt(a.min_gas || '0')))
        thenParts.push(u64(BigInt(a.gas_weight || '0')))
      }
    }
  }
  return concat(head, ...thenParts)
}

// ── the failed tx's exact values ──
const failed = JSON.parse(readFileSync('/tmp/do_args.json', 'utf8'))
const m = failed.msg
const nonce = m.nonce
const createdTs = Math.floor(new Date(m.created_at).getTime() / 1000)
const actions = m.request.out.then[0].actions.map(a => ({ ...a }))

const msg = requestMessageBytes({
  signer_id: walletAccountId, nonce, created_at: createdTs, timeout: 600,
  then: [{ receiver_id: m.request.out.then[0].receiver_id, actions }],
})
const digest = sha256(msg)
console.log('DO-builder msg hex:', Buffer.from(msg).toString('hex'))
console.log('len:', msg.length)
console.log('contract wants   : 19bce32dc5642705f5f7034d83e4c69b46737321f02d247a08ab003a3911ac3d')
console.log('match:', Buffer.from(digest).toString('hex') === '19bce32dc5642705f5f7034d83e4c69b46737321f02d247a08ab003a3911ac3d')
const innerSig = ed25519.sign(digest, sessionSecret)
console.log('sig we would make:', base58.encode(innerSig))
console.log('sig in failed tx :', failed.signature)
console.log('equal:', base58.encode(innerSig) === failed.signature)
