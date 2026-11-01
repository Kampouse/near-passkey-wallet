import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { base58 } from '@scure/base'
import { readFileSync } from 'node:fs'

const keys = JSON.parse(readFileSync('/tmp/keys_dump.json', 'utf8'))
const secret = new Uint8Array(keys.exec_sk_hex.split(',').map(Number))

const CHAIN_ID = 'mainnet'
const wallet = keys.wallet_account_id
const enc = s => Array.from(new TextEncoder().encode(s))
const u32 = n => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return Array.from(b) }
const u128 = n => { let v = BigInt(n); const b = []; for (let i = 0; i < 16; i++) { b.push(Number(v & 0xffn)); v >>= 8n } return b }
const cat = (...a) => a.flat()

const nonce = Math.floor(Math.random() * 0xFFFFFFFF)
let created = Math.floor(Date.now() / 1000) - 30
const receiver = 'pool7.clmm5-51fe5a.testnet'

const msg = new Uint8Array(cat(
  u32(CHAIN_ID.length), enc(CHAIN_ID),
  u32(wallet.length), enc(wallet),
  u32(nonce), u32(created), u32(600),
  u32(0), u32(0), u32(1),
  u32(receiver.length), enc(receiver),
  [0], u32(1),
  [2],
  u32('get_state'.length), enc('get_state'),
  u32(2), [0x7b, 0x7d],
  u128(0), u32(0), u32(0),
))
const sig = ed25519.sign(sha256(msg), secret)

const argsJson = JSON.stringify({
  msg: { chain_id: CHAIN_ID, signer_id: wallet, nonce, created_at: new Date(created * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z'), timeout_secs: 600,
    request: { ops: [], out: { after: [], then: [{ receiver_id: receiver,
      actions: [{ action: 'function_call', receiver_id: receiver, function_name: 'get_state', args: btoa('{}'), deposit: '0', min_gas: '0', gas_weight: '0' }] }] } } },
  session_key_id: 'cloud-do',
  signature: base58.encode(sig),
})

const r = await fetch('https://near-wallet-relay.kj95hgdgnn.workers.dev/relay', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ method_name: 'w_execute_session', args_base64: btoa(argsJson), wallet_account_id: wallet }),
})
const j = await r.json()
console.log(JSON.stringify(j, null, 1).slice(0, 1500))
console.log('pub b58:', base58.encode(ed25519.getPublicKey(secret)))
