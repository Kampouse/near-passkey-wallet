#!/usr/bin/env node
// Export the bunker's derived signing keys (PRF-derived exec + gas keys) to a
// local file via the DO's encrypted Nostr channel. Run once; then use
// local-near-tx.mjs to sign/submit without the DO or browser.
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import WebSocket from 'ws'
import * as nip19 from 'nostr-tools/nip19'
import * as nip44 from 'nostr-tools/nip44'
import { generateSecretKey, getPublicKey, finalizeEvent } from 'nostr-tools/pure'

const RELAYS = ['wss://relay.primal.net', 'wss://nos.lol']
const BUNKER_DO = 'https://bunker-do.kj95hgdgnn.workers.dev'

// persistent agent identity (same as agent-near-tx.mjs)
const KEY_FILE = path.join(import.meta.dirname, '.agent-key.json')
let skBytes
if (process.env.AGENT_KEY !== 'ephemeral' && fs.existsSync(KEY_FILE)) {
  skBytes = new Uint8Array(JSON.parse(fs.readFileSync(KEY_FILE)))
} else {
  skBytes = generateSecretKey()
  if (process.env.AGENT_KEY !== 'ephemeral') { fs.mkdirSync(path.dirname(KEY_FILE), { recursive: true }); fs.writeFileSync(KEY_FILE, JSON.stringify([...skBytes])) }
}
const pub = getPublicKey(skBytes)
const npub = nip19.npubEncode(pub)

const BUNKER_NPUB = process.argv[2]
if (!BUNKER_NPUB) { console.error('usage: node export-bunker-keys.mjs <bunker-npub>'); process.exit(1) }
const bunkerHex = nip19.decode(BUNKER_NPUB).data

const OUT = process.env.OUT_FILE || path.join(import.meta.dirname, 'bunker-keys.json')

// ── allowlist gate: the bunker denies unknown agents; make sure we're on it
const allow = await fetch(`${BUNKER_DO}/status`).then(r => r.json()).catch(() => ({}))
console.log('[i] bunker restrictAgents:', allow.restrictAgents ?? '(unknown)')

// NIP-44 conversation key via nostr-tools (same pattern as agent-near-tx.mjs)
const convoKey = nip44.getConversationKey(skBytes, bunkerHex)
void convoKey

const params = JSON.stringify({
  id: 'exp_' + Date.now(),
  method: 'get_signing_keys',
  params: [],
})
const content = nip44.encrypt(params, convoKey)
const event = finalizeEvent({ kind: 24133, created_at: Math.floor(Date.now() / 1000), tags: [['p', bunkerHex]], content }, skBytes)

const pending = new Map()
const results = { responses: [] }

function handle(evt) {
  // Only the bunker we asked is a valid sender (scan hsf_5c4941f0: NIP-44
  // decrypts fine for ANY peer's conversation key, so "it decrypted" is not
  // sender auth — pin the bunker pubkey or a stranger can feed us keys).
  if (evt.pubkey !== bunkerHex) return
  let dec
  try { dec = nip44.decrypt(skBytes, evt.pubkey, evt.content) } catch { return }
  let msg
  try { msg = JSON.parse(dec) } catch { return }
  results.responses.push({ from: evt.pubkey.slice(0, 12), msg })
  if (msg.id === 'exp_' + Date.now() || (msg.id || '').startsWith('exp_')) {
    try {
      const inner = typeof msg.result === 'string' ? JSON.parse(msg.result) : msg.result
      if (inner && inner.exec_sk_hex) {
        fs.writeFileSync(OUT, JSON.stringify({ ...inner, bunker_npub: BUNKER_NPUB, exported_at: new Date().toISOString() }, null, 2))
        fs.chmodSync(OUT, 0o600)
        console.log('✅ keys saved to', OUT)
        console.log('   exec_sk:', !!inner.exec_sk_hex, '| gas_sk:', !!inner.gas_sk_hex, '| wallet:', inner.wallet_account_id)
        console.log('   gas pocket:', inner.gas_address)
        process.exit(0)
      }
      console.log('⚠ response missing keys:', JSON.stringify(inner).slice(0, 200))
    } catch (err) { console.log('decode err', String(err).slice(0, 120)) }
  }
}

const sockets = []
for (const url of RELAYS) {
  const ws = new WebSocket(url)
  ws.on('open', () => {
    ws.send(JSON.stringify(['EVENT', event]))
    const sub = crypto.randomBytes(6).toString('hex')
    ws.send(JSON.stringify(['REQ', sub, { kinds: [24133], '#p': [pub], since: Math.floor(Date.now() / 1000) - 5 }]))
  })
  ws.on('message', (data) => {
    try {
      const arr = JSON.parse(data.toString())
      if (arr[0] === 'EVENT' && arr[2]) handle(arr[2])
    } catch { /* ignore */ }
  })
  ws.on('error', () => {})
  sockets.push(ws)
}

setTimeout(() => {
  console.log('⏰ no keys response in 45s — is the bunker synced with the latest deploy?')
  console.log('   responses seen:', results.responses.length)
  process.exit(2)
}, 45_000)
