#!/usr/bin/env node
/**
 * agent-near-tx.mjs — thin CLI over bunker-client.mjs (direct HTTP only).
 *
 * Usage: node scripts/agent-near-tx.mjs <bunker-npub|hex> '<actions-json>'
 * Env:   AGENT_KEY=ephemeral for a throwaway identity (allowlist denial test).
 */
import { BunkerClient, loadOrCreateAgentKey } from './bunker-client.mjs'
import { getPublicKey } from 'nostr-tools/pure'

const [bunkerId, actionsJson] = process.argv.slice(2)
if (!bunkerId || !actionsJson) {
  console.error('usage: agent-near-tx.mjs <bunker-npub|hex-pubkey> <actions-json>')
  process.exit(2)
}
const actions = JSON.parse(actionsJson)

const keyPath = new URL('../.agent-key.json', import.meta.url).pathname
const sk = loadOrCreateAgentKey(keyPath, { ephemeral: process.env.AGENT_KEY === 'ephemeral' })
console.log(`agent pubkey: ${getPublicKey(sk)}`)

const client = new BunkerClient({
  bunkerUrl: process.env.BUNKER_URL ?? 'https://bunker-do.kj95hgdgnn.workers.dev',
  agentSk: sk,
  bunkerPub: bunkerId,
})

const out = await client.request('sign_near_tx', [JSON.stringify({ actions })], {
  onQueued: (reqId, pendId) => console.log(`request ${reqId} queued (${pendId}) — waiting for your tap…`),
})

if (out.ok && out.status === 'executed') {
  console.log(`EXECUTED${out.result ? `: ${out.result}` : ''}`)
  if (out.tx_hash) {
    console.log(`tx hash: ${out.tx_hash}`)
    console.log(`explorer: https://testnet.near.rocks/tx/${out.tx_hash}`)
  }
  process.exit(0)
}
if (out.status === 'failed') {
  console.log(`APPROVED but ACTION FAILED — ${out.error}`)
  if (out.tx_hash) console.log(`tx record (did NOT succeed): https://testnet.near.rocks/tx/${out.tx_hash}`)
  process.exit(3)
}
console.error(`${out.status.toUpperCase()}: ${out.error}`)
process.exit(out.status === 'timeout' ? 4 : 3)
