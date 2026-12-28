#!/usr/bin/env node
/**
 * bunker-client.mjs — reusable client for the bunker DO. Any agent, any app.
 *
 *   import { BunkerClient, loadOrCreateAgentKey } from './bunker-client.mjs'
 *   const client = new BunkerClient({
 *     bunkerUrl: 'https://bunker-do.kj95hgdgnn.workers.dev',
 *     agentSk,          // Uint8Array(32) — your agent's nostr secret
 *     bunkerPub,        // hex (or npub) of the listener you're targeting
 *   })
 *   const out = await client.request('sign_near_tx', [JSON.stringify({ actions })])
 *   // out: { ok, status: 'executed'|'failed'|'denied'|'timeout', tx_hash?, success_value?, error? }
 *
 * Transport: direct HTTPS to the DO only — /agent POST, /agent-status poll.
 * No relays, no sockets. Exit codes mirror honesty: 0 executed, 3 failed/denied, 4 timeout.
 */
import { finalizeEvent, generateSecretKey, getPublicKey } from 'nostr-tools/pure'
import * as nip19 from 'nostr-tools/nip19'
import * as nip44 from 'nostr-tools/nip44'
import { readFileSync, writeFileSync, existsSync } from 'fs'

export const KIND_BUNKER = 24133

export function decodeBunkerPub(id) {
  if (!id) throw new Error('missing bunker npub/hex')
  return id.startsWith('npub1') ? nip19.decode(id).data : id
}

/** Persistent agent identity file so bunkers can allowlist you once. */
export function loadOrCreateAgentKey(path, { ephemeral = false } = {}) {
  if (!ephemeral && existsSync(path)) {
    const { sk } = JSON.parse(readFileSync(path, 'utf8'))
    return new Uint8Array(sk)
  }
  const sk = generateSecretKey()
  if (!ephemeral) writeFileSync(path, JSON.stringify({ sk: Array.from(sk), pub: getPublicKey(sk) }), { mode: 0o600 })
  return sk
}

export class BunkerClient {
  constructor({ bunkerUrl, agentSk, bunkerPub, pollMs = 3000, timeoutMs = 10 * 60 * 1000 }) {
    if (!bunkerUrl || !agentSk || !bunkerPub) throw new Error('bunkerUrl, agentSk, bunkerPub required')
    this.bunkerUrl = bunkerUrl.replace(/\/$/, '')
    this.sk = agentSk
    this.myPub = getPublicKey(agentSk)
    this.bunkerPub = decodeBunkerPub(bunkerPub)
    this.pollMs = pollMs
    this.timeoutMs = timeoutMs
  }

  /** Fire one NIP-46 request over direct HTTP. Resolves with an honest result object. */
  async request(method, params, { onQueued } = {}) {
    const reqId = `agt_${Date.now()}`
    const request = JSON.stringify({ id: reqId, method, params })
    const convoKey = nip44.getConversationKey(this.sk, this.bunkerPub)
    const event = finalizeEvent(
      { kind: KIND_BUNKER, created_at: Math.floor(Date.now() / 1000), tags: [['p', this.bunkerPub]], content: nip44.encrypt(request, convoKey) },
      this.sk,
    )
    const r = await fetch(`${this.bunkerUrl}/agent`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event }),
    })
    if (!r.ok) throw new Error(`/agent: ${r.status} ${await r.text()}`)
    const answer = await r.json()

    if (answer.status === 'done' && answer.response_event) {
      return this.#interpret(reqId, answer.response_event, convoKey)
    }
    if (answer.status === 'queued' && answer.pend_id) {
      onQueued?.(reqId, answer.pend_id)
      return this.#poll(reqId, answer.pend_id)
    }
    throw new Error(`unexpected /agent answer: ${JSON.stringify(answer).slice(0, 200)}`)
  }

  #interpret(reqId, responseEvent, convoKey) {
    const plain = nip44.decrypt(responseEvent.content, convoKey)
    const parsed = JSON.parse(plain)
    const id = Array.isArray(parsed) ? parsed[1] : parsed.id
    if (id !== reqId) throw new Error(`response id mismatch (${id} ≠ ${reqId})`)
    const result = Array.isArray(parsed) ? parsed[2] : parsed.result
    const error = Array.isArray(parsed) ? null : parsed.error
    if (error) return { ok: false, status: 'denied', error }
    let tx_hash
    try { tx_hash = JSON.parse(result)?.tx_hash } catch { /* non-tx result */ }
    return { ok: true, status: 'executed', result, tx_hash }
  }

  async #poll(reqId, pendId) {
    const deadline = Date.now() + this.timeoutMs
    while (Date.now() < deadline) {
      await new Promise(res => setTimeout(res, this.pollMs))
      const st = await (await fetch(`${this.bunkerUrl}/agent-status?pend=${pendId}`)).json()
      if (st.status === 'pending') continue
      if (st.status === 'approved') {
        if (!st.tx_hash) return { ok: false, status: 'failed', error: st.error ?? 'approved but execution returned no tx' }
        const sv = (st.success_value ?? '').trim()
        if (sv && !/^ok$/i.test(sv)) return { ok: false, status: 'failed', tx_hash: st.tx_hash, success_value: sv, error: `contract said: ${sv}` }
        return { ok: true, status: 'executed', tx_hash: st.tx_hash, success_value: sv }
      }
      return { ok: false, status: 'denied', error: st.error ?? st.status }
    }
    return { ok: false, status: 'timeout', error: `no human decision in ${Math.round(this.timeoutMs / 60000)} min` }
  }
}
