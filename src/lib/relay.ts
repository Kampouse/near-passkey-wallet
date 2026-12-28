import { RELAY_URL, WALLET_CONTRACT, CHAIN_ID, MPC_CONTRACT } from './constants.js';
import type { WalletOp } from './types.js';
import { generateSecureNonce } from './utils.js';

// ─── Relay Submission ───────────────────────────────────

/**
 * Submit a signed request to the wallet contract via the CF Worker relay.
 * The relay builds a NEAR tx and submits it to RPC.
 *
 * @param argsJson - JSON-encoded args for w_execute_signed: { msg, proof }
 * @returns {{ tx_hash: string, status: string }}
 */
export async function submitViaRelay(
  argsJson: string,
  walletAccountId: string,
  method: string = 'w_execute_signed',
): Promise<{ tx_hash: string; status: string }> {
  const argsBase64 = btoa(argsJson);
  // SUBMIT VIA OUR OWN BUNKER DO (PRF pocket), not the third-party relay
  // worker. The DO only pays gas for signed requests from registered
  // listener keys, so this stays authenticated end-to-end.
  const { getOrCreateSessionKeypair } = await import('../nostr/session.js');
  const { schnorr } = await import('@noble/curves/secp256k1.js');
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const kp = await getOrCreateSessionKeypair();
  // The submit auth must come from a ROSTERED listener key. This tab's
  // session key is local-only until synced — unrostered submits 403 here and
  // every value action silently dies after the passkey prompt. Sync once per
  // keypair (the passkey gate already ran by the time we reach this code).
  // The sync flag name must NOT embed the raw secret (CWE-312, scan
  // hsf_6ce28cbf): it used to be `session_key_synced:<secret bytes>` — the
  // private key sat in localStorage as plaintext key material forever, never
  // cleaned up. Hash it instead, and sweep legacy plaintext-flag entries.
  for (let i = localStorage.length - 1; i >= 0; i--) {
    const k = localStorage.key(i);
    if (k && k.startsWith('session_key_synced:') && k.includes(',')) {
      localStorage.removeItem(k);
      console.warn('[relay] removed legacy plaintext sync flag (secret was in flag name)');
    }
  }
  const secretDigest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(Array.from(kp.secretKey).join(',')));
  const syncFlag = `session_key_synced:${Array.from(new Uint8Array(secretDigest)).slice(0, 16).map((b) => b.toString(16).padStart(2, '0')).join('')}`;
  if (!localStorage.getItem(syncFlag)) {
    try {
      const { uiLog } = await import('../lib/uilog');
      uiLog("submit: registering this tab's session key as a listener…");
      const syncRes = await fetch('https://bunker-do.kj95hgdgnn.workers.dev/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ secret: Array.from(kp.secretKey).join(','), wallet_account_id: walletAccountId }),
      });
      if (syncRes.ok) {
        localStorage.setItem(syncFlag, '1');
      } else {
        uiLog(`⚠ session key sync failed (${syncRes.status}): ${(await syncRes.text()).slice(0, 80)}`);
      }
    } catch (e: any) {
      const { uiLog } = await import('../lib/uilog');
      uiLog(`⚠ session key sync threw: ${String(e?.message ?? e).slice(0, 80)}`);
    }
  }
  const argsBytes = new TextEncoder().encode(argsJson);
  const hashBits = await crypto.subtle.digest('SHA-256', argsBytes);
  const argsHash = Array.from(new Uint8Array(hashBits)).map(b => b.toString(16).padStart(2, '0')).join('');
  const sig = schnorr.sign(sha256(new TextEncoder().encode(`submit:${argsHash}`)), kp.secretKey);
  // kp.pubkey (nostr-tools getPublicKey) is ALREADY A HEX STRING. Re-hexing it
  // char-by-char made a doubled-nibble ghost the DO always denied — the third
  // site of this bug class. Hex stays hex.
  const toHex = (x: unknown): string =>
    typeof x === 'string' ? x : Array.from(x as Uint8Array).map(b => (b as number).toString(16).padStart(2, '0')).join('');
  const res = await fetch('https://bunker-do.kj95hgdgnn.workers.dev/submit-session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ args_base64: argsBase64, pub_hex: toHex(kp.pubkey), sig_hex: toHex(sig), method }),
  });
  const j: any = await res.json();
  if (!res.ok || !j.ok) throw new Error(j?.error || `submit failed: ${res.status}`);
  return { tx_hash: j.tx_hash, status: 'SuccessValue' };
}

/**
 * Build the full PromiseDAG JSON for w_execute_signed with MPC sign.
 * SECURITY FIX: Uses generateSecureNonce() instead of Math.random().
 */
export function buildExecuteSignedArgs(params: {
  accountId: string;
  signArgsB64: string;
  path: string;
  created_at_ts: number;
}): { msg: Record<string, unknown> } {
  const { accountId, signArgsB64, created_at_ts } = params;
  const nonce = generateSecureNonce();
  const created_at = new Date(created_at_ts * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return {
    msg: {
      chain_id: CHAIN_ID,
      signer_id: accountId,
      nonce,
      created_at,
      timeout_secs: 600,
      request: {
        ops: [],
        out: {
          after: [],
          then: [{
            receiver_id: MPC_CONTRACT,
            actions: [{
              action: 'function_call',
              function_name: 'sign',
              args: signArgsB64,
              deposit: '1',
              min_gas: '200000000000000',
              gas_weight: '0',
            }],
          }],
        },
      },
    },
    // proof will be added by the caller (after passkey signing)
  };
}

/**
 * Build the JSON args for w_execute_signed with a CreateSession, RevokeSession, RevokeAllSessions, SetBackupKey, or RemoveBackupKey op.
 * This goes through the passkey auth flow (same as handleSend/handleTestSign).
 * SECURITY FIX: Uses generateSecureNonce() instead of Math.random().
 */
export function buildSessionOpArgs(params: {
  accountId: string;
  ops: WalletOp[];
  created_at_ts: number;
}): { msg: Record<string, unknown> } {
  const { accountId, ops, created_at_ts } = params;
  const nonce = generateSecureNonce();
  const created_at = new Date(created_at_ts * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return {
    msg: {
      chain_id: CHAIN_ID,
      signer_id: accountId,
      nonce,
      created_at,
      timeout_secs: 600,
      request: {
        ops: ops.map(op => {
          if (op.type === 'CreateSession') {
            return { op: 'create_session', session_key_id: op.session_key_id, public_key: op.public_key, ttl_secs: op.ttl_secs };
          }
          if (op.type === 'RevokeAllSessions') {
            return { op: 'revoke_all_sessions' };
          }
          if (op.type === 'SetBackupKey') {
            return { op: 'set_backup_key', public_key: op.public_key };
          }
          if (op.type === 'RemoveBackupKey') {
            return { op: 'remove_backup_key' };
          }
          return { op: 'revoke_session', session_key_id: op.session_key_id };
        }),
        out: { after: [], then: [] },
      },
    },
  };
}
