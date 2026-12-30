/**
 * NEP-667 external-call client for the ecc wallet contract.
 *
 * Ports the proven Python client (~/dev/passkey-wallet/client.py, wallet v3 commit fd44217).
 * Every layout here is byte-verified against golden vectors captured from the Python client —
 * see scripts/test-nep667.mjs, which also runs live testnet dry-runs.
 *
 * Wire (verified against near-kit 2.15 wire.py):
 *   signed request : u8 version=1, u8 role(0=owner,1=agent), str chain, str contract,
 *                    u64 nonce, u64 expiry_height, str receiver, vec actions
 *   action         : tag u8 — 0 transfer(u128), 1 function_call(str,vec,u128,u64),
 *                    2 delete_account(str), 3 add_credential(vec), 4 remove_credential(vec)
 *   payload        : vec(signed) || vec(auth_data) || vec(client_data) || sig[64] || agent_sig[64]
 *   external call  : u8 0xFF, u8 0x00, str contract_id, vec(payload), Option<state_init>
 *   state init     : u8 0x52, u32 1, u8 1, u8 0, 32B code hash, u32 count,
 *                    entries (u32 klen, key, u32 vlen, value — ascending key order),
 *                    u32 access_keys=0, u128 deposit=0
 *   wallet id      : "0u" + crockford_b32(sha3_256(state_init_bytes))  (NEP-655)
 *
 * Submission is RPC send_tx with external_call_base64 — unsigned, no nonce.
 * NEVER auto-retry a timed-out external call: replaying one can execute it twice.
 */
import { sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import nacl from 'tweetnacl';
import bs58 from 'bs58';

export const NETWORK: 'testnet' | 'mainnet' = 'testnet';
export const RPC_URL = 'https://rpc.testnet.fastnear.com';
/** Account suffix for the legacy naming flow — bare names exist on mainnet too,
 *  so this is the registrar default, not a rule the wallet id itself follows. */
export const ACCOUNT_SUFFIX =
  (NETWORK as string) === 'mainnet' ? 'near' : 'testnet';
export const EXPLORER_URL = `https://explorer.${NETWORK}.near.org`;
/** Global contract hash — wallet v8 (adds __external_call, NEP-667 protocol 89).
 *  v7 = 0bee6ea6… (owner/session lanes only; those wallets still spend via the pocket). */
export const WALLET_CODE_HASH = 'a8f21f324047ecf9618eb75eeac290b7e3842b72051eb0724955a5eec5baaa59';
export const REQUEST_VERSION = 1;

// Agent policy limits — MUST match the enrollment built at wallet creation
// (buildEnrollmentEntries uses the same constants).
export const AGENT_DEPOSIT_CAP = 10_000_000_000_000_000n; // 0.01 NEAR
export const AGENT_GAS_CAP = 30_000_000_000_000n;         // 30 Tgas
export const AGENT_ALLOWLIST = ['pool3.clmm5-51fe5a.testnet'];

export const Role = { Owner: 0, Agent: 1 } as const;
export type Role = (typeof Role)[keyof typeof Role];

export type Action =
  | { kind: 'transfer'; deposit: bigint }
  | { kind: 'function_call'; receiver: string; method: string; args: Uint8Array; deposit: bigint; gas: bigint }
  | { kind: 'delete_account'; receiver: string; beneficiary: string }
  | { kind: 'add_credential'; receiver: string; sec1: Uint8Array }
  | { kind: 'remove_credential'; receiver: string; sec1: Uint8Array };

export interface Request {
  role: Role;
  chainId: string;
  contractId: string;
  nonce: bigint;
  expiryHeight: bigint;
  receiverId: string;
  actions: Action[];
}

export interface PasskeyAssertion {
  authenticatorData: Uint8Array;
  clientDataJSON: string;
  signature: Uint8Array;
}

// --- borsh primitives ---------------------------------------------------------

class Buf {
  readonly bytes: number[] = [];
  u8(v: number) { this.bytes.push(v & 0xff); }
  u32(v: number) { for (let i = 0; i < 4; i++) this.bytes.push((v >>> (8 * i)) & 0xff); }
  u64(v: bigint) { for (let i = 0; i < 8; i++) this.bytes.push(Number((v >> BigInt(8 * i)) & 0xffn)); }
  u128(v: bigint) { for (let i = 0; i < 16; i++) this.bytes.push(Number((v >> BigInt(8 * i)) & 0xffn)); }
  vec(b: Uint8Array) { this.u32(b.length); this.bytes.push(...b); }
  str(s: string) { this.vec(new TextEncoder().encode(s)); }
}

export function encodeRequest(req: Request): Uint8Array {
  const b = new Buf();
  b.u8(REQUEST_VERSION);
  b.u8(req.role);
  b.str(req.chainId);
  b.str(req.contractId);
  b.u64(req.nonce);
  b.u64(req.expiryHeight);
  b.str(req.receiverId);
  b.u32(req.actions.length);
  for (const a of req.actions) {
    switch (a.kind) {
      case 'transfer':
        b.u8(0); b.u128(a.deposit);
        break;
      case 'function_call':
        b.u8(1); b.str(a.method); b.vec(a.args); b.u128(a.deposit); b.u64(a.gas);
        break;
      case 'delete_account':
        b.u8(2); b.str(a.beneficiary);
        break;
      case 'add_credential':
        b.u8(3); b.vec(a.sec1);
        break;
      case 'remove_credential':
        b.u8(4); b.vec(a.sec1);
        break;
    }
  }
  return new Uint8Array(b.bytes);
}

export function encodePayload(
  signed: Uint8Array,
  opts: { authData?: Uint8Array; clientDataJSON?: string; sig?: Uint8Array; agentSig?: Uint8Array } = {},
): Uint8Array {
  const { authData = new Uint8Array(0), clientDataJSON = '', sig = new Uint8Array(64), agentSig = new Uint8Array(64) } = opts;
  if (sig.length !== 64) throw new Error(`owner signature must be 64 bytes, got ${sig.length}`);
  if (agentSig.length !== 64) throw new Error(`agent signature must be 64 bytes, got ${agentSig.length}`);
  const b = new Buf();
  b.vec(signed);
  b.vec(authData);
  b.vec(new TextEncoder().encode(clientDataJSON));
  b.bytes.push(...sig, ...agentSig);
  return new Uint8Array(b.bytes);
}

export function encodeExternalCall(contractId: string, payload: Uint8Array, stateInit?: Uint8Array): Uint8Array {
  const b = new Buf();
  b.u8(0xff); b.u8(0x00);
  b.str(contractId);
  b.vec(payload);
  if (stateInit) { b.u8(1); b.vec(stateInit); } else { b.u8(0); }
  return new Uint8Array(b.bytes);
}

// --- state init + wallet id ---------------------------------------------------

function cmpBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/**
 * NEP-655 state-init wire bytes — the input to both sha3_256 wallet-id derivation and the
 * external call's Option<state_init> field. Byte-identical to near-kit's
 * `universal_state_init(...).state_init`. Entries must use ascending keys.
 */
export function encodeStateInit(codeHash: Uint8Array, entries: Array<[Uint8Array, Uint8Array]>): Uint8Array {
  if (codeHash.length !== 32) throw new Error('code hash must be 32 bytes');
  const sorted = [...entries].sort((a, b) => cmpBytes(a[0], b[0]));
  const b = new Buf();
  b.u8(0); // version
  b.u8(1); b.u8(0); // Option<GlobalContractId::CodeHash>
  b.bytes.push(...codeHash);
  b.u32(sorted.length);
  for (const [k, v] of sorted) { b.u32(k.length); b.bytes.push(...k); b.u32(v.length); b.bytes.push(...v); }
  b.u32(0); // access_keys
  return new Uint8Array(b.bytes);
}

const CROCKFORD = '0123456789abcdefghjkmnpqrstvwxyz';

/** 256-bit digest → 52 crockford-b32 chars (51×5 + 1: last symbol keeps the top bit). */
function crockfordB32(digest: Uint8Array): string {
  const out: string[] = [];
  let acc = 0n, nbits = 0;
  for (const byte of digest) {
    acc = (acc << 8n) | BigInt(byte);
    nbits += 8;
    while (nbits >= 5) { out.push(CROCKFORD[Number((acc >> BigInt(nbits - 5)) & 0x1fn)]); nbits -= 5; }
  }
  if (nbits > 0) out.push(CROCKFORD[Number((acc << BigInt(5 - nbits)) & 0x1fn)]);
  return out.join('');
}

/** NEP-655 wallet id: "0u" + 52 crockford-b32 chars of sha3_256(state-init bytes). */
export function deriveUniversalAccountId(stateInit: Uint8Array): string {
  return '0u' + crockfordB32(sha3_256(stateInit));
}

/**
 * RawId-derived wallet id: "0v" + 32 crockford-b32 chars of the FIRST 20 BYTES
 * of sha3_256(rawId || rpId), plus the creator namespace suffix.
 *
 * Wallets are SUBACCOUNTS of the creator contract on
 * w.gkfund6.gork-agent.testnet — NEAR's registrar rule forbids anyone but
 * `testnet` from minting top-level *.testnet names (CreateAccountNotAllowed,
 * proven on-chain), and the 64-char account-id cap forces the truncated
 * 160-bit hash: 34 + 1 + 28 = 63 ≤ 64. Must match the worker's
 * deriveRawWalletId byte-for-byte (it re-derives and rejects mismatches).
 * Unlike the NEP-655 state-init derivation, this is recomputable at login from
 * the WebAuthn assertion ALONE — the credential rawId rides every assertion —
 * so login needs no storage, no userHandle encoding, and no typed-id prompt,
 * on any device the synced passkey reaches. The account id is just a name;
 * the on-chain enrollment stays the authority (the contract verifies every
 * owner request against the enrolled pubkey). The distinct `0v` prefix keeps
 * legacy `0u` ids from ever parsing as rawId wallets.
 */
/** Creator-contract namespace: wallets live at <derived>.w.gkfund6.gork-agent.testnet. */
export const WALLET_NS = '.w.gkfund6.gork-agent.testnet';

export function deriveWalletIdFromRawId(rawId: Uint8Array, rpId: string): string {
  const rp = new TextEncoder().encode(rpId);
  const input = new Uint8Array(rawId.length + rp.length);
  input.set(rawId, 0);
  input.set(rp, rawId.length);
  return '0v' + crockfordB32(sha3_256(input).slice(0, 20)) + WALLET_NS;
}

export function sha256Bytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const all = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { all.set(p, off); off += p.length; }
  return sha256(all);
}

/** WebAuthn request challenge: sha256 of the signed request bytes (the contract's rule). */
export function requestChallenge(signed: Uint8Array): Uint8Array {
  return sha256Bytes(signed);
}

/**
 * Compressed SEC1 P-256 key from WebAuthn's `response.getPublicKey()` (SPKI DER, 91 bytes
 * for P-256). The contract stores exactly these 33 bytes.
 */
export function compressSec1(spki: Uint8Array): Uint8Array {
  if (spki.length === 91 && spki[spki.length - 65] === 0x04) {
    const p = spki.subarray(spki.length - 65);
    const out = new Uint8Array(33);
    out[0] = p[64] & 1 ? 0x03 : 0x02;
    out.set(p.subarray(1, 33), 1);
    return out;
  }
  // Some platforms return the raw uncompressed point (0x04 || X || Y).
  if (spki.length === 65 && spki[0] === 0x04) {
    const out = new Uint8Array(33);
    out[0] = spki[64] & 1 ? 0x03 : 0x02;
    out.set(spki.subarray(1, 33), 1);
    return out;
  }
  throw new Error(`unsupported public key encoding (${spki.length} bytes, not P-256 SPKI/SEC1)`);
}

// --- enrollment ----------------------------------------------------------------

export interface Enrollment {
  ownerSec1: Uint8Array;
  rpId: string;
  origin: string;
  agentPublicKey: Uint8Array; // 32B ed25519
  agentDepositCap: bigint;
  agentGasCap: bigint;
  allowlist: string[];
}

export function buildEnrollmentEntries(e: Enrollment): Array<[Uint8Array, Uint8Array]> {
  const enc = new TextEncoder();
  const entries: Array<[Uint8Array, Uint8Array]> = [
    [enc.encode('pk'), e.ownerSec1],
    [enc.encode('rp'), sha256Bytes(enc.encode(e.rpId))],
    [enc.encode('origin'), enc.encode(e.origin)],
    [enc.encode('agent_pk'), e.agentPublicKey],
    [enc.encode('agent_cap_deposit'), ((): Uint8Array => { const b = new Buf(); b.u128(e.agentDepositCap); return new Uint8Array(b.bytes); })()],
    [enc.encode('agent_cap_gas'), ((): Uint8Array => { const b = new Buf(); b.u64(e.agentGasCap); return new Uint8Array(b.bytes); })()],
  ];
  for (const r of e.allowlist) entries.push([enc.encode('allow:' + r), new Uint8Array([0x31])]);
  return entries;
}

// --- base64 (browser-safe: btoa/atob, no node Buffer) ---------------------------

export function toBase64(u8: Uint8Array): string {
  let s = '';
  for (const byte of u8) s += String.fromCharCode(byte);
  return btoa(s);
}

export function fromBase64(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

// --- RPC -----------------------------------------------------------------------

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** fastnear rate-limits bursts; retry 429s like the Python client's robust(),
 *  then fall back to drpc (read endpoints + send_tx) before giving up. */
const RPC_HOSTS = [RPC_URL, 'https://near-testnet.drpc.org'];
async function rpc<T = Record<string, unknown>>(method: string, params: unknown): Promise<T> {
  let lastErr = '';
  for (let attempt = 0; attempt < RPC_HOSTS.length * 3; attempt++) {
    const host = RPC_HOSTS[attempt % RPC_HOSTS.length];
    const res = await fetch(host, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'nep667', method, params }),
    });
    const json = await res.json();
    if (json.error) {
      const msg = JSON.stringify(json.error);
      const rateLimited = /rate limit|429/i.test(msg);
      lastErr = stringifyError(json.error);
      if (rateLimited && attempt < RPC_HOSTS.length * 3 - 1) { await sleep(8000 + (attempt % RPC_HOSTS.length) * 6000); continue; }
      throw new RpcRefusal(lastErr);
    }
    return json.result as T;
  }
  throw new RpcRefusal(lastErr || 'all RPC hosts rate-limited');
}

function stringifyError(e: unknown): string {
  const text = typeof e === 'string' ? e : JSON.stringify(e);
  const idx = text.lastIndexOf('panicked: ');
  if (idx >= 0) {
    let s = text.slice(idx + 10);
    const cut = s.search(/["\\]/);
    if (cut >= 0) s = s.slice(0, cut);
    return 'REFUSED: ' + s;
  }
  return text;
}

export class RpcRefusal extends Error {}

/** Submits an unsigned external call. No retries: replaying one could execute it twice. */
export function sendExternalCall(contractId: string, payload: Uint8Array, stateInit?: Uint8Array): Promise<Record<string, unknown>> {
  const wire = encodeExternalCall(contractId, payload, stateInit);
  return rpc('send_tx', {
    external_call_base64: toBase64(wire),
    wait_until: 'EXECUTED_OPTIMISTIC',
  });
}

/** The contract executed the call and refused it (policy panic) — provably no side
 *  effects, so a rerun through another lane cannot double-spend. Decidable. */
export class TxRefused extends Error {}

/** Pull the tx hash out of a send_tx result; throw on tx or receipt failure. */
export function assertExecuted(outcome: Record<string, unknown>): string {
  const status = (outcome as any)?.transaction_outcome?.outcome?.status ?? (outcome as any)?.status;
  if (status && typeof status === 'object' && ('Failure' in status || 'Unknown' in status)) {
    if ('Failure' in (status as any)) {
      throw new TxRefused(`refused: ${JSON.stringify((status as any).Failure).slice(0, 300)}`);
    }
    throw new Error(`tx unknown: ${JSON.stringify(status).slice(0, 300)}`);
  }
  for (const ro of ((outcome as any)?.receipts_outcome ?? []) as any[]) {
    const o = ro?.outcome ?? {};
    // A receipt Failure does NOT prove "no side effects": the transaction
    // itself succeeded (its nonce is committed) and a sibling receipt in the
    // action DAG may already have executed. Undecidable — a plain error, and
    // the agent lane rethrows rather than handing off to the owner rung.
    if (o?.status?.Failure) throw new Error(`tx failed (receipt): ${JSON.stringify(o.status.Failure).slice(0, 300)}`);
  }
  return (outcome as any)?.transaction_outcome?.transaction?.hash ?? '';
}

/** View-call of __external_call: runs the checks with no effects. Refusals carry the panic text. */
export async function dryrun(contractId: string, payload: Uint8Array): Promise<string> {
  try {
    await rpc('query', {
      request_type: 'call_function',
      account_id: contractId,
      method_name: '__external_call',
      args_base64: toBase64(payload),
      finality: 'final',
    });
    return 'OK';
  } catch (e) {
    if (e instanceof RpcRefusal) return e.message;
    throw e;
  }
}

export async function viewJson(walletId: string, method: string, argsBase64 = toBase64(new TextEncoder().encode('{}'))): Promise<string> {
  const res = await rpc<{ result: { result: number[] } }>('query', {
    request_type: 'call_function',
    account_id: walletId,
    method_name: method,
    args_base64: argsBase64,
    finality: 'final',
  });
  return new TextDecoder().decode(new Uint8Array(res.result.result));
}

/** The wallet's nonce as JSON (decimal string, or null before the floor). */
export function storedNonce(walletId: string): Promise<string | null> {
  return viewJson(walletId, 'get_nonce').then((v) => (v.trim() === 'null' || v === '' ? null : JSON.parse(v)));
}

export async function blockHeight(): Promise<bigint> {
  const res = await rpc<{ header: { height: number } }>('block', { finality: 'final' });
  return BigInt(res.header.height);
}

/** Nonce above the stored floor and above this height — the same rule as the Python client. */
export async function nextNonce(walletId: string): Promise<bigint> {
  const stored = await storedNonce(walletId);
  const height = await blockHeight();
  const floor = (height + 1n) * 1_000_000n + 1n;
  return stored ? (BigInt(stored) + 1n > floor ? BigInt(stored) + 1n : floor) : floor;
}

/** The request height a nonce encodes, plus the 200-block validity window.
 *  Single home for the expiry invariant — REVIEW.md rule, WSTG-BUSL. */
export function expiryHeight(nonce: bigint): bigint {
  return nonce / 1_000_000n + 200n;
}

// --- lanes -----------------------------------------------------------------------

/** Agent lane: ed25519 signature by the session key, then the policy checks the rest. */
export function agentPayload(req: Request, agentSecretKey: Uint8Array): { signed: Uint8Array; payload: Uint8Array } {
  const signed = encodeRequest(req);
  const sig = nacl.sign.detached(signed, agentSecretKey);
  return { signed, payload: encodePayload(signed, { agentSig: sig }) };
}

/**
 * Owner lane: assemble the payload from a WebAuthn assertion. The challenge passed to
 * navigator.credentials.get must be requestChallenge(signed).
 */
export function ownerPayload(
  req: Request,
  assertion: PasskeyAssertion,
): { signed: Uint8Array; payload: Uint8Array } {
  const signed = encodeRequest(req);
  const payload = encodePayload(signed, {
    authData: assertion.authenticatorData,
    clientDataJSON: assertion.clientDataJSON,
    sig: assertion.signature,
  });
  return { signed, payload };
}

/** base58 ed25519 secret key ("ed25519:…") → raw 32-byte seed for tweetnacl. */
export function parseEd25519Secret(key: string): Uint8Array {
  const raw = key.startsWith('ed25519:') ? key.slice(8) : key;
  return bs58.decode(raw);
}

/** Agent lane variant for the browser: sign with a NON-EXTRACTABLE WebCrypto Ed25519 key. */
export async function agentPayloadWebCrypto(
  req: Request,
  privateKey: CryptoKey,
): Promise<{ signed: Uint8Array; payload: Uint8Array }> {
  const signed = encodeRequest(req);
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, signed as BufferSource));
  return { signed, payload: encodePayload(signed, { agentSig: sig }) };
}

export async function accountExists(walletId: string): Promise<boolean> {
  try {
    await rpc('query', { request_type: 'view_account', account_id: walletId, finality: 'final' });
    return true;
  } catch {
    return false;
  }
}

export async function accountBalance(walletId: string): Promise<bigint> {
  const res = await rpc<{ amount: string }>('query', {
    request_type: 'view_account', account_id: walletId, finality: 'final',
  });
  return BigInt(res.amount);
}

// ─── provisioning (relay-assisted; the funder key lives in the worker) ──────────

export const PROVISION_URL = 'https://bunker-do.kj95hgdgnn.workers.dev/provision';

/**
 * Ask the provisioning worker to create + install + fund the wallet. The worker
 * re-derives the wallet id from rawId||rpId, so a wrong id can only waste gas,
 * never misdirect. Throws with the worker's error text on refusal.
 */
export interface ProvisionArgs {
  rawId: Uint8Array;
  rpId: string;
  /** 33-byte compressed SEC1 of the passkey P-256 public key */
  ownerSec1: Uint8Array;
  /** WALLET_CODE_HASH — global contract reference */
  codeHash: string;
  /** User-chosen name: worker mints <name>.testnet via the registrar
   *  contract (faucet-free). Omitted → derived 0v-subaccount fallback. */
  name?: string;
  fundingYocto?: string;
}

export async function provisionWallet(
  walletId: string,
  args: ProvisionArgs,
): Promise<{ create_tx: string | null; init_tx: string | null; delete_fak_tx: string | null; fund_tx: string }> {
  const res = await fetch(PROVISION_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_id: walletId,
      name: args.name,
      raw_id_b64: toBase64(args.rawId),
      rp_id: args.rpId,
      owner_sec1_b64: toBase64(args.ownerSec1),
      code_hash: args.codeHash,
      // funding_yocto omitted → worker default (0.15 N; covers new-account
      // storage + w_init gas prepay, refundable burn only). The old 2 N
      // helper-era default tripped the pocket affordability gate.
      funding_yocto: args.fundingYocto,
    }),
  });
  const json = await res.json();
  if (!res.ok || !json.ok) throw new Error(`provision failed: ${json?.error ?? res.status}`);
  return { create_tx: json.create_tx, init_tx: json.init_tx, delete_fak_tx: json.delete_fak_tx, fund_tx: json.fund_tx };
}

export { bs58 };

// ─── npw-lisp (v7) contract ABI — global contract 0bee6ea6… ──────────────────

/**
 * The intent string the lisp contract re-digests for an owner spend:
 * `npw-lisp-v2:<n>:<to>:<amt>`. The WebAuthn challenge MUST be
 * sha256(utf8(intent)) — the contract `str=`-compares the decoded `chal`
 * arg against its own sha256 of the same intent, binding the assertion to
 * exactly this transfer before its p256 check.
 */
export function lispSpendIntent(nonce: bigint, to: string, amtYocto: string): string {
  return `npw-lisp-v2:${nonce}:${to}:${amtYocto}`;
}

/** WebAuthn challenge bytes for a lisp intent: sha256(utf8(intent)). */
export function lispChallenge(intent: string): Uint8Array {
  return sha256Bytes(new TextEncoder().encode(intent));
}

/**
 * WebAuthn signatures are ASN.1 DER (SEQUENCE{r,s}); the lisp contract
 * hex-decodes a RAW 64-byte r‖s. Convert, left-padding each to 32 bytes.
 */
export function derSignatureToRaw(sig: Uint8Array): Uint8Array {
  if (sig.length === 64) return sig;
  if (sig[0] !== 0x30) throw new Error(`bad DER signature (lead 0x${sig[0]?.toString(16)})`);
  let i = 2;
  if (sig[i] !== 0x02) throw new Error('bad DER r marker');
  const rlen = sig[i + 1]; i += 2;
  let r = sig.subarray(i, i + rlen); i += rlen;
  if (sig[i] !== 0x02) throw new Error('bad DER s marker');
  const slen = sig[i + 1]; i += 2;
  let s = sig.subarray(i, i + slen);
  if (r.length > 32 && r[0] === 0) r = r.subarray(1);
  if (s.length > 32 && s[0] === 0) s = s.subarray(1);
  if (r.length > 32 || s.length > 32) throw new Error(`DER components too long (r=${r.length}, s=${s.length})`);
  const out = new Uint8Array(64);
  out.set(r, 32 - r.length);
  out.set(s, 64 - s.length);
  return out;
}

/** Unpadded base64url — the contract's base64url-decode rejects padding. */
export function toBase64Url(u8: Uint8Array): string {
  return toBase64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function toHex(u8: Uint8Array): string {
  return Array.from(u8).map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * The wallet's stored nonce as a bigint — 0 before the first spend. The
 * contract requires exactly stored+1 (its replay guard), so spend callers
 * add one AFTER reading this.
 */
export function lispNonce(walletId: string): Promise<bigint> {
  return viewJson(walletId, 'w_nonce').then((v) => {
    const t = v.trim();
    return t === '' || t === 'null' ? 0n : BigInt(JSON.parse(t));
  });
}

export interface LispSpendAssertion {
  authenticatorData: Uint8Array;
  clientDataJSON: string;
  signature: Uint8Array;
}

/**
 * Args for w_execute_signed_wa. The assertion must have been produced with
 * challenge = lispChallenge(lispSpendIntent(nonce, to, amt)) — the contract
 * verifies the composite digest sha256(authData ‖ sha256(clientDataJSON))
 * against the raw r‖s owner signature, and independently re-derives the
 * intent from nonce/to/amt to check the `chal` arg.
 */
export function lispSpendArgs(
  walletId: string,
  nonce: bigint,
  to: string,
  amtYocto: string,
  assertion: LispSpendAssertion,
): Record<string, string> {
  const chal = lispChallenge(lispSpendIntent(nonce, to, amtYocto));
  return {
    nonce: nonce.toString(),
    to,
    amt: amtYocto,
    auth: toBase64Url(assertion.authenticatorData),
    cj: assertion.clientDataJSON,
    chal: toBase64Url(chal),
    sig: toHex(derSignatureToRaw(assertion.signature)),
    // The gas pocket reads this to route the function call at the wallet.
    wallet_id: walletId,
  };
}

// ─── npw-lisp e-lane (NEP-667 `__external_call`, protocol 89) ─────────────────

/**
 * External-call intent: the account-bound variant of the owner-lane intent.
 * The wallet contract re-digests `npw-lisp-e:<n>:<to>:<amt>:<self>` — binding
 * the wallet's own account id, so a payload captured for one wallet cannot be
 * replayed against another (the v2 owner lane does not bind it).
 */
export function lispExternalIntent(nonce: bigint, to: string, amtYocto: string, walletId: string): string {
  return `npw-lisp-e:${nonce}:${to}:${amtYocto}:${walletId}`;
}

/** Args for the lisp wallet's __external_call — same assertion packaging as the owner lane. */
export function lispExternalSpendArgs(
  walletId: string,
  nonce: bigint,
  to: string,
  amtYocto: string,
  assertion: LispSpendAssertion,
): Record<string, string> {
  const chal = lispChallenge(lispExternalIntent(nonce, to, amtYocto, walletId));
  return {
    nonce: nonce.toString(),
    to,
    amt: amtYocto,
    auth: toBase64Url(assertion.authenticatorData),
    cj: assertion.clientDataJSON,
    chal: toBase64Url(chal),
    sig: toHex(derSignatureToRaw(assertion.signature)),
  };
}

/**
 * Submit a lisp-wallet spend as a NEP-667 external call — straight to an RPC
 * node, no gas pocket. The protocol refuses (and charges NOTHING) when the
 * contract panics on invalid input; the wallet pays gas only for spends it
 * accepted. NEVER retried: a timed-out call may still execute — replaying
 * could double-spend.
 */
export async function submitLispExternalSpend(
  walletId: string,
  args: Record<string, string>,
): Promise<string> {
  const payload = new TextEncoder().encode(JSON.stringify(args));
  const outcome = await sendExternalCall(walletId, payload);
  return assertExecuted(outcome);
}

// ─── NEP-655 universal wallet (server-free creation) ──────────────────────────

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function toBase58(u8: Uint8Array): string {
  let n = 0n;
  for (const b of u8) n = (n << 8n) | BigInt(b);
  let s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  let i = 0;
  for (; i < u8.length && u8[i] === 0; i++) s = '1' + s;
  return s;
}

/**
 * Canonical state-init profile for a LISP wallet: v8 global code ref plus the
 * two storage entries w_init's fresh path writes (`w:pk`, `w:pk33`). Every
 * other key the contract touches (`w:nonce`, `sp:total`, session keys) is read
 * through empty/zero defaults, so a wallet initialized from this state behaves
 * exactly like a provisioned one — but nobody had to exist to mint it.
 */
export function lispUniversalProfile(ownerPk33: Uint8Array): { stateInit: Uint8Array; accountId: string } {
  const t = new TextEncoder();
  const pkStr = 'p256:' + toBase58(ownerPk33);
  const codeHash = fromHexStr(WALLET_CODE_HASH);
  const stateInit = encodeStateInit(codeHash, [
    [t.encode('w:pk'), t.encode(pkStr)],
    [t.encode('w:pk33'), t.encode(toHex(ownerPk33))],
  ]);
  return { stateInit, accountId: deriveUniversalAccountId(stateInit) };
}

/** hex string → bytes (the code hash lives as a hex string in constants). */
function fromHexStr(hexStr: string): Uint8Array {
  return new Uint8Array((hexStr.match(/../g) ?? []).map((h) => parseInt(h, 16)));
}

/** Result of probing how a wallet account stands on-chain. */
export type WalletInstall =
  | { kind: 'initialized' }   // contract installed — spend normally
  | { kind: 'uninitialized' } // account exists (or not yet) — first send carries stateInit
  | { kind: 'unknown' };      // RPC rate-limited — decide nothing, ask again later

/** Does the wallet still need its state-init install on first send? A codeless
 *  account answers call_function with MethodNotFound/AccountHasNoContract;
 *  rate limits throw RpcRefusal and must NOT be read as "uninitialized". */
export async function walletInstallState(walletId: string): Promise<WalletInstall> {
  try {
    await viewJson(walletId, 'w_nonce');
    return { kind: 'initialized' };
  } catch (e) {
    if (e instanceof RpcRefusal) {
      const m = /no contract|MethodNotFound|has no contract|ContractNotFound|method not found/i.test(String(e.message));
      if (m) return { kind: 'uninitialized' };
      return { kind: 'unknown' };
    }
    const m = /no contract|MethodNotFound|has no contract|ContractNotFound|method not found/i.test(String((e as Error)?.message ?? e));
    return m ? { kind: 'uninitialized' } : { kind: 'unknown' };
  }
}

/** Submit a spend that installs the wallet on first call (state_init carried). */
export async function submitUniversalLispSpend(
  walletId: string,
  args: Record<string, string>,
  stateInit: Uint8Array,
): Promise<string> {
  const payload = new TextEncoder().encode(JSON.stringify(args));
  const outcome = await sendExternalCall(walletId, payload, stateInit);
  return assertExecuted(outcome);
}
