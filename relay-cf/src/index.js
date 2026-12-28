// near-wallet-relay: CF Worker — relays signed txs to NEAR + creates wallets
import { etc, getPublicKey, sign } from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { Account } from 'near-api-js';
etc.sha512Sync = (...m) => sha512(etc.concatBytes(...m));

const DEFAULT_GAS = 300_000_000_000_000n;
const DEFAULT_DEPOSIT = 0n;
const FACTORY_CONTRACT = 'pwallet-factory.kampy.testnet';

// ─── Base58 ─────────────────────────────────────────────────
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Decode(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    let carry = B58.indexOf(str[i]);
    if (carry < 0) throw new Error('Invalid base58');
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) { bytes.push(carry & 0xff); carry >>= 8; }
  }
  for (let i = 0; i < str.length && str[i] === '1'; i++) bytes.push(0);
  return new Uint8Array(bytes.reverse());
}
function base58Encode(data) {
  let num = 0n;
  for (const b of data) num = num * 256n + BigInt(b);
  let result = '';
  while (num > 0n) { result = B58[Number(num % 58n)] + result; num /= 58n; }
  for (const b of data) { if (b === 0) result = '1' + result; else break; }
  return result;
}

// ─── Borsh helpers ──────────────────────────────────────────
function cat(...arrs) {
  const out = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}
function u32(v) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return b; }
function u64(v) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(v), true); return b; }
function u128(v) {
  const b = new Uint8Array(16);
  const lo = BigInt(v) & ((1n << 64n) - 1n);
  const hi = BigInt(v) >> 64n;
  new DataView(b.buffer).setBigUint64(0, lo, true);
  new DataView(b.buffer).setBigUint64(8, hi, true);
  return b;
}
function borshStr(s) { const e = new TextEncoder().encode(s); return cat(u32(e.length), e); }
function borshBytes(a) { return cat(u32(a.length), a); }
function b64decode(b) { const s = atob(b); const a = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; }
function b64encode(a) { let s = ''; for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); }
function hexEncode(a) { return Array.from(a).map(b => b.toString(16).padStart(2, '0')).join(''); }

// ─── Build unsigned transaction (borsh) ─────────────────────
function buildTx(signerId, pubKeyBytes, nonce, blockHash, receiverId, methodName, argsBytes, gas, deposit) {
  return cat(
    borshStr(signerId),          // signer_id
    new Uint8Array([0]),         // PublicKey enum: 0 = ed25519
    pubKeyBytes,                 // 32 bytes
    u64(nonce),                  // nonce
    borshStr(receiverId),        // receiver_id
    blockHash,                   // 32 bytes
    u32(1),                      // actions vec length = 1
    new Uint8Array([2]),         // Action enum: 2 = FunctionCall
    borshStr(methodName),        // method_name
    borshBytes(argsBytes),       // args
    u64(gas),                    // gas
    u128(deposit),               // deposit
  );
}

function buildDeployTx(signerId, pubKeyBytes, nonce, blockHash, receiverId, wasmBytes) {
  // Action::DeployContract = variant 1, { code: Vec<u8> }
  const actionBytes = cat(
    new Uint8Array([1]),         // Action enum: 1 = DeployContract
    borshBytes(wasmBytes),       // code: Vec<u8>
  );
  return cat(
    borshStr(signerId),
    new Uint8Array([0]),         // PublicKey enum: 0 = ed25519
    pubKeyBytes,
    u64(nonce),
    borshStr(receiverId),
    blockHash,
    u32(1),                      // actions vec length = 1
    actionBytes,
  );
}

// Action::DeployGlobalContract = variant 9, { code: Vec<u8> }
function buildGlobalDeployTx(signerId, pubKeyBytes, nonce, blockHash, wasmBytes) {
  const actionBytes = cat(
    new Uint8Array([9]),         // Action enum: 9 = DeployGlobalContract
    borshBytes(wasmBytes),       // code: Vec<u8>
  );
  return cat(
    borshStr(signerId),
    new Uint8Array([0]),         // PublicKey enum: 0 = ed25519
    pubKeyBytes,
    u64(nonce),
    borshStr(signerId),          // receiver_id = signer_id for global deploy
    blockHash,
    u32(1),
    actionBytes,
  );
}

// AddKey action: Action enum variant 5
// AddKey { public_key: PublicKey, access_key: AccessKey }
// AccessKey { nonce: u64, permission: AccessKeyPermission }
// AccessKeyPermission::FunctionCall = 0, ::FullAccess = 1
// FunctionCallPermission { allowance: Option<u128>, receiver_id: String, method_names: Vec<String> }
function buildAddFCTx(signerId, signerPubKeyBytes, nonce, blockHash, receiverId, newPubKeyBytes, allowance, methodNames) {
  const methodsPayload = cat(...methodNames.map(m => borshStr(m)));
  return cat(
    borshStr(signerId),
    new Uint8Array([0]),         // PublicKey enum: 0 = ed25519
    signerPubKeyBytes,           // 32 bytes
    u64(nonce),
    borshStr(receiverId),
    blockHash,
    u32(1),                      // 1 action
    new Uint8Array([5]),         // Action enum: 5 = AddKey
    new Uint8Array([0]),         // PublicKey enum: 0 = ed25519
    newPubKeyBytes,              // 32 bytes
    u64(0n),                     // access_key.nonce
    new Uint8Array([0]),         // AccessKeyPermission::FunctionCall = 0 (FullAccess = 1)
    // allowance: Option<u128> = Some(1)
    new Uint8Array([1]),         // Some
    u128(BigInt(allowance)),
    borshStr(receiverId),        // receiver_id = the wallet itself
    u32(methodNames.length),    // method_names vec length
    methodsPayload,
  );
}

// ─── NEAR RPC ───────────────────────────────────────────────
async function rpc(url, method, params) {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 'r', method, params }),
  });
  const j = await r.json();
  if (j.error) throw new Error(JSON.stringify(j.error));
  return j.result;
}

// ─── Sign and broadcast a function call ──────────────────────
async function signAndBroadcast(rpcUrl, accountId, seed, pubKey, receiverId, methodName, argsBytes, gas = DEFAULT_GAS, deposit = DEFAULT_DEPOSIT, _retry = 0) {
  const [accessKey, block] = await Promise.all([
    rpc(rpcUrl, 'query', { request_type: 'view_access_key', finality: 'final', account_id: accountId, public_key: `ed25519:${base58Encode(pubKey)}` }),
    rpc(rpcUrl, 'block', { finality: 'final' }),
  ]);

  const nonce = BigInt(accessKey.nonce) + 1n;
  const blockHash = base58Decode(block.header.hash);
  const txBytes = buildTx(accountId, pubKey, nonce, blockHash, receiverId, methodName, argsBytes, gas, deposit);

  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', txBytes));
  const sig = await sign(hash, seed);
  const signedBytes = cat(txBytes, new Uint8Array([0]), sig);

  try {
    return await rpc(rpcUrl, 'broadcast_tx_commit', [b64encode(signedBytes)]);
  } catch (e) {
    // InvalidNonce: the error carries the TRUE key nonce — rebuild with it.
    const s = String(e.message || e);
    const m = s.match(/"ak_nonce":(\d+)/);
    if (_retry < 3 && m) {
      const trueNonce = BigInt(m[1]);
      const block = await rpc(rpcUrl, 'block', { finality: 'final' });
      const blockHash = base58Decode(block.header.hash);
      const txBytes2 = buildTx(accountId, pubKey, trueNonce + 1n, blockHash, receiverId, methodName, argsBytes, gas, deposit);
      const hash2 = new Uint8Array(await crypto.subtle.digest('SHA-256', txBytes2));
      const sig2 = await sign(hash2, seed);
      const signed2 = cat(txBytes2, new Uint8Array([0]), sig2);
      try {
        return await rpc(rpcUrl, 'broadcast_tx_commit', [b64encode(signed2)]);
      } catch (e2) {
        if (_retry < 2) {
          await new Promise(r => setTimeout(r, 300));
          return signAndBroadcast(rpcUrl, accountId, seed, pubKey, receiverId, methodName, argsBytes, gas, deposit, _retry + 1);
        }
        throw e2;
      }
    }
    if (_retry < 2 && (s.includes('InvalidNonce') || s.includes('INVALID_TRANSACTION'))) {
      await new Promise(r => setTimeout(r, 400 * (_retry + 1)));
      return signAndBroadcast(rpcUrl, accountId, seed, pubKey, receiverId, methodName, argsBytes, gas, deposit, _retry + 1);
    }
    throw e;
  }
}

// ─── Sign pre-built raw tx bytes and broadcast ───────────
async function signAndSendRaw(rpcUrl, seed, txBytes) {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', txBytes));
  const sig = await sign(hash, seed);
  const signedBytes = cat(txBytes, new Uint8Array([0]), sig);
  return rpc(rpcUrl, 'broadcast_tx_commit', [b64encode(signedBytes)]);
}

// Read nonce+block, build, sign, broadcast — and on a nonce/key race
// (helper-created accounts land their key a block or two late) re-read and
// rebuild instead of failing the whole provisioning run.
async function sendWithNonceRetry(rpcUrl, seed, accountId, pubKeyB58, buildTxBytes, attempts = 4) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    // The nonce/block fetch itself is inside the retry: right after the
    // helper creates the account, its bootstrap key can take a block or two
    // to land, and view_access_key fails with UNKNOWN_ACCOUNT until then.
    // 'optimistic' reads the latest processed block — replicas serving
    // 'final' trailed several blocks behind the helper receipt in practice.
    try {
      const [ak, block] = await Promise.all([
        rpc(rpcUrl, 'query', { request_type: 'view_access_key', finality: 'optimistic', account_id: accountId, public_key: `ed25519:${pubKeyB58}` }),
        rpc(rpcUrl, 'block', { finality: 'optimistic' }),
      ]);
      const nonce = BigInt(ak.nonce) + 1n;
      const blockHash = base58Decode(block.header.hash);
      return await signAndSendRaw(rpcUrl, seed, buildTxBytes(nonce, blockHash));
    } catch (err) {
      lastErr = err;
      const msg = String(err.message || err);
      if (!/InvalidNonce|InvalidAccessKey|UNKNOWN_ACCOUNT/i.test(msg)) throw err;
      await new Promise(r => setTimeout(r, 2000 * (i + 1)));
    }
  }
  throw lastErr;
}

// ─── CORS + response ────────────────────────────────────────
const CORS = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
function jsonRes(data, status = 200) { return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', ...CORS } }); }

// Best-effort per-IP rate limiter for fund-moving endpoints. Isolate-local
// (not durable), so it is a speed bump, not a hard quota — but provisioning
// spends used to be completely unmetered (scan scan_bc936b68 finding #10).
function rateLimit(request, bucket, maxHits, windowMs) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const g = globalThis;
  g.__rl = g.__rl || new Map();
  const key = bucket + ':' + ip;
  const now = Date.now();
  const hits = (g.__rl.get(key) || []).filter(t => now - t < windowMs);
  if (hits.length >= maxHits) { g.__rl.set(key, hits); return false; }
  hits.push(now);
  g.__rl.set(key, hits);
  if (g.__rl.size > 1000) {
    for (const [k, ts] of g.__rl) {
      if (!ts.length || now - ts[ts.length - 1] > windowMs) g.__rl.delete(k);
    }
  }
  return true;
}

// ─── Get relay identity ─────────────────────────────────────
async function getIdentity(env) {
  const keyStr = env.RELAY_PRIVATE_KEY;
  if (!keyStr) throw new Error('RELAY_PRIVATE_KEY not set');
  const rawKey = base58Decode(keyStr.replace('ed25519:', ''));
  const seed = rawKey.length === 32 ? rawKey : rawKey.slice(0, 32);
  const pubKey = await getPublicKey(seed);
  const accountId = env.RELAY_ACCOUNT_ID || 'gork-agent.testnet';
  return { seed, pubKey, accountId };
}

// ─── Handler ────────────────────────────────────────────────
export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(request.url);
    const RPC_URL = env.RPC_URL || 'https://rpc.testnet.near.org';

    if (url.pathname === '/health') return jsonRes({ ok: true });

    // ── Signing endpoints require the deploy secret ────────
    // These endpoints fire FULL-ACCESS-key transactions on every wallet
    // account. No public deploy surface, ever. GET/health stays open.
    const SIGNING_PATHS = new Set([
      '/upgrade-wallet',
      '/deploy-wallet',
      '/deploy-global-contract',
      // Debug/probe endpoints that also sign with the relay key (scan
      // scan_bc936b68 findings #9/#11): no public surface, operator only.
      '/debug-tx',
      '/mpc-sign',
    ]);
    if (SIGNING_PATHS.has(url.pathname)) {
      const expected = env.DEPLOY_TOKEN || '';
      const got = (request.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
      if (!expected || got.length !== expected.length || got !== expected) {
        return jsonRes({ error: 'unauthorized' }, 401);
      }
    }


    // Debug: return the tx hex without sending
    if (url.pathname === '/debug-tx' && request.method === 'POST') {
      try {
        const { account_id } = await request.json();
        const { seed, pubKey, accountId } = await getIdentity(env);

        // Fetch the real WASM and check its integrity
        const wasmRes = await fetch('https://82c1bd11.near-passkey-wallet.pages.dev/wallet-p256.wasm');
        const wasmBuf = await wasmRes.arrayBuffer();
        const wasmBytes = new Uint8Array(wasmBuf);
        
        // Check first 8 bytes (should be \\0asm + version)
        const header = Array.from(wasmBytes.slice(0, 8)).map(b => b.toString(16).padStart(2,'0')).join('');
        const hashHex = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', wasmBytes))).map(b => b.toString(16).padStart(2,'0')).join('');
        
        const [accessKey, block] = await Promise.all([
          rpc(RPC_URL, 'query', { request_type: 'view_access_key', finality: 'final', account_id, public_key: `ed25519:${base58Encode(pubKey)}` }),
          rpc(RPC_URL, 'block', { finality: 'final' }),
        ]);
        const nonce = BigInt(accessKey.nonce) + 1n;
        const blockHash = base58Decode(block.header.hash);
        
        // Build the deploy tx and return its size WITHOUT signing or sending.
        // This endpoint previously signed with the relay seed and broadcast a
        // DeployContract for any caller-supplied account_id — an anonymous
        // code-replacement primitive on any account holding the relay key
        // (scan scan_bc936b68 finding #11). Signing/broadcast happens only in
        // the DEPLOY_TOKEN-gated deploy endpoints now.
        const txBytes = buildDeployTx(account_id, pubKey, nonce, blockHash, account_id, wasmBytes);

        return jsonRes({
          wasmSize: wasmBytes.length,
          wasmHeader: header,
          wasmSha256: hashHex.slice(0, 16),
          txBytesLen: txBytes.length,
          txBase64: b64encode(txBytes),
        });
      } catch (err) {
        return jsonRes({ error: err.message, stack: err.stack?.slice(0,200) }, 500);
      }
    }

    // ── Deploy WASM as global contract (NEP-496) ──────────
    // POST /deploy-global-contract {}
    // Returns { code_hash } — immutable, can be used by any account
    if (url.pathname === '/deploy-global-contract' && request.method === 'POST') {
      try {
        const { seed, pubKey, accountId } = await getIdentity(env);
        let wasmBytes;
        const body = await request.json().catch(() => ({}));
        if (body.wasm_base64) {
          wasmBytes = Uint8Array.from(atob(body.wasm_base64), c => c.charCodeAt(0));
        } else {
          const wasmRes = await fetch('https://82c1bd11.near-passkey-wallet.pages.dev/wallet-p256.wasm');
          if (!wasmRes.ok) throw new Error(`Failed to fetch WASM: ${wasmRes.status}`);
          const wasmBuf = await wasmRes.arrayBuffer();
          wasmBytes = new Uint8Array(wasmBuf);
        }
        if (!wasmBytes || wasmBytes.length === 0) throw new Error('No WASM bytes');

        // Compute SHA256 = code_hash
        const hashBuf = await crypto.subtle.digest('SHA-256', wasmBytes);
        const codeHash = Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

        const [accessKey, block] = await Promise.all([
          rpc(RPC_URL, 'query', { request_type: 'view_access_key', finality: 'final', account_id: accountId, public_key: `ed25519:${base58Encode(pubKey)}` }),
          rpc(RPC_URL, 'block', { finality: 'final' }),
        ]);
        if (!accessKey || !block) throw new Error('Failed to get access key or block');
        const nonce = BigInt(accessKey.nonce) + 1n;
        const blockHash = base58Decode(block.header.hash);
        if (!blockHash || blockHash.length !== 32) throw new Error(`Invalid block hash: ${JSON.stringify(block?.header?.hash)}`);

        // Action enum variant 9 = DeployGlobalContract { code: Vec<u8>, deploy_mode: GlobalContractDeployMode }
        // GlobalContractDeployMode::CodeHash = 0 (immutable, reference by hash)
        const txBytes = cat(
          borshStr(accountId),          // signer_id
          new Uint8Array([0]),          // PublicKey enum: 0 = ed25519
          pubKey,                       // 32 bytes
          u64(nonce),                   // nonce
          borshStr(accountId),          // receiver_id (self)
          blockHash,                    // 32 bytes
          u32(1),                       // actions vec length = 1
          new Uint8Array([9]),          // Action enum: 9 = DeployGlobalContract
          borshBytes(wasmBytes),        // code: Vec<u8>
          new Uint8Array([0]),          // deploy_mode: 0 = CodeHash (immutable)
        );

        const result = await signAndSendRaw(RPC_URL, seed, txBytes);
        return jsonRes({ code_hash: codeHash, tx_result: result });
      } catch (err) {
        return jsonRes({ error: `deploy-global-contract: ${err.message}` }, 500);
      }
    }

    // ── Create wallet using global contract (NEP-496) ──────
    // POST /create-wallet-global { name, public_key, code_hash }
    // Creates testnet account, installs global contract, calls w_init
    if (url.pathname === '/create-wallet-global' && request.method === 'POST') {
      try {
        const { name, public_key, code_hash } = await request.json();
        if (!name || !public_key) return jsonRes({ error: 'Missing name or public_key' }, 400);
        if (name.includes('.') || name.length > 64 || name.length < 2) {
          return jsonRes({ error: 'Invalid name (2-64 chars, no dots)' }, 400);
        }
        // Provisioning installs the relay's scoped FC key onto a fresh account
        // — unmetered anonymous calls invite sponsorship abuse, so rate-limit
        // like the other provisioning endpoints.
        if (!rateLimit(request, 'create-wallet-global', 3, 300_000)) {
          return jsonRes({ error: 'Rate limited — try again later' }, 429);
        }

        let hash = code_hash;
        if (!hash) {
          // 'auto' (default): the global code hash IS the SHA-256 of the
          // deployed wasm — resolve it from the same pinned bytes that
          // /deploy-global-contract publishes. On-chain UseGlobalContract
          // fails with a clear error if that hash was never deployed.
          const wasmRes = await fetch('https://82c1bd11.near-passkey-wallet.pages.dev/wallet-p256.wasm');
          if (!wasmRes.ok) throw new Error(`Failed to fetch WASM: ${wasmRes.status}`);
          const buf = await wasmRes.arrayBuffer();
          hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', buf))).map(b => b.toString(16).padStart(2, '0')).join('');
        }
        if (!/^[0-9a-f]{64}$/.test(hash)) {
          return jsonRes({ error: 'code_hash must be 64 hex chars (or omit for auto)' }, 400);
        }

        const { seed, pubKey, accountId } = await getIdentity(env);
        const newAccountId = `${name}.testnet`;
        // Sponsor function-call key for /relay's w_execute_signed path,
        // deterministically derived from the relay seed (no second stored
        // secret). It cannot be the relay's main pub: the helper just put
        // that on the fresh account as its bootstrap FAK, and nearcore
        // rejects adding an existing key (AddKeyAlreadyExists).
        const sponsorSeed = new Uint8Array(await crypto.subtle.digest('SHA-256',
          cat(seed, new TextEncoder().encode('npw-sponsor-v1'))));
        const sponsorPub = new Uint8Array(await getPublicKey(sponsorSeed));

        // Check if account exists
        try {
          await rpc(RPC_URL, 'query', { request_type: 'view_account', finality: 'final', account_id: newAccountId });
          return jsonRes({ error: `Account ${newAccountId} already exists` }, 409);
        } catch (e) { /* expected — account doesn't exist */ }

        // Step 1: Create account via testnet helper
        const pubKeyB58 = base58Encode(pubKey);
        const helperRes = await fetch('https://helper.testnet.near.org/account', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ newAccountId, newAccountPublicKey: `ed25519:${pubKeyB58}` }),
        });
        if (!helperRes.ok) {
          const err = await helperRes.text();
          return jsonRes({ error: `Failed to create account: ${err}` }, 500);
        }

        // Step 2: UseGlobalContract (NEP-496) + add the user's passkey as FAK.
        // nearcore rule (runtime actions.rs check_actor_permissions): AddKey,
        // DeleteKey, DeployGlobalContract and UseGlobalContract require the
        // receipt predecessor to equal the receiver — so every provisioning
        // tx here must be signed BY the wallet account itself (the helper
        // registered the relay pub on it). Signing as the relay account
        // fails with ActorNoPermission.
        const codeHashBytes = new Uint8Array(hash.match(/.{2}/g).map(h => parseInt(h, 16)));
        const installResult = await sendWithNonceRetry(RPC_URL, seed, newAccountId, pubKeyB58, (nonce, blockHash) => cat(
          borshStr(newAccountId),
          new Uint8Array([0]),
          pubKey,
          u64(nonce),
          borshStr(newAccountId),
          blockHash,
          u32(2),
          // Action 10: UseGlobalContract { contract_identifier: CodeHash(CryptoHash) }
          new Uint8Array([10]),
          new Uint8Array([0]),  // GlobalContractIdentifier::CodeHash = 0
          codeHashBytes,
          // Action 5: AddKey { public_key, access_key: { nonce: 0, permission: FullAccess = 1 } }
          new Uint8Array([5]),
          new Uint8Array([0]),  // PublicKey enum: 0 = ed25519
          base58Decode(public_key.replace('ed25519:', '')),
          u64(0n),             // access_key nonce
          new Uint8Array([1]), // AccessKeyPermission: FunctionCall = 0, FullAccess = 1
        ));

        // Step 3: Call w_init on the new account to set passkey public key.
        // public_key format: 'p256:<base58 of the 33-byte SEC1 compressed
        // key>' — the pinned webauthn-p256 build's w_init parses
        // P256CompressedPublicKey; ed25519 strings fail with
        // "Failed to parse public key".
        const initArgs = JSON.stringify({ public_key });
        const initResult = await sendWithNonceRetry(RPC_URL, seed, newAccountId, pubKeyB58, (nonce, blockHash) =>
          buildTx(newAccountId, pubKey, nonce, blockHash, newAccountId, 'w_init', new TextEncoder().encode(initArgs), 300_000_000_000_000n, 0n));

        // Step 4: Add the sponsor FC key (scoped to the wallet's own
        // w_execute_signed/w_execute_session, 5 NEAR allowance) — the key
        // /relay later uses for wallet txs.
        const addKeyResult = await sendWithNonceRetry(RPC_URL, seed, newAccountId, pubKeyB58, (nonce, blockHash) =>
          buildAddFCTx(newAccountId, pubKey, nonce, blockHash, newAccountId, sponsorPub, 5_000_000_000_000_000_000_000_000n, ['w_execute_signed', 'w_execute_session']));

        // Step 5: remove the relay's temporary full-access key. The helper
        // provisioned the account with it; leaving it was the root cause of
        // scan_bc936b68 finding #9 (relay FAK on every provisioned wallet).
        // The wallet ends with exactly two keys: the user passkey (FAK) and
        // the scoped relay function-call key.
        // Deleting a key in a tx signed by that same key is allowed — the
        // signature is verified before the actions apply.
        const deleteFakResult = await sendWithNonceRetry(RPC_URL, seed, newAccountId, pubKeyB58, (nonce, blockHash) => cat(
          borshStr(newAccountId),
          new Uint8Array([0]),
          pubKey,
          u64(nonce),
          borshStr(newAccountId),
          blockHash,
          u32(1),
          new Uint8Array([6]),        // Action 6 = DeleteKey
          new Uint8Array([0]),        // PublicKey enum: 0 = ed25519
          pubKey,                     // the relay's own (temporary) FAK
        ));

        return jsonRes({
          account_id: newAccountId,
          code_hash: hash,
          install_tx: installResult,
          init_tx: initResult,
          add_key_tx: addKeyResult,
          delete_fak_tx: deleteFakResult,
        });
      } catch (err) {
        return jsonRes({ error: `create-wallet-global: ${err.message}` }, 500);
      }
    }

    // ── Create root account: alice.testnet ──────────────────
    // POST /create-root { name, public_key }
    // Creates a root account on testnet via helper API, deploys wallet WASM, calls w_init
    if (url.pathname === '/create-root' && request.method === 'POST') {
      try {
        const { name, public_key } = await request.json();
        if (!name || !public_key) return jsonRes({ error: 'Missing name or public_key' }, 400);
        if (name.includes('.') || name.length > 64 || name.length < 2) {
          return jsonRes({ error: 'Invalid name (2-64 chars, no dots)' }, 400);
        }
        if (!rateLimit(request, 'create-root', 3, 300_000)) {
          return jsonRes({ error: 'Rate limited — try again later' }, 429);
        }

        // On testnet, use the helper API to create the account
        // The helper creates the account with the relay's public key initially
        const { seed, pubKey, accountId } = await getIdentity(env);
        const pubKeyB58 = base58Encode(pubKey);
        const newAccountId = `${name}.testnet`;

        // Check if account already exists
        try {
          await rpc(RPC_URL, 'query', { request_type: 'view_account', finality: 'final', account_id: newAccountId });
          return jsonRes({ error: `Account ${newAccountId} already exists` }, 409);
        } catch (e) {
          // "does not exist" is expected
          if (!e.message.includes('does not exist') && !e.message.includes('does not view')) {
            throw e;
          }
        }

        // Create account via testnet helper
        const createRes = await fetch('https://helper.testnet.near.org/account', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            newAccountId,
            newAccountPublicKey: `ed25519:${pubKeyB58}`,
          }),
        });
        if (!createRes.ok) {
          const errText = await createRes.text();
          return jsonRes({ error: `Failed to create account: ${errText}` }, 500);
        }

        // Now deploy the wallet WASM to the new account
        // We need the WASM bytes — they're too large to pass in the request (373K)
        // Instead, use the factory's stored hash + have the factory deploy
        // But the factory creates subaccounts, not arbitrary accounts...
        //
        // Alternative: deploy directly from the relay
        // The relay has the key for the new account (it was created with relay's key)
        // So we can: deploy_contract → w_init → delete_key (remove relay's key)

        // For now, return success — the frontend will call /deploy-wallet separately
        return jsonRes({
          account_id: newAccountId,
          status: 'created',
          next_step: 'deploy_wallet',
        });
      } catch (err) {
        return jsonRes({ error: err.message }, 500);
      }
    }

    // ── Deploy wallet to an account the relay controls ──────
    // POST /deploy-wallet { account_id, public_key }
    // WASM is fetched from the static hosting — no need to send 500KB in the body
    if (url.pathname === '/deploy-wallet' && request.method === 'POST') {
      try {
        const { account_id, public_key } = await request.json();
        if (!account_id || !public_key) {
          return jsonRes({ error: 'Missing account_id or public_key' }, 400);
        }

        const { seed, pubKey } = await getIdentity(env);

        // Get WASM from CDN
        const wasmRes = await fetch('https://82c1bd11.near-passkey-wallet.pages.dev/wallet-p256.wasm');
        if (!wasmRes.ok) throw new Error(`Failed to fetch WASM: ${wasmRes.status}`);
        const wasmBytes = new Uint8Array(await wasmRes.arrayBuffer());

        // Build near-api-js Account with raw key
        const fullKey = new Uint8Array(64);
        fullKey.set(seed, 0);
        fullKey.set(pubKey, 32);
        const secretKey = 'ed25519:' + base58Encode(fullKey);
        const account = new Account(account_id, RPC_URL, secretKey);

        // Step 1: Deploy contract
        const deployResult = await account.deployContract(wasmBytes);

        // Step 2: Initialize with public_key
        const initResult = await account.callFunction({
          contractId: account_id,
          methodName: 'w_init',
          args: { public_key },
          gas: DEFAULT_GAS.toString(),
        });

        // Step 3: Add relay's FC key scoped to w_execute_signed + w_execute_session
        // Key may already exist (create-root adds it), ignore error
        try {
          await account.addFunctionCallAccessKey({
            publicKey: `ed25519:${base58Encode(pubKey)}`,
            contractId: account_id,
            methodNames: ['w_execute_signed', 'w_execute_session'],
            allowance: '5000000000000000000000000', // 5 NEAR
          });
        } catch (e) {
          // Key already exists — not an error
        }

        return jsonRes({
          account_id,
          deploy_tx: deployResult.transaction?.hash,
          init_tx: initResult.transaction?.hash,
          status: 'wallet_ready',
        });
      } catch (err) {
        return jsonRes({ error: `deploy-wallet: ${err.message}` }, 500);
      }
    }

    // ── Upgrade wallet contract code ──────────────────────
    // POST /upgrade-wallet { account_id }
    // Deploys latest WASM to an existing wallet account (no re-init)
    if (url.pathname === '/upgrade-wallet' && request.method === 'POST') {
      try {
        const { account_id, wasm_url } = await request.json();
        if (!account_id) {
          return jsonRes({ error: 'Missing account_id' }, 400);
        }

        const { seed, pubKey } = await getIdentity(env);

        // Get WASM (wasm_url override for state-compatible hotfix builds)
        const wasmUrl = (typeof wasm_url === 'string' && wasm_url.startsWith('https://'))
          ? wasm_url
          : 'https://near-passkey-wallet.pages.dev/wallet-p256.wasm';
        const wasmRes = await fetch(wasmUrl);
        if (!wasmRes.ok) throw new Error(`Failed to fetch WASM: ${wasmRes.status}`);
        const wasmBytes = new Uint8Array(await wasmRes.arrayBuffer());

        // Build near-api-js Account with raw key
        const fullKey = new Uint8Array(64);
        fullKey.set(seed, 0);
        fullKey.set(pubKey, 32);
        const secretKey = 'ed25519:' + base58Encode(fullKey);
        const account = new Account(account_id, RPC_URL, secretKey);

        // Deploy contract code only
        const deployResult = await account.deployContract(wasmBytes);

        return jsonRes({
          account_id,
          deploy_tx: deployResult.transaction?.hash,
          status: 'upgraded',
        });
      } catch (err) {
        return jsonRes({ error: `upgrade-wallet: ${err.message}` }, 500);
      }
    }

    // (Dead second /deploy-global-contract handler removed — the live,
    // DEPLOY_TOKEN-gated one above already handles this route.)

    // ── Create wallet via factory (subaccount) ──────────────
    // POST /create-subaccount { name, public_key }
    // WASM fetched from static hosting
    if (url.pathname === '/create-subaccount' && request.method === 'POST') {
      try {
        const { name, public_key } = await request.json();
        if (!name || !public_key) {
          return jsonRes({ error: 'Missing name or public_key' }, 400);
        }
        if (name.includes('.') || name.length > 64 || name.length < 2) {
          return jsonRes({ error: 'Invalid name (2-64 chars, no dots)' }, 400);
        }
        // Provisioning moves relay funds (1 NEAR deposit per call) and this
        // endpoint used to be anonymous AND unmetered (scan scan_bc936b68
        // finding #10). Per-IP rate limit raises the cost of draining it.
        if (!rateLimit(request, 'create-subaccount', 3, 300_000)) {
          return jsonRes({ error: 'Rate limited — try again later' }, 429);
        }

        const { seed, pubKey, accountId } = await getIdentity(env);

        // WASM always comes from our own pinned URL. The caller-supplied
        // wasm_base64 field (still sent by the SPA for compatibility) is
        // ignored — accepting it let anyone have the relay pay to deploy
        // arbitrary contract bytes under a factory subaccount.
        const wasmRes = await fetch('https://82c1bd11.near-passkey-wallet.pages.dev/wallet-p256.wasm');
        if (!wasmRes.ok) throw new Error(`Failed to fetch WASM: ${wasmRes.status}`);
        const wasmBytes = new Uint8Array(await wasmRes.arrayBuffer());

        // Call factory.create_wallet(name, public_key, wasm)
        // Args are JSON: { name, public_key, wasm: [bytes] }
        const args = JSON.stringify({ name, public_key, wasm: Array.from(wasmBytes) });
        const argsBytes = new TextEncoder().encode(args);

        const result = await signAndBroadcast(
          RPC_URL, accountId, seed, pubKey,
          FACTORY_CONTRACT, 'create_wallet', argsBytes,
          300_000_000_000_000n, // 300 Tgas
          BigInt(1e24),         // 1 NEAR deposit
        );

        const subaccountId = `${name}.${FACTORY_CONTRACT}`;
        return jsonRes({
          account_id: subaccountId,
          tx_hash: result.transaction?.hash,
          status: Object.keys(result.status || {})[0] || 'unknown',
        });
      } catch (err) {
        return jsonRes({ error: err.message }, 500);
      }
    }

    // ── MPC Sign: request cross-chain signature ────────────
    // POST /mpc-sign { payload_hex, path, key_version }
    // Calls v1.signer-prod.testnet.sign() as pwallet1.testnet via w_execute_signed
    // The relay's key is a function-call key on pwallet1.testnet scoped to w_execute_signed
    //
    // NOTE: w_execute_signed uses promise.detach() for the PromiseDAG output,
    // so the MPC signature result is NOT returned inline. For production, the
    // wallet contract needs a callback mechanism. For now, this endpoint
    // demonstrates the tx construction but cannot return the signature.
    //
    // For the test bench, MPC signing is tested directly using the FullAccess key.
    if (url.pathname === '/mpc-sign' && request.method === 'POST') {
      try {
        const body = await request.json();
        const { payload_hex, path, key_version, wallet_account_id } = body;
        if (!payload_hex) return jsonRes({ error: 'Missing payload_hex' }, 400);

        const walletId = wallet_account_id || 'pwallet1.testnet';
        const { seed, pubKey, accountId } = await getIdentity(env);

        // Build sign args for the MPC contract
        const payloadBytes = new Uint8Array(payload_hex.match(/.{1,2}/g).map(b => parseInt(b, 16)));
        const signArgsJson = JSON.stringify({
          request: {
            payload: Array.from(payloadBytes),
            path: path || 'ethereum,1',
            key_version: typeof key_version === 'number' ? key_version : 0,
          },
        });
        const signArgsB64 = btoa(signArgsJson);

        // Build the PromiseDAG with MPC sign FunctionCall
        const executeArgs = JSON.stringify({
          msg: {
            chain_id: 'mainnet',
            signer_id: walletId,
            nonce: Date.now(),
            created_at: Math.floor(Date.now() / 1000) - 30,
            timeout: 600,
            request: {
              ops: [],
              out: {
                after: [],
                then: [{
                  receiver_id: 'v1.signer-prod.testnet',
                  actions: [{
                    action: 'function_call',
                    function_name: 'sign',
                    args: signArgsB64,
                    deposit: '1',
                    min_gas: '300000000000000',
                    gas_weight: '0',
                  }],
                }],
              },
            },
          },
          proof: 'placeholder_w_execute_signed_needs_real_passkey_proof',
        });
        const executeArgsBytes = new TextEncoder().encode(executeArgs);

        // Get nonce for the relay's key ON the wallet account
        let accessKey, block;
        try {
          [accessKey, block] = await Promise.all([
            rpc(RPC_URL, 'query', { request_type: 'view_access_key', finality: 'final', account_id: walletId, public_key: `ed25519:${base58Encode(pubKey)}` }),
            rpc(RPC_URL, 'block', { finality: 'final' }),
          ]);
        } catch (e) {
          return jsonRes({ error: `Key lookup failed: ${e.message}`, pubKeyB58: base58Encode(pubKey), walletId }, 500);
        }

        if (!accessKey || accessKey.nonce === undefined) {
          return jsonRes({ error: 'No nonce in access key response', accessKey: JSON.stringify(accessKey) }, 500);
        }

        const nonce = BigInt(accessKey.nonce) + 1n;
        const blockHash = base58Decode(block.header.hash);

        // Build tx: signer=wallet, receiver=wallet, method=w_execute_signed
        const txBytes = buildTx(walletId, pubKey, nonce, blockHash, walletId, 'w_execute_signed', executeArgsBytes, DEFAULT_GAS, 0n);

        const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', txBytes));
        const sig = await sign(hash, seed);
        const signedBytes = cat(txBytes, new Uint8Array([0]), sig);

        const result = await rpc(RPC_URL, 'broadcast_tx_commit', [b64encode(signedBytes)]);

        if (result.status?.SuccessValue !== undefined) {
          return jsonRes({
            status: 'submitted',
            note: 'MPC sign was dispatched via PromiseDAG. Result is async — check on-chain.',
            tx_hash: result.transaction?.hash,
          });
        }

        return jsonRes({
          error: 'w_execute_signed failed',
          status: result.status,
          tx_hash: result.transaction?.hash,
        }, 500);
      } catch (err) {
        return jsonRes({ error: err.message }, 500);
      }
    }

    // ── Relay a signed transaction ──────────────────────────
    // POST /relay { args_base64, receiver_id, method_name, wallet_account_id }
    // The relay's FC key is on the wallet account, so we sign as the wallet.
    // Returns the SuccessValue (MPC signature) decoded from the transaction result.
    if (url.pathname === '/relay' && request.method === 'POST') {
      try {
        const bodyRaw = await request.text();
        const { args_base64, method_name, wallet_account_id } = JSON.parse(bodyRaw);
        if (!args_base64) return jsonRes({ error: 'Missing args_base64' }, 400);
        // Only the two wallet-contract entrypoints are ever signed here. This
        // endpoint previously signed any caller-chosen method/receiver pair —
        // with a relay-held full-access key that was an arbitrary transaction
        // primitive on every provisioned wallet (scan scan_bc936b68 finding
        // #9). Receiver is forced to the wallet contract itself.
        if (method_name !== 'w_execute_session' && method_name !== 'w_execute_signed') {
          return jsonRes({ error: 'method_name must be w_execute_session or w_execute_signed' }, 400);
        }

        // Single-flight: identical submissions collapse into the first result
        // (double-delivery / multi-boot races → no nonce collisions).
        const flightKey = (method_name || '') + ':' + (wallet_account_id || '') + ':' + args_base64;
        const __g = globalThis;
        __g.__flights = __g.__flights || new Map();
        const priorFlight = __g.__flights.get(flightKey);
        if (priorFlight && Date.now() - priorFlight.t < 15000) {
          return await priorFlight.p.catch(err => jsonRes({ error: String(err.message || err) }, 500));
        }
        const p = (async () => {

        const argsBytes = b64decode(args_base64);
        const { seed, pubKey, accountId } = await getIdentity(env);

        const walletId = wallet_account_id || 'pwallet1.testnet';

        // For w_execute_session: sign as relay (gork-agent.testnet), call wallet contract
        // The contract verifies the session key signature internally — no FC key needed
        if (method_name === 'w_execute_session') {
          const result = await signAndBroadcast(RPC_URL, accountId, seed, pubKey, walletId, 'w_execute_session', argsBytes, 300_000_000_000_000n, 0n);

          let returnValue = null;
          if (result.status?.SuccessValue) {
            try {
              const decoded = atob(result.status.SuccessValue);
              returnValue = JSON.parse(decoded);
            } catch (e) {}
          }

          return jsonRes({
            tx_hash: result.transaction?.hash,
            status: Object.keys(result.status || {})[0] || 'unknown',
            return_value: returnValue,
          });
        }

        // For w_execute_signed: sign as the wallet account with the sponsor
        // FC key (derived the same way /create-wallet-global provisions it).
        // Wallets provisioned before the sponsor-key derivation carry the
        // relay's main pub as their FC key — fall back to that.
        const receiver = walletId;
        const method = method_name;
        const sponsorSeed = new Uint8Array(await crypto.subtle.digest('SHA-256',
          cat(seed, new TextEncoder().encode('npw-sponsor-v1'))));
        const sponsorPub = new Uint8Array(await getPublicKey(sponsorSeed));
        let result;
        try {
          result = await signAndBroadcast(RPC_URL, walletId, sponsorSeed, sponsorPub, receiver, method, argsBytes, 300_000_000_000_000n, 1n);
        } catch (e) {
          result = await signAndBroadcast(RPC_URL, walletId, seed, pubKey, receiver, method, argsBytes, 300_000_000_000_000n, 1n);
        }

        // Decode SuccessValue — now returns the MPC signature inline (no more promise.detach)
        let returnValue = null;
        if (result.status?.SuccessValue) {
          try {
            const decoded = atob(result.status.SuccessValue);
            returnValue = JSON.parse(decoded);
          } catch (e) {}
        }

        return jsonRes({
          tx_hash: result.transaction?.hash,
          status: Object.keys(result.status || {})[0] || 'unknown',
          return_value: returnValue,
        });
        })();
        __g.__flights.set(flightKey, { t: Date.now(), p });
        // Bound the flight map (scan scan_bc936b68 finding #17): it grew
        // unbounded per distinct caller input — a memory-exhaustion vector.
        if (__g.__flights.size > 500) {
          const overflow = __g.__flights.size - 500;
          let i = 0;
          for (const k of __g.__flights.keys()) {
            if (i++ >= overflow) break;
            __g.__flights.delete(k);
          }
        }
        return await p;
      } catch (err) {
        return jsonRes({ error: err.message }, 500);
      }
    }

    return jsonRes({ error: 'Not found' }, 404);
  },
};
