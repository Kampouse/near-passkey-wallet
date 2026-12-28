#!/usr/bin/env node
/**
 * Golden-vector + live tests for the NEP-667 TS client (src/lib/nep667.ts).
 *
 * Golden vectors were captured from the proven Python client (~/dev/passkey-wallet).
 * Live tests hit the real testnet wallet 0uyecvht… (rp = near-passkey-wallet.pages.dev).
 *
 * Usage:
 *   node scripts/test-nep667.mjs golden          # offline, byte-equality only
 *   node scripts/test-nep667.mjs live            # dry-runs + one real floor-set call
 *   AGENT_KEY_FILE=~/dev/passkey-wallet/agent_key.json node scripts/test-nep667.mjs live
 */
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { Buffer } from 'node:buffer';

const vectors = JSON.parse(readFileSync(new URL('./fixtures/nep667-vectors.json', import.meta.url)));
const goldenStateInit = readFileSync(new URL('./fixtures/stateinit.bin', import.meta.url));

const { encodeRequest, encodePayload, encodeStateInit, deriveUniversalAccountId, compressSec1 } =
  await import('../src/lib/nep667.ts').then(m => m.default ?? m);

const hex = (u8) => Buffer.from(u8).toString('hex');
const assertEq = (what, got, want) => {
  const ok = got === want;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${what}${ok ? '' : `\n      got  ${got}\n      want ${want}`}`);
  if (!ok) process.exitCode = 1;
};

function golden() {
  const hexToU8 = (h) => new Uint8Array(Buffer.from(h, 'hex'));

  // 1. Agent signed-request bytes.
  const a = vectors.agent;
  const signedA = encodeRequest({
    role: a.req.role,
    chainId: a.req.chain_id,
    contractId: a.req.contract_id,
    nonce: BigInt(a.req.nonce),
    expiryHeight: BigInt(a.req.expiry_height),
    receiverId: a.req.receiver_id,
    actions: a.req.actions.map((x) => ({
      kind: 'function_call', receiver: x.receiver, method: x.method,
      args: hexToU8(x.args), deposit: BigInt(x.deposit), gas: BigInt(x.gas),
    })),
  });
  assertEq('agent encodeRequest bytes', hex(signedA), a.signed_hex);

  // 2. Agent payload assembly (agent sig given — signing is standard ed25519).
  const payloadA = encodePayload(signedA, { agentSig: hexToU8(a.agent_sig_hex) });
  assertEq('agent payload bytes', hex(payloadA), a.payload_hex);

  // 3. Owner payload assembly from a captured assertion.
  const o = vectors.owner;
  const signedO = encodeRequest({
    role: o.req.role,
    chainId: o.req.chain_id,
    contractId: o.req.contract_id,
    nonce: BigInt(o.req.nonce),
    expiryHeight: BigInt(o.req.expiry_height),
    receiverId: o.req.receiver_id,
    actions: [],
  });
  assertEq('owner encodeRequest bytes', hex(signedO), o.signed_hex);
  const payloadO = encodePayload(signedO, {
    authData: hexToU8(o.auth_data_hex),
    clientDataJSON: o.client_data_json,
    sig: hexToU8(o.sig_hex),
  });
  assertEq('owner payload bytes', hex(payloadO), o.payload_hex);

  // 4. State-init bytes + NEP-655 wallet id.
  const agentPk = new Uint8Array(Buffer.from('1597607e65ee8c939668eb049c41c4dcd782bc526d6e78bd2d3a6ace213c430d', 'hex'));
  const enc = new TextEncoder();
  const stateInit = encodeStateInit(
    Buffer.from('560c6569f1b3a275e9cd70feaba83acdc060faa2370e041d1642bd6c49e8dce9', 'hex'),
    [
      [enc.encode('pk'), hexToU8('026652546bd8fe4b42e1698e2aeff2d7126916c2baed884c75ad69f4a8d6207644')],
      [enc.encode('rp'), hexToU8('e50966fdff438048dde02c75cbf9f18d472ab31228ace0fe5636988e7c442dfb')],
      [enc.encode('origin'), enc.encode('https://near-passkey-wallet.pages.dev')],
      [enc.encode('agent_pk'), agentPk],
      [enc.encode('agent_cap_deposit'), new Uint8Array(Buffer.from('0000c16ff28623000000000000000000', 'hex'))],
      [enc.encode('agent_cap_gas'), new Uint8Array(Buffer.from('00e057eb481b0000', 'hex'))],
      [enc.encode('allow:pool3.clmm5-51fe5a.testnet'), new Uint8Array([0x31])],
    ],
  );
  assertEq('state-init wire bytes vs python golden', hex(stateInit), goldenStateInit.toString('hex'));
  assertEq('NEP-655 wallet id', deriveUniversalAccountId(stateInit), vectors.wallet_id);

  // 5. SEC1 compression (synthetic uncompressed point, Y even → 0x02).
  const point = new Uint8Array(65); point[0] = 0x04; point[33 + 31] = 0x00; // Y even
  const sec1 = compressSec1(point);
  assertEq('SEC1 compress prefix', hex(sec1.slice(0, 1)), '02');
  assertEq('SEC1 compress X', hex(sec1.slice(1)), hex(point.slice(1, 33)));
}

async function live() {
  const {
    dryrun, storedNonce, nextNonce, sendExternalCall, agentPayload, ownerPayload, parseEd25519Secret, encodeRequest,
    Role, RPC_URL, requestChallenge,
  } = await import('../src/lib/nep667.ts').then(m => m.default ?? m);
  const wid = vectors.wallet_id;
  const hexToU8 = (h) => new Uint8Array(Buffer.from(h, 'hex'));

  console.log('RPC', RPC_URL, '| wallet', wid);

  // 1. Agent lane refusal, on-chain: ft_transfer is banned.
  // Assert the refusal (scan hsf_2e5bad83) — printing the result without
  // checking it let a lane that stopped enforcing pass silently.
  const a = vectors.agent;
  const payloadA = encodePayload(hexToU8(a.signed_hex), { agentSig: hexToU8(a.agent_sig_hex) });
  const ref = await dryrun(wid, payloadA);
  console.log('agent ft_transfer dry-run   ->', ref);
  if (!/refus|denied|reject|panic|trapped/i.test(JSON.stringify(ref))) {
    console.error('✗ agent lane did NOT refuse ft_transfer — lane enforcement regressed');
    process.exit(1);
  }

  // 2. Owner lane, on-chain: the captured assertion verifies.
  const o = vectors.owner;
  const payloadO = encodePayload(hexToU8(o.signed_hex), {
    authData: hexToU8(o.auth_data_hex),
    clientDataJSON: o.client_data_json,
    sig: hexToU8(o.sig_hex),
  });
  const own = await dryrun(wid, payloadO);
  console.log('owner assertion dry-run     ->', own);
  if (/refus|denied|reject|panic|trapped/i.test(JSON.stringify(own))) {
    console.error('✗ owner assertion dry-run refused — valid assertion should verify');
    process.exit(1);
  }

  // 3. TS-native agent call: sign here, submit here — sets the nonce floor.
  const keyFile = process.env.AGENT_KEY_FILE || `${homedir()}/dev/passkey-wallet/agent_key.json`;
  const secret = parseEd25519Secret(JSON.parse(readFileSync(keyFile)).secret_key);
  const nonce = await nextNonce(wid);
  const req = {
    role: Role.Agent, chainId: vectors.network, contractId: wid, nonce,
    expiryHeight: nonce / 1000000n + 200n, receiverId: 'pool3.clmm5-51fe5a.testnet',
    actions: [{
      kind: 'function_call', receiver: 'pool3.clmm5-51fe5a.testnet', method: 'storage_balance_of',
      args: new TextEncoder().encode(JSON.stringify({ account_id: wid })),
      deposit: 1n, gas: 10_000_000_000_000n,
    }],
  };
  const { payload, signed } = agentPayload(req, secret);
  console.log('agent floor-set tx, nonce', nonce.toString());
  const outcome = await sendExternalCall(wid, payload);
  const txHash = outcome?.transaction?.hash;
  console.log('tx:', txHash || JSON.stringify(outcome).slice(0, 120));
  let stored = null;
  for (let i = 0; i < 5; i++) {
    await new Promise((r) => setTimeout(r, 3000));
    stored = await storedNonce(wid);
    if (stored) break;
  }
  console.log('stored nonce:', stored, '| consumed exactly:', stored === nonce.toString());
  console.log('credentials:', await import('../src/lib/nep667.ts').then((m) => m.viewJson(wid, 'get_credentials')));

  // 4. Challenge helper sanity: the contract digests sha256(signed) — expose it for the browser flow.
  console.log('challenge length:', requestChallenge(signed).length, '(32 = ok)');
}

const mode = process.argv[2] || 'golden';
if (mode === 'golden') golden();
else if (mode === 'live') await live();
else { console.log('usage: node scripts/test-nep667.mjs [golden|live]'); process.exit(2); }
