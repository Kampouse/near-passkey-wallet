# Review guidelines — NEP-667 wallet

Security scenarios for co-reviews, mapped from the OWASP Web Security Testing
Guide (WSTG). Report a violation by naming the scenario id (e.g. WSTG-BUSL).
Silence over noise: only flag what a changed line introduces.

## Business logic (WSTG-BUSL)

- A send may never be retried after an undecidable outcome: only `TxRefused`
  (the contract executed the call and refused it) may fall through from the
  agent rung to the owner rung in useWallet.tsx. `RpcRefusal`, timeouts and
  Unknown outcomes may already be on-chain and must rethrow.
- The expiry invariant `expiryHeight = nonce / 1_000_000n + 200n` is computed
  beside `nextNonce` in nep667.ts and never hand-rolled at a call site.
- External calls go through `sendExternalCall` — never a raw `send_tx`.
- Wallet ids are `0u`-prefixed only; every save/restore path rejects ids that
  fail `startsWith('0u')`.

## Authentication (WSTG-ATHN)

- Completing a login requires an id that starts `0u` whose on-chain existence
  was verified by an RPC query in the same flow — "account exists anywhere"
  is not ownership.
- Passkey challenges are computed from the borsh-encoded request bytes
  (`requestChallenge`); a challenge must never come from outside the request.

## Session management (WSTG-SESS)

- Only `path: 'nep667'` wallets mount a restored session; MPC-era saved state
  must not reach the dashboard.
- localStorage wallet state carries no private key material; agent keys stay
  in IndexedDB, non-extractable. Known exception (scan hsf_d1a486a43a, low,
  by design): the bunker nostr session key lives under `nostr_session_key`
  and syncs to the DO; the per-key sync flag carries only a truncated
  sha256 of the secret, never the secret itself (hsf_6ce28cbf, fixed).

## Configuration (WSTG-CONF)

- Network endpoints come from the nep667.ts constants (`NETWORK`, `RPC_URL`,
  `EXPLORER_URL`, `ACCOUNT_SUFFIX`); no hardcoded `.testnet`/`.near` URLs
  anywhere else, and the deprecated `rpc.testnet.near.org` never reappears.

## API testing (WSTG-APIT)

- Worker routes authorize on a server-side credential, never a body field;
  flag any new endpoint that trusts client-supplied identity.
- Client code never logs or embeds `DEPLOY_TOKEN` / `provision-token` values.

## Input validation (WSTG-INPV)

- dApp-supplied actions map through the explicit NEP-667 action mapper;
  unknown kinds throw, nothing passes through unmapped.
- Amounts arrive as strings and become `BigInt` in the mapper only; no
  `parseFloat` on yocto amounts.

## Accepted / tracked gaps (post-scan triage 2026-12-28)
- Bunker session key lives in localStorage and syncs to the DO
  (hsf_d1a486a43a) — by design, see Configuration section above.
- WebAuthn contract path uses unbound verify(); verify_bound() exists
  in the crate but wiring RP origin/rpId into contract storage requires
  a global-contract republish (44.59 NEAR) — hsf_3836654a residual.
- chrono stays in the wasm graph (RUSTSEC-2026-0543) — no fixed
  version exists upstream; accepted until upstream releases.
- serde_with <3.21 moderate fix blocked by repo rust-toolchain 1.86;
  remaining OSV hits are host/dev-tree only, none in the wasm binary.
