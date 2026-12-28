# Global contract migration (NEP-496) — killing the relay's per-wallet FAK

Outcome of hermes-security scan `scan_bc936b6822dedcff4ad30607` finding #9:
the relay (gork-agent.testnet) kept a **full-access key on every provisioned
wallet** because per-account deploys/upgrades needed it. With the global
contract, no per-wallet deploy rights are ever needed:

- **Provisioning** — the account is created via the testnet helper, then one
  `UseGlobalContract`-by-code-hash action makes it run the shared wallet code.
- **Upgrades** — the publisher redeploys the global code once (gated
  `/deploy-global-contract`). No per-wallet `/upgrade-wallet`, ever.
- **Final key state per wallet** — exactly two keys: the user's passkey (FAK)
  and the relay's scoped function-call key (`w_execute_signed`,
  `w_execute_session`). Full-access keys of the relay: none.

## Phase status

### Phase 0 — one-time global deploy (operator, needs DEPLOY_TOKEN)
```bash
curl -X POST https://near-wallet-relay.kj95hgdgnn.workers.dev/deploy-global-contract \
  -H "Authorization: Bearer $DEPLOY_TOKEN" -H 'Content-Type: application/json' -d '{}'
```
Returns `code_hash`. `/create-wallet-global` now auto-resolves the same hash
(SHA-256 of the pinned pages.dev wasm), so no hash configuration is needed —
but the deploy itself must happen once before any provisioning can succeed
(on-chain `UseGlobalContract` fails if the hash was never published).

### Phase 1 — /create-wallet-global FAK lifecycle (DONE, this change)
- `code_hash` auto-resolves from the pinned wasm (`auto` was a stub before).
- New final step: relay signs `DeleteKey` of its own temporary FAK
  (self-deleting tx — allowed; signature verifies before actions apply).
- Rate-limited (3 / 5 min / IP), name validation kept, still public (no
  token — the SPA can't hold one).
- Residual (accepted, testnet): an anonymous caller can install the relay's
  scoped FC key onto an account they own — method-locked to the two wallet
  entrypoints, on-chain session checks still apply, rate limit bounds volume.
- Dead second `/deploy-global-contract` handler removed (unreachable route).
- `/create-root` rate-limited (legacy path — see Phase 2).

### Phase 2 — factory deprecation (DECIDED: deprecate)
Factory source (`pwallet-factory.kampy.testnet`) is not on this machine and
not on GitHub — not recoverable cheaply. The SPA's live provisioning path
doesn't use it anyway:

- Screens provision via `useWallet.tsx` → `src/lib/nep667.ts provisionWallet`
  → **bunker-do** `/provision` (state_init + fund) — a separate worker with
  its own key handling. Global-contract swap there = **Phase 2b, separate
  review** (same pattern: create → UseGlobalContract → delete provisioning
  FAK; its create flow needs its own audit before touching).
- `src/lib/near.ts` `createSubaccountWallet`/`createRootWallet` are legacy
  and unreferenced by screens (only re-exported from `lib/index.ts`).
  Left as-is; candidates for deletion in a cleanup pass.

### Phase 2b — bunker-do /provision (SEPARATE WORK)
`https://bunker-do.kj95hgdgnn.workers.dev/provision` creates + funds the
NEP-655 wallet from `state_init_b64`. If its create batch embeds per-account
contract code, the same UseGlobalContract swap applies — needs a read of
`~/dev/bunker-do/src/near.ts` create helpers before deciding. Not touched in
this migration.

### Phase 3 — retire the per-account deploy surface (after Phase 0 + soak)
- `/upgrade-wallet`, `/deploy-wallet`, `/create-subaccount`: obsolete for
  global wallets (upgrades happen globally; provisioning goes through
  `/create-wallet-global` / bunker-do). Remove from the worker once nothing
  calls them (scripts still reference some — sweep first).
- `buildGlobalDeployTx` helper: orphaned by the dead-handler removal if
  unused elsewhere — check on cleanup pass.

### Phase 4 — existing wallets (DECIDED: recreate)
Old per-account wallets keep per-account code + relay FAK. Testnet: cheapest
correct move is recreate through the new flow. Alternative (kept in reserve):
gated one-shot `DeleteKey` sweep script per account.

## Verification checklist (per new provisioning run)
1. `near keys <account>` → exactly 2 keys (user passkey FAK + relay FC key).
2. Response contains `delete_fak_tx` with a success receipt.
3. `near view-state` / first `w_public_key` call works (global code runs).
