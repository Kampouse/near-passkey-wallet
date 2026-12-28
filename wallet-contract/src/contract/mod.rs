mod impl_;
mod utils;

pub use self::impl_::*;

use std::collections::{BTreeMap, BTreeSet};

use defuse_deadline::Deadline;
use near_sdk::{AccountId, AccountIdRef, FunctionError, env, near};

use crate::{
    Actor, Error, Request, RequestMessage, Result, SessionKey, Wallet, WalletEvent, WalletOp,
    mandate::{Mandate, Spend},
    signature::SigningStandard,
};

#[near]
impl Wallet for Contract {
    #[payable]
    fn w_execute_signed(&mut self, msg: RequestMessage, proof: String) {
        self.execute_signed(msg, &proof)
            .unwrap_or_else(|err| err.panic());
    }

    #[payable]
    fn w_execute_extension(&mut self, request: Request) {
        self.execute_extension(request)
            .unwrap_or_else(|err| err.panic());
    }

    fn w_subwallet_id(&self) -> u32 {
        self.wallet_id
    }

    fn w_is_signature_allowed(&self) -> bool {
        self.is_signature_allowed()
    }

    fn w_public_key(&self) -> String {
        self.public_key.to_string()
    }

    fn w_is_extension_enabled(&self, account_id: AccountId) -> bool {
        self.has_extension(account_id)
    }

    fn w_extensions(&self) -> BTreeSet<AccountId> {
        self.extensions.clone()
    }

    fn w_timeout_secs(&self) -> u32 {
        self.nonces
            .timeout()
            .as_secs()
            .try_into() // it's serialized as u32 in state
            .unwrap_or_else(|_| unreachable!())
    }

    fn w_last_cleaned_at(&self) -> Deadline {
        self.nonces.last_cleaned_at()
    }

    #[payable]
    fn w_execute_session(
        &mut self,
        msg: RequestMessage,
        session_key_id: String,
        signature: String,
    ) {
        self.execute_session(msg, &session_key_id, &signature)
            .unwrap_or_else(|err| err.panic());
    }

    fn w_session_keys(&self) -> BTreeMap<String, SessionKey> {
        self.session_keys.clone()
    }

    fn w_session_key(&self, session_key_id: String) -> Option<SessionKey> {
        self.session_keys.get(&session_key_id).cloned()
    }

    fn w_backup_key(&self) -> Option<String> {
        self.backup_key.as_ref().map(|pk| pk.to_string())
    }
}

/// Mandate observability: the agent's standing allowance and its spend
/// ledger. Clients should read these, not scrape events.
#[near]
impl Contract {
    /// The spending mandate for a session key (None = all value requires
    /// the passkey path).
    pub fn w_mandate(&self, session_key_id: String) -> Option<Mandate> {
        self.mandates.get(&session_key_id).cloned()
    }

    /// What this agent has actually moved within its current window
    /// (third-party outbound only; returns-to-owner are logged but uncapped).
    pub fn w_agent_spend(&self, session_key_id: String) -> Option<Spend> {
        self.mandate_spend.get(&session_key_id).cloned()
    }
}

/// Initialize the contract with a public key (alternative to StateInit).
#[near]
impl Contract {
    #[init]
    pub fn w_init(public_key: String) -> Self {
        let pk: PublicKey = public_key
            .parse()
            .unwrap_or_else(|_| env::panic_str("Failed to parse public key"));
        Self(State::new(pk))
    }
}

impl Contract {
    fn execute_signed(&mut self, msg: RequestMessage, proof: &str) -> Result<()> {
        if !self.is_signature_allowed() {
            return Err(Error::SignatureDisabled);
        }

        // check chain_id
        if msg.chain_id != utils::chain_id() {
            return Err(Error::InvalidChainId);
        }

        // check signer_id
        if msg.signer_id != env::current_account_id() {
            return Err(Error::InvalidSignerId(msg.signer_id));
        }

        // commit the nonce
        self.nonces.commit(msg.nonce, msg.created_at, msg.timeout)?;

        // verify signature - try primary key first, then backup key
        let primary_valid =
            <Self as ContractImpl>::SigningStandard::verify(&msg, &self.public_key, proof);
        let backup_valid = self
            .backup_key
            .as_ref()
            .map(|bk| <Self as ContractImpl>::SigningStandard::verify(&msg, bk, proof))
            .unwrap_or(false);

        if !primary_valid && !backup_valid {
            return Err(Error::InvalidSignature);
        }

        let hash = msg.hash();
        WalletEvent::SignedRequest { hash }.emit();

        self.execute_request(msg.request, &Actor::SignedRequest(hash))
    }

    fn execute_extension(&mut self, request: Request) -> Result<()> {
        if env::attached_deposit().is_zero() {
            return Err(Error::InsufficientDeposit);
        }

        // check whether extension is enabled
        let extension_id = env::predecessor_account_id();
        self.check_extension_enabled(&extension_id)?;

        // maybe cleanup nonces from the storage as best-effort to make it
        // available for further applying wallet-ops below
        self.nonces.check_cleanup();

        self.execute_request(request, &Actor::Extension(extension_id.into()))
    }

    fn execute_session(
        &mut self,
        msg: RequestMessage,
        session_key_id: &str,
        signature: &str,
    ) -> Result<()> {
        // 1. Look up session key
        let session_key = self
            .session_keys
            .get(session_key_id)
            .cloned()
            .ok_or_else(|| Error::SessionKeyNotFound(session_key_id.to_string()))?;

        // 2. Check not expired
        let now = env::block_timestamp();
        if now >= session_key.expires_at {
            return Err(Error::SessionKeyExpired(session_key_id.to_string()));
        }

        // check chain_id
        if msg.chain_id != utils::chain_id() {
            return Err(Error::InvalidChainId);
        }

        // check signer_id
        if msg.signer_id != env::current_account_id() {
            return Err(Error::InvalidSignerId(msg.signer_id));
        }

        // 2.5 VALUE THROUGH THE MANDATE. Session execution (machine keys:
        // cloud DO, any agent-originated key) may only run zero-deposit
        // function calls — UNLESS the owner granted this session a mandate.
        //
        // Deposit-based scanning alone is NOT sufficient: NEP-141 transfers
        // carry the amount in ARGS and only 1 yocto (or, on non-compliant
        // tokens, even 0) attached — proven live 2026-11-03 (tokx moved via
        // a zero-deposit ft_transfer through tier-1). So money-shaped
        // METHODS are value regardless of deposit.
        //
        // With a mandate, value moves are enforced by DIRECTION + LEDGER:
        //   • receiver == this wallet  → return-home: always allowed, logged
        //     (selling a mooning bag home must never be blocked)
        //   • third-party outbound → the contract must be allowlisted, the
        //     amount must be parseable, and the window cap must hold
        //   • unknown/unparseable value → deny (fail-closed, passkey path)
        // No mandate → same as before: every value action requires the
        // passkey path (ValueRequiresOwner).
        self.enforce_mandate(session_key_id, &msg.request.out)?;

        // 3. Commit nonce (reuse existing replay protection)
        self.nonces.commit(msg.nonce, msg.created_at, msg.timeout)?;

        // 4. Verify ed25519 signature
        let msg_hash = msg.hash();

        // Decode the public key from "ed25519:base58..." format
        let pk_bytes = decode_near_ed25519_public_key(&session_key.public_key)
            .ok_or_else(|| Error::InvalidSessionKey(session_key.public_key.clone()))?;

        // Decode the base58 signature
        let sig_vec = decode_base58(signature).ok_or_else(|| Error::InvalidSignature)?;

        if sig_vec.len() != 64 {
            return Err(Error::InvalidSignature);
        }

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&sig_vec);

        if !env::ed25519_verify(&sig_bytes, &msg_hash, &pk_bytes) {
            return Err(Error::InvalidSignature);
        }

        WalletEvent::SignedRequest { hash: msg_hash }.emit();

        // 5. Validate ops are safe for session execution
        ensure_session_ops(&msg.request.ops)?;

        // Execute with session actor
        self.execute_request(msg.request, &Actor::Session(session_key_id.to_string()))
    }

    fn execute_request(&mut self, request: Request, actor: &Actor<'_>) -> Result<()> {
        for op in request.ops {
            self.execute_op(op, actor.as_ref())?;
        }

        if let Some(promise) = request.out.build() {
            promise.detach();
        }

        Ok(())
    }

    fn execute_op(&mut self, op: WalletOp, actor: Actor<'_>) -> Result<()> {
        match op {
            WalletOp::SetSignatureMode { enable } => {
                // Only SignedRequest can set signature mode
                match &actor {
                    Actor::SignedRequest(_) => {}
                    _ => return Err(Error::SessionOpNotAllowed(op)),
                }
                self.set_signature_mode(enable, actor)
            }
            WalletOp::AddExtension { account_id } => self.add_extension(account_id, actor),
            WalletOp::RemoveExtension { account_id } => self.remove_extension(account_id, actor),

            WalletOp::CreateSession {
                session_key_id,
                public_key,
                ttl_secs,
            } => {
                // Only SignedRequest can create sessions
                match &actor {
                    Actor::SignedRequest(_) => {}
                    _ => {
                        return Err(Error::SessionOpNotAllowed(WalletOp::CreateSession {
                            session_key_id: session_key_id.clone(),
                            public_key: public_key.clone(),
                            ttl_secs,
                        }));
                    }
                }
                self.create_session(session_key_id, public_key, ttl_secs, actor)
            }
            WalletOp::RevokeSession { session_key_id } => {
                // Only SignedRequest can revoke sessions
                match &actor {
                    Actor::SignedRequest(_) => {}
                    _ => {
                        return Err(Error::SessionOpNotAllowed(WalletOp::RevokeSession {
                            session_key_id: session_key_id.clone(),
                        }));
                    }
                }
                self.revoke_session(session_key_id, actor)
            }
            WalletOp::RevokeAllSessions => {
                // Only SignedRequest can revoke all sessions
                match &actor {
                    Actor::SignedRequest(_) => {}
                    _ => return Err(Error::SessionOpNotAllowed(WalletOp::RevokeAllSessions)),
                }
                self.revoke_all_sessions(actor)
            }

            WalletOp::SetBackupKey { public_key } => {
                // Only SignedRequest can set backup key
                match &actor {
                    Actor::SignedRequest(_) => {}
                    _ => {
                        return Err(Error::SessionOpNotAllowed(WalletOp::SetBackupKey {
                            public_key: public_key.clone(),
                        }));
                    }
                }
                self.set_backup_key(public_key, actor)
            }

            WalletOp::RemoveBackupKey => {
                // Only SignedRequest can remove backup key
                match &actor {
                    Actor::SignedRequest(_) => {}
                    _ => return Err(Error::SessionOpNotAllowed(WalletOp::RemoveBackupKey)),
                }
                self.remove_backup_key(actor)
            }

            WalletOp::SetMandate {
                session_key_id,
                mandate,
            } => {
                // Only SignedRequest (passkey path) can set standing allowances
                match &actor {
                    Actor::SignedRequest(_) => {}
                    _ => {
                        return Err(Error::SessionOpNotAllowed(WalletOp::SetMandate {
                            session_key_id: session_key_id.clone(),
                            mandate: mandate.clone(),
                        }));
                    }
                }
                if let Some(m) = &mandate {
                    if m.window_secs == 0 {
                        env::panic_str("mandate: window_secs must be > 0");
                    }
                }
                let enabled = mandate.as_ref().map(|m| m.enabled).unwrap_or(false);
                match mandate {
                    Some(m) => {
                        self.mandates.insert(session_key_id.clone(), m);
                    }
                    None => {
                        self.mandates.remove(&session_key_id);
                        // clearing the mandate clears its ledger too
                        self.mandate_spend.remove(&session_key_id);
                    }
                }
                WalletEvent::MandateSet {
                    session_key_id: session_key_id.clone(),
                    enabled,
                    by: actor,
                }
                .emit();
                Ok(())
            }

            WalletOp::Custom { .. } => env::panic_str("custom ops are not supported"),
        }
    }

    fn create_session(
        &mut self,
        session_key_id: String,
        public_key: String,
        ttl_secs: u32,
        actor: Actor<'_>,
    ) -> Result<()> {
        // SECURITY: Cap TTL to 24 hours to limit exposure if session key is compromised
        const MAX_SESSION_TTL_SECS: u32 = 24 * 60 * 60; // 24 hours
        if ttl_secs > MAX_SESSION_TTL_SECS {
            return Err(Error::SessionTtlTooLong {
                requested: ttl_secs,
                max: MAX_SESSION_TTL_SECS,
            });
        }

        // Emit event first to help with debugging
        WalletEvent::SessionCreated {
            session_key_id: session_key_id.clone(),
            public_key: public_key.clone(),
            ttl_secs,
            by: actor,
        }
        .emit();

        // Validate public key format
        if decode_near_ed25519_public_key(&public_key).is_none() {
            return Err(Error::InvalidSessionKey(public_key));
        }

        // Check session key doesn't already exist
        if self.session_keys.contains_key(&session_key_id) {
            return Err(Error::SessionKeyAlreadyExists(session_key_id));
        }

        let now = env::block_timestamp();
        let expires_at = now.saturating_add(ttl_secs as u64 * 1_000_000_000);

        self.session_keys.insert(
            session_key_id.clone(),
            SessionKey {
                public_key,
                created_at: now,
                expires_at,
            },
        );

        // Add the session key as a real NEAR FunctionCall access key
        if let Some(pk_bytes) = decode_near_ed25519_public_key(
            &self.session_keys.get(&session_key_id).unwrap().public_key,
        ) {
            let pk =
                near_sdk::PublicKey::from_parts(near_sdk::CurveType::ED25519, pk_bytes.to_vec())
                    .expect("valid ed25519 public key");
            let receiver_id = env::current_account_id();
            near_sdk::Promise::new(env::current_account_id()).add_access_key_allowance(
                pk,
                near_sdk::Allowance::unlimited(),
                receiver_id,
                "w_execute_session",
            );
        }

        Ok(())
    }

    fn revoke_session(&mut self, session_key_id: String, actor: Actor<'_>) -> Result<()> {
        // Emit event first to help with debugging
        WalletEvent::SessionRevoked {
            session_key_id: session_key_id.clone(),
            by: actor,
        }
        .emit();

        if self.session_keys.remove(&session_key_id).is_none() {
            return Err(Error::SessionKeyNotFound(session_key_id));
        }

        Ok(())
    }

    fn revoke_all_sessions(&mut self, actor: Actor<'_>) -> Result<()> {
        let count = self.session_keys.len();

        // Emit event for auditing
        WalletEvent::AllSessionsRevoked { count, by: actor }.emit();

        self.session_keys.clear();

        Ok(())
    }

    fn set_signature_mode(&mut self, enable: bool, actor: Actor<'_>) -> Result<()> {
        // emit first to help for debugging
        WalletEvent::SignatureModeSet {
            enabled: enable,
            by: actor,
        }
        .emit();

        if self.signature_enabled == enable {
            return Err(Error::ThisSignatureModeAlreadySet);
        }
        self.signature_enabled = enable;

        self.check_lockout()
    }

    fn add_extension(&mut self, account_id: AccountId, actor: Actor<'_>) -> Result<()> {
        // emit first to help for debugging
        WalletEvent::ExtensionAdded {
            account_id: (&account_id).into(),
            by: actor,
        }
        .emit();

        if !self.extensions.insert(account_id.clone()) {
            return Err(Error::ExtensionEnabled(account_id));
        }

        Ok(())
    }

    fn remove_extension(&mut self, account_id: AccountId, actor: Actor<'_>) -> Result<()> {
        // emit first to help for debugging
        WalletEvent::ExtensionRemoved {
            account_id: (&account_id).into(),
            by: actor,
        }
        .emit();

        if !self.extensions.remove(&account_id) {
            return Err(Error::ExtensionNotEnabled(account_id));
        }

        self.check_lockout()
    }

    fn check_extension_enabled(&self, account_id: &AccountIdRef) -> Result<()> {
        if !self.has_extension(account_id) {
            return Err(Error::ExtensionNotEnabled(account_id.to_owned()));
        }
        Ok(())
    }

    fn check_lockout(&self) -> Result<()> {
        if !self.signature_enabled && self.extensions.is_empty() {
            return Err(Error::Lockout);
        }
        Ok(())
    }

    fn set_backup_key(&mut self, public_key: String, actor: Actor<'_>) -> Result<()> {
        // Check if backup key already set
        if self.backup_key.is_some() {
            return Err(Error::BackupKeyAlreadySet);
        }

        // Parse the public key to validate format
        // The State's PubKey generic is already bound to the SigningStandard's PublicKey
        let pk = public_key.parse().map_err(|_| Error::InvalidSignature)?;

        // Emit event for auditing
        WalletEvent::BackupKeySet {
            public_key: public_key.clone(),
            by: actor,
        }
        .emit();

        self.backup_key = Some(pk);

        Ok(())
    }

    fn remove_backup_key(&mut self, actor: Actor<'_>) -> Result<()> {
        // Check if backup key exists
        if self.backup_key.is_none() {
            return Err(Error::NoBackupKeySet);
        }

        // Emit event for auditing
        WalletEvent::BackupKeyRemoved { by: actor }.emit();

        self.backup_key = None;

        Ok(())
    }
}

/// Decode an ed25519 public key from NEAR format "ed25519:base58..." into 32 bytes.
fn decode_near_ed25519_public_key(key: &str) -> Option<[u8; 32]> {
    let parts: Vec<&str> = key.splitn(2, ':').collect();
    if parts.len() != 2 || parts[0] != "ed25519" {
        return None;
    }
    let bytes = bs58::decode(parts[1]).into_vec().ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

/// Decode a base58-encoded string into bytes.
fn decode_base58(s: &str) -> Option<Vec<u8>> {
    bs58::decode(s).into_vec().ok()
}

/// Ops a session key may execute; everything owner-reserved is rejected.
///
/// `AddExtension` is owner-only: `w_execute_extension()` runs the request
/// DAG without mandate enforcement, so a session key that could enable an
/// extension would mint itself an uncapped, permanent execution lane.
/// `RemoveExtension` stays session-allowed: it can only reduce what the
/// wallet trusts, and `check_lockout()` still prevents full lockout.
fn ensure_session_ops(ops: &[WalletOp]) -> Result<()> {
    for op in ops {
        match op {
            WalletOp::RemoveExtension { .. } | WalletOp::Custom { .. } => {}
            WalletOp::AddExtension { .. }
            | WalletOp::CreateSession { .. }
            | WalletOp::RevokeSession { .. }
            | WalletOp::RevokeAllSessions
            | WalletOp::SetSignatureMode { .. }
            | WalletOp::SetBackupKey { .. }
            | WalletOp::RemoveBackupKey
            // a session must never set its own mandate
            | WalletOp::SetMandate { .. } => {
                return Err(Error::SessionOpNotAllowed(op.clone()));
            }
        }
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────
// AGENT MANDATE: standing allowance + spend ledger (§2.5 engine).
// Sim (off-chain) knows what a call WILL move; this is the on-chain
// enforcement of what a session MAY move: direction, allowlist, caps.
// Fail-closed everywhere: unknown contract, unparseable amount, missing
// cap, no mandate → the passkey path is required.
// ─────────────────────────────────────────────────────────────────────────
impl Contract {
    /// Walk the promise DAG and enforce the session's mandate on every
    /// value action. Records spend into the window ledger + emits
    /// AgentValueMoved events (the on-chain "what it has moved" ledger).
    pub(crate) fn enforce_mandate(
        &mut self,
        session_key_id: &str,
        dag: &crate::request::PromiseDAG,
    ) -> Result<()> {
        use crate::request::{PromiseAction, PromiseDAG, PromiseSingle};

        const MONEY_METHODS: &[&str] = &[
            "ft_transfer",
            "ft_transfer_call",
            "withdraw",
            "near_withdraw",
            "ft_withdraw",
            "unwrap",
            "claim",
        ];

        let has_mandate = self
            .mandates
            .get(session_key_id)
            .map(|m| m.enabled)
            .unwrap_or(false);

        // quick exit: nothing valuable anywhere → nothing to enforce
        fn is_money(a: &PromiseAction) -> bool {
            match a.method_name() {
                Some(n) => MONEY_METHODS.contains(&n.to_ascii_lowercase().as_str()),
                None => false,
            }
        }
        fn has_value(actions: &[PromiseAction]) -> bool {
            actions
                .iter()
                .any(|a| a.deposit() > near_sdk::NearToken::from_near(0) || is_money(a))
        }
        fn dag_has_value(d: &PromiseDAG) -> bool {
            d.after.iter().any(dag_has_value)
                || d.then
                    .iter()
                    .any(|ps: &PromiseSingle| has_value(&ps.actions))
        }
        if !dag_has_value(dag) {
            return Ok(());
        }

        // value present: a mandate is REQUIRED (fail-closed, old behavior)
        if !has_mandate {
            return Err(Error::ValueRequiresOwner);
        }

        let wallet = env::current_account_id();
        let now = env::block_timestamp();

        // walk every promise, enforcing per action
        fn walk(
            this: &mut Contract,
            session_key_id: &str,
            wallet: &near_sdk::AccountId,
            now: u64,
            d: &PromiseDAG,
        ) -> Result<()> {
            for ps in &d.then {
                enforce_single(this, session_key_id, wallet, now, ps)?;
            }
            for sub in &d.after {
                walk(this, session_key_id, wallet, now, sub)?;
            }
            Ok(())
        }

        #[allow(clippy::too_many_lines)]
        fn enforce_single(
            this: &mut Contract,
            session_key_id: &str,
            wallet: &near_sdk::AccountId,
            now: u64,
            ps: &PromiseSingle,
        ) -> Result<()> {
            for action in &ps.actions {
                match action {
                    // Plain NEAR transfer: recipient is the promise receiver.
                    PromiseAction::Transfer(t) => {
                        if t.amount == near_sdk::NearToken::from_near(0) {
                            continue;
                        }
                        let to_owner = ps.receiver_id.as_str() == wallet.as_str();
                        if to_owner {
                            WalletEvent::AgentValueMoved {
                                session_key_id: session_key_id.to_string(),
                                token: None,
                                amount: t.amount.as_yoctonear().to_string(),
                                receiver: ps.receiver_id.to_string(),
                                to_owner: true,
                            }
                            .emit();
                            continue;
                        }
                        // third-party native outbound: cap + ledger
                        charge_native_outbound(
                            this,
                            session_key_id,
                            now,
                            t.amount.as_yoctonear(),
                            &ps.receiver_id,
                        )?;
                    }
                    PromiseAction::FunctionCall(fc) => {
                        let name = fc.function_name.to_ascii_lowercase();
                        let money = MONEY_METHODS.contains(&name.as_str());
                        // deposits on non-money calls count as native outbound
                        // (value attached to a call can be lost/swallowed)
                        if !money && fc.deposit == near_sdk::NearToken::from_near(0) {
                            continue;
                        }

                        // NEP-141 transfer: amount + recipient live in args
                        let parsed = if name == "ft_transfer" || name == "ft_transfer_call" {
                            parse_ft_transfer_args(&fc.args)
                        } else {
                            None
                        };

                        let (recipient, amount, is_native_value) = match (&parsed, money) {
                            // ft_transfer family: amount from args, 1-yocto
                            // deposit is protocol noise, not value
                            (Some(p), _) => (p.receiver.clone(), p.amount, false),
                            // unknown money method (withdraw/unwrap/claim…):
                            // direction/amount unknowable → fail-closed
                            (None, true) => {
                                return Err(Error::MandateAmountUnparseable);
                            }
                            // non-money call with deposit: native value out
                            (None, false) => {
                                (ps.receiver_id.clone(), fc.deposit.as_yoctonear(), true)
                            }
                        };

                        let to_owner = recipient.as_str() == wallet.as_str();
                        if to_owner {
                            // return-home: uncapped, logged
                            WalletEvent::AgentValueMoved {
                                session_key_id: session_key_id.to_string(),
                                token: if is_native_value {
                                    None
                                } else {
                                    Some(ps.receiver_id.to_string())
                                },
                                amount: amount.to_string(),
                                receiver: recipient.to_string(),
                                to_owner: true,
                            }
                            .emit();
                            continue;
                        }

                        // third-party outbound
                        let mandate = this
                            .mandates
                            .get(session_key_id)
                            .cloned()
                            .unwrap_or_else(|| unreachable!("checked above"));
                        if !mandate.allowed_contracts.contains(&ps.receiver_id) {
                            return Err(Error::MandateContractNotAllowed(ps.receiver_id.clone()));
                        }
                        if is_native_value {
                            charge_native_outbound(this, session_key_id, now, amount, &recipient)?;
                        } else {
                            let mut spend = this
                                .mandate_spend
                                .get(session_key_id)
                                .cloned()
                                .unwrap_or_default();
                            spend.roll_window(now, mandate.window_secs);
                            // token outbound: per-token cap, token = the
                            // contract being called
                            let cap = mandate
                                .cap_tokens
                                .get(&ps.receiver_id)
                                .copied()
                                .unwrap_or(0);
                            let new_amt = spend
                                .tokens
                                .get(&ps.receiver_id)
                                .copied()
                                .unwrap_or(0)
                                .checked_add(amount)
                                .ok_or(Error::MandateCapExceeded(ps.receiver_id.to_string()))?;
                            if new_amt > cap {
                                return Err(Error::MandateCapExceeded(ps.receiver_id.to_string()));
                            }
                            spend.tokens.insert(ps.receiver_id.clone(), new_amt);
                            this.mandate_spend.insert(session_key_id.to_string(), spend);
                            WalletEvent::AgentValueMoved {
                                session_key_id: session_key_id.to_string(),
                                token: Some(ps.receiver_id.to_string()),
                                amount: amount.to_string(),
                                receiver: recipient.to_string(),
                                to_owner: false,
                            }
                            .emit();
                        }
                    }
                    PromiseAction::StateInit(si) => {
                        // Account creation + deploy (NEP-616): the attached
                        // deposit moves NEAR out of the wallet into the
                        // freshly materialized, attacker-chosen deterministic
                        // account. Enforce it like any other third-party
                        // native outbound: window roll + cap + ledger + event.
                        // The beneficiary is never this wallet (the wallet
                        // account already exists), so there is no return-home
                        // case.
                        if si.deposit == near_sdk::NearToken::from_near(0) {
                            continue;
                        }
                        charge_native_outbound(
                            this,
                            session_key_id,
                            now,
                            si.deposit.as_yoctonear(),
                            &ps.receiver_id,
                        )?;
                    }
                }
            }
            Ok(())
        }

        walk(self, session_key_id, &wallet, now, dag)
    }
}

/// NEP-141 ft_transfer / ft_transfer_call args: {receiver_id, amount, msg?}
pub(crate) struct ParsedFtTransfer {
    pub(crate) receiver: near_sdk::AccountId,
    pub(crate) amount: u128,
}

pub(crate) fn parse_ft_transfer_args(args: &[u8]) -> Option<ParsedFtTransfer> {
    let v: near_sdk::serde_json::Value = near_sdk::serde_json::from_slice(args).ok()?;
    let receiver: near_sdk::AccountId = v.get("receiver_id")?.as_str()?.parse().ok()?;
    let amount_str = v.get("amount")?.as_str()?;
    // raw decimal digits; commas/whitespace normalized away
    // (human_num comma-grouping is a known format — strip, don't reject)
    let normalized: String = amount_str
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ',')
        .collect();
    if normalized.is_empty() || !normalized.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let amount = normalized.parse::<u128>().ok()?;
    Some(ParsedFtTransfer { receiver, amount })
}

/// Charge third-party native outbound against the session's mandate:
/// roll the spend window, cap-check against `cap_native`, persist the
/// ledger entry and emit `AgentValueMoved`. Used by the `Transfer`,
/// deposited `FunctionCall` and `StateInit` arms of `enforce_single`.
fn charge_native_outbound(
    this: &mut Contract,
    session_key_id: &str,
    now: u64,
    amount_yocto: u128,
    receiver: &AccountId,
) -> Result<()> {
    let mut spend = this
        .mandate_spend
        .get(session_key_id)
        .cloned()
        .unwrap_or_default();
    let mandate = this
        .mandates
        .get(session_key_id)
        .cloned()
        .unwrap_or_else(|| unreachable!("checked above"));
    spend.roll_window(now, mandate.window_secs);
    let new_native = spend
        .native
        .checked_add(amount_yocto)
        .ok_or(Error::MandateCapExceeded("native".to_string()))?;
    if new_native > mandate.cap_native {
        return Err(Error::MandateCapExceeded("native".to_string()));
    }
    spend.native = new_native;
    this.mandate_spend.insert(session_key_id.to_string(), spend);
    WalletEvent::AgentValueMoved {
        session_key_id: session_key_id.to_string(),
        token: None,
        amount: amount_yocto.to_string(),
        receiver: receiver.to_string(),
        to_owner: false,
    }
    .emit();
    Ok(())
}

#[cfg(test)]
mod session_ops_gate_tests {
    use super::*;

    #[test]
    fn session_cannot_add_extension() {
        let op = WalletOp::AddExtension {
            account_id: "evil.near".parse().unwrap(),
        };
        assert!(matches!(
            ensure_session_ops(&[op.clone()]),
            Err(Error::SessionOpNotAllowed(_))
        ));
    }

    #[test]
    fn session_can_still_remove_extension_and_run_custom() {
        let ops = [
            WalletOp::RemoveExtension {
                account_id: "old.near".parse().unwrap(),
            },
            WalletOp::Custom {
                args: vec![1, 2, 3],
            },
        ];
        assert!(matches!(ensure_session_ops(&ops), Ok(())));
    }

    #[test]
    fn owner_reserved_ops_are_rejected() {
        let ops = [
            WalletOp::CreateSession {
                session_key_id: "s".to_string(),
                public_key: "ed25519:3v9k".to_string(),
                ttl_secs: 60,
            },
            WalletOp::RevokeSession {
                session_key_id: "s".to_string(),
            },
            WalletOp::RevokeAllSessions,
            WalletOp::SetSignatureMode { enable: false },
            WalletOp::SetBackupKey {
                public_key: "ed25519:3v9k".to_string(),
            },
            WalletOp::RemoveBackupKey,
            WalletOp::SetMandate {
                session_key_id: "s".to_string(),
                mandate: None,
            },
        ];
        for op in &ops {
            assert!(
                matches!(
                    ensure_session_ops(std::slice::from_ref(op)),
                    Err(Error::SessionOpNotAllowed(_))
                ),
                "expected rejection for {op:?}"
            );
        }
    }
}

#[cfg(all(test, feature = "ed25519"))]
mod mandate_enforcement_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use near_sdk::{
        AccountId, GlobalContractId, NearToken,
        state_init::{StateInit, StateInitV1},
        test_utils::VMContextBuilder,
        testing_env,
    };

    use super::*;
    use crate::{PromiseDAG, PromiseSingle};

    const SESSION: &str = "sk1";
    const WALLET_ID: &str = "wallet.near";
    const OTHER_ID: &str = "other.near";

    fn env_setup(now_ns: u64) {
        let mut ctx = VMContextBuilder::new();
        ctx.current_account_id(WALLET_ID.parse().unwrap());
        ctx.predecessor_account_id(OTHER_ID.parse().unwrap());
        ctx.block_timestamp(now_ns);
        testing_env!(ctx.build());
    }

    fn bare_contract() -> Contract {
        Contract(crate::State::new(defuse_crypto::Ed25519PublicKey(
            [0u8; 32],
        )))
    }

    fn contract_with_native_cap(cap_native_yocto: u128) -> Contract {
        let mut contract = bare_contract();
        contract.mandates.insert(
            SESSION.to_string(),
            Mandate {
                enabled: true,
                allowed_contracts: BTreeSet::new(),
                cap_native: cap_native_yocto,
                cap_tokens: BTreeMap::new(),
                window_secs: 60,
            },
        );
        contract
    }

    fn stateinit_dag(deposit_yocto: u128) -> PromiseDAG {
        let receiver: AccountId = OTHER_ID.parse().unwrap();
        PromiseDAG {
            after: Vec::new(),
            then: vec![PromiseSingle::new(receiver).state_init(
                StateInit::V1(StateInitV1::code(GlobalContractId::AccountId(
                    "code.near".parse().unwrap(),
                ))),
                NearToken::from_yoctonear(deposit_yocto),
            )],
        }
    }

    fn transfer_dag(receiver: &str, amount_yocto: u128) -> PromiseDAG {
        let to: AccountId = receiver.parse().unwrap();
        PromiseDAG {
            after: Vec::new(),
            then: vec![PromiseSingle::new(to).transfer(NearToken::from_yoctonear(amount_yocto))],
        }
    }

    fn ledger_native(contract: &Contract) -> Option<u128> {
        contract.mandate_spend.get(SESSION).map(|s| s.native)
    }

    #[test]
    fn stateinit_deposit_over_cap_is_denied() {
        env_setup(1_000_000_000);
        let mut contract = contract_with_native_cap(100);
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(150)),
            Err(Error::MandateCapExceeded(_))
        ));
        // a denied walk must not touch the ledger
        assert_eq!(ledger_native(&contract), None);
    }

    #[test]
    fn stateinit_deposit_accumulates_and_caps() {
        env_setup(1_000_000_000);
        let mut contract = contract_with_native_cap(100);
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(40)),
            Ok(())
        ));
        assert_eq!(ledger_native(&contract), Some(40));
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(40)),
            Ok(())
        ));
        assert_eq!(ledger_native(&contract), Some(80));
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(40)),
            Err(Error::MandateCapExceeded(_))
        ));
        assert_eq!(ledger_native(&contract), Some(80));
    }

    #[test]
    fn stateinit_deposit_requires_mandate() {
        env_setup(1_000_000_000);
        let mut contract = bare_contract();
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(1)),
            Err(Error::ValueRequiresOwner)
        ));
        assert_eq!(ledger_native(&contract), None);
    }

    #[test]
    fn stateinit_zero_deposit_needs_no_mandate() {
        env_setup(1_000_000_000);
        let mut contract = bare_contract();
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(0)),
            Ok(())
        ));
        assert_eq!(ledger_native(&contract), None);
    }

    #[test]
    fn stateinit_window_roll_resets_the_ledger() {
        let t0 = 1_000_000_000;
        env_setup(t0);
        let mut contract = contract_with_native_cap(100);
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(60)),
            Ok(())
        ));
        assert_eq!(ledger_native(&contract), Some(60));
        // 61s later the 60s window expired: the ledger resets, 60 more fits
        env_setup(t0 + 61_000_000_000);
        assert!(matches!(
            contract.enforce_mandate(SESSION, &stateinit_dag(60)),
            Ok(())
        ));
        assert_eq!(ledger_native(&contract), Some(60));
    }

    #[test]
    fn transfer_outbound_is_still_capped() {
        env_setup(1_000_000_000);
        let mut contract = contract_with_native_cap(100);
        assert!(matches!(
            contract.enforce_mandate(SESSION, &transfer_dag(OTHER_ID, 150)),
            Err(Error::MandateCapExceeded(_))
        ));
        assert_eq!(ledger_native(&contract), None);
        assert!(matches!(
            contract.enforce_mandate(SESSION, &transfer_dag(OTHER_ID, 60)),
            Ok(())
        ));
        assert_eq!(ledger_native(&contract), Some(60));
    }

    #[test]
    fn transfer_return_home_is_logged_uncapped() {
        env_setup(1_000_000_000);
        // selling a mooning bag home: receiver == wallet, big amount, small cap
        let mut contract = contract_with_native_cap(100);
        assert!(matches!(
            contract.enforce_mandate(SESSION, &transfer_dag(WALLET_ID, 500)),
            Ok(())
        ));
        // return-home is logged but never charged into the spend ledger
        assert_eq!(ledger_native(&contract), None);
    }
}
