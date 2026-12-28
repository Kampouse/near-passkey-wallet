#![doc = include_str!(env!("CARGO_PKG_README"))]

#[cfg(any(feature = "arbitrary", test))]
mod arbitrary;
#[cfg(feature = "contract")]
pub mod contract;
mod error;
mod events;
pub mod mandate;
mod nonces;
mod request;
pub mod signature;
mod state;

use std::collections::{BTreeMap, BTreeSet};

use defuse_deadline::Deadline;
use near_sdk::{AccountId, ext_contract};

use crate::signature::RequestMessage;

pub use self::{error::*, events::*, nonces::*, request::*, state::*};

/// Deterministic single-key Wallet Contract.
#[ext_contract(ext_wallet)]
pub trait Wallet {
    /// Executes signed request.
    ///
    /// SHOULD accept ANY attached deposit.
    ///
    /// MUST fail in case where the `signed.request` was not executed
    /// due to various reasons, including:
    ///   * `signed` data is invalid
    ///   * `proof` is invalid
    ///   * signature is disabled
    ///   * nonce is already used
    fn w_execute_signed(&mut self, msg: RequestMessage, proof: String);

    /// Execute request from an enabled extension.
    ///
    /// * SHOULD accept ANY non-zero attached deposit
    /// * MUST panic if zero deposit was attached
    /// * MUST panic if [`predecessor_account_id`](near_sdk::env::predecessor_account_id)
    ///   extension is not enabled
    fn w_execute_extension(&mut self, request: Request);

    /// Returns subwallet_id.
    fn w_subwallet_id(&self) -> u32;

    /// Returns whether authentication by signature is currently allowed.
    fn w_is_signature_allowed(&self) -> bool;

    /// Returns a string representation of the public key or authentication
    /// identity associated with this wallet's singing standard.
    fn w_public_key(&self) -> String;

    /// Returns whether extension with given `account_id` is enabled.
    /// If true, this `account_id` SHOULD be allowed to call
    /// `w_execute_extension()`.
    fn w_is_extension_enabled(&self, account_id: AccountId) -> bool;

    /// Returns a set of enabled extensions. Each returned account
    /// SHOULD be allowed to call `w_execute_extension()`.
    fn w_extensions(&self) -> BTreeSet<AccountId>;

    /// Returns a timeout, i.e. validity timespan for each nonce.
    fn w_timeout_secs(&self) -> u32;

    /// Returns a timestamp when nonces were last cleaned up.
    fn w_last_cleaned_at(&self) -> Deadline;

    /// Executes a request signed by a session key.
    ///
    /// The session key is identified by `session_key_id`, and the
    /// `signature` is a base58-encoded ed25519 signature over `msg.hash()`.
    /// Only "safe" ops are allowed: RemoveExtension, Custom. `AddExtension`
    /// is owner-only: the extension path (`w_execute_extension`) runs
    /// requests without mandate enforcement, so a session key must never
    /// be able to enable one.
    #[payable]
    fn w_execute_session(&mut self, msg: RequestMessage, session_key_id: String, signature: String);

    /// Returns all session keys.
    fn w_session_keys(&self) -> BTreeMap<String, SessionKey>;

    /// Returns a specific session key by ID.
    fn w_session_key(&self, session_key_id: String) -> Option<SessionKey>;

    /// Returns the backup public key if set.
    fn w_backup_key(&self) -> Option<String>;
}
