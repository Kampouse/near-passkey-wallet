use near_sdk::{AccountId, FunctionError};
use thiserror::Error as ThisError;

use crate::WalletOp;

pub type Result<T, E = Error> = ::core::result::Result<T, E>;

#[derive(Debug, ThisError, FunctionError)]
pub enum Error {
    /// A machine (session-key) request tried to move value. Value transfers
    /// and attached deposits require the passkey-signed path.
    #[error("value actions require the passkey-signed path")]
    ValueRequiresOwner,
    #[error("mandate: contract '{0}' is not allowed for this session")]
    MandateContractNotAllowed(AccountId),
    #[error("mandate: cap exceeded for '{0}'")]
    MandateCapExceeded(String),
    #[error("mandate: value amount unparseable — passkey path required")]
    MandateAmountUnparseable,
    #[error("already executed")]
    AlreadyExecuted,

    #[error("extension '{0}' is already enabled")]
    ExtensionEnabled(AccountId),

    #[error("extension '{0}' is not enabled")]
    ExtensionNotEnabled(AccountId),

    #[error("invalid chain-id")]
    InvalidChainId,

    #[error("expired or from the future")]
    ExpiredOrFuture,

    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid signer_id: {0}")]
    InvalidSignerId(AccountId),

    #[error("insufficient attached deposit")]
    InsufficientDeposit,

    #[error("lockout: signature is disabled and extensions are empty")]
    Lockout,

    #[error("signature is disabled")]
    SignatureDisabled,

    #[error("this signature mode is already set")]
    ThisSignatureModeAlreadySet,

    #[error("session key not found: {0}")]
    SessionKeyNotFound(String),

    #[error("session key expired: {0}")]
    SessionKeyExpired(String),

    #[error("invalid session key: {0}")]
    InvalidSessionKey(String),

    #[error("session op not allowed: {0:?}")]
    SessionOpNotAllowed(WalletOp),

    #[error("session key already exists: {0}")]
    SessionKeyAlreadyExists(String),

    #[error("session TTL too long: requested {requested}s, max is {max}s")]
    SessionTtlTooLong {
        requested: u32,
        max: u32,
    },

    #[error("backup key already set")]
    BackupKeyAlreadySet,

    #[error("no backup key set")]
    NoBackupKeySet,
}
