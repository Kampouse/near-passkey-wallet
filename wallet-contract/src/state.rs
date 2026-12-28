use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use near_sdk::{
    AccountId, AccountIdRef, GlobalContractId,
    borsh::{self, BorshDeserialize, BorshSerialize},
    near,
    state_init::{StateInit, StateInitV1},
};

use crate::{
    Nonces,
    mandate::{Mandate, Spend},
};

pub const STATE_KEY: &[u8] = b"";

pub const DEFAULT_WALLET_ID: u32 = 0;

/// A session key allowing limited, temporary access to execute safe ops.
#[near(serializers = [borsh, json])]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKey {
    /// ed25519 public key in NEAR format (e.g. "ed25519:base58...")
    pub public_key: String,
    /// Block timestamp (nanoseconds) when this session key was created
    pub created_at: u64,
    /// Block timestamp (nanoseconds) when this session key expires
    pub expires_at: u64,
}

/// Recommended timeout for production use: `1 hour`.
///
/// NOTE: The longer timeout, the more storage usage in highload environments.
/// **Theoretically**, in order to fit into ZBA limits while sending 1 tx/sec
/// over the timespan of `2 * timeout`, timeout should be at most `15m`.
///
/// However, we should take into account that 30% of used gas is funnelled back
/// to the contract's NEAR balance. Assuming that `w_execute_signed()` method
/// uses at least 2TGas, at the time of writing this converts back to ~30
/// microNear, which is enough to cover storage staking fees for 3 bytes.
///
/// If nonces are generated optimally (i.e. at most
/// [semi-sequentially](crate::ConcurrentNonces)), then each
/// nonce consumes ~2 bits on average. So, each nonce committed in
/// `w_execute_signed()` brings us more NEAR than we would have to reserve for
/// storage staking if we ever exceed ZBA limits.
///
/// As a result, `1h` is an acceptable timeout allowing messages to survive
/// relayer/chain congestion.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60 * 60); // 1h

/// State of the wallet-contract.
#[near(serializers = [borsh])]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State<PubKey> {
    /// Whether authentication by signature is allowed.
    pub signature_enabled: bool,

    /// Subwallet id: enables a single public key to have multiple different
    /// wallet-contracts.
    pub wallet_id: u32,

    /// Public key of the signer (depends on the signature scheme being
    /// being used by the implementation)
    pub public_key: PubKey,

    /// Backup passkey public key (e.g., Ledger FIDO authenticator).
    /// Can sign with same authority as primary passkey.
    /// Only one backup key allowed at a time.
    #[borsh(
        serialize_with = "serialize_backup_key",
        deserialize_with = "deserialize_backup_key"
    )]
    pub backup_key: Option<PubKey>,

    /// Set of used timeout-based nonces.
    #[borsh(
        serialize_with = "serialize_nonces",
        deserialize_with = "deserialize_nonces"
    )]
    pub nonces: Nonces,

    /// A set of enabled extensions.
    pub extensions: BTreeSet<AccountId>,

    /// Session keys for temporary, limited access.
    /// Migrated from old state: defaults to empty if missing during deserialization.
    #[borsh(
        serialize_with = "serialize_session_keys",
        deserialize_with = "deserialize_session_keys"
    )]
    pub session_keys: BTreeMap<String, SessionKey>,

    /// Agent spending mandates per session key.
    /// Migrated from old state: defaults to empty if missing.
    #[borsh(
        serialize_with = "serialize_mandates",
        deserialize_with = "deserialize_mandates"
    )]
    pub mandates: BTreeMap<String, Mandate>,

    /// What each agent has actually moved within its current window.
    /// Migrated from old state: defaults to empty if missing.
    #[borsh(
        serialize_with = "serialize_mandate_spend",
        deserialize_with = "deserialize_mandate_spend"
    )]
    pub mandate_spend: BTreeMap<String, Spend>,
}

fn serialize_mandates<W: near_sdk::borsh::io::Write>(
    map: &BTreeMap<String, Mandate>,
    writer: &mut W,
) -> near_sdk::borsh::io::Result<()> {
    near_sdk::borsh::BorshSerialize::serialize(map, writer)
}

fn deserialize_mandates<R: near_sdk::borsh::io::Read>(
    reader: &mut R,
) -> near_sdk::borsh::io::Result<BTreeMap<String, Mandate>> {
    match near_sdk::borsh::BorshDeserialize::deserialize_reader(reader) {
        Ok(map) => Ok(map),
        Err(_) => Ok(BTreeMap::new()),
    }
}

fn serialize_mandate_spend<W: near_sdk::borsh::io::Write>(
    map: &BTreeMap<String, Spend>,
    writer: &mut W,
) -> near_sdk::borsh::io::Result<()> {
    near_sdk::borsh::BorshSerialize::serialize(map, writer)
}

fn deserialize_mandate_spend<R: near_sdk::borsh::io::Read>(
    reader: &mut R,
) -> near_sdk::borsh::io::Result<BTreeMap<String, Spend>> {
    match near_sdk::borsh::BorshDeserialize::deserialize_reader(reader) {
        Ok(map) => Ok(map),
        Err(_) => Ok(BTreeMap::new()),
    }
}

fn serialize_session_keys<W: near_sdk::borsh::io::Write>(
    map: &BTreeMap<String, SessionKey>,
    writer: &mut W,
) -> near_sdk::borsh::io::Result<()> {
    near_sdk::borsh::BorshSerialize::serialize(map, writer)
}

fn deserialize_session_keys<R: near_sdk::borsh::io::Read>(
    reader: &mut R,
) -> near_sdk::borsh::io::Result<BTreeMap<String, SessionKey>> {
    // Try to deserialize; if it fails (old state without session_keys),
    // return empty map instead of erroring
    match near_sdk::borsh::BorshDeserialize::deserialize_reader(reader) {
        Ok(map) => Ok(map),
        Err(_) => Ok(BTreeMap::new()),
    }
}

fn serialize_backup_key<PubKey: BorshSerialize, W: near_sdk::borsh::io::Write>(
    key: &Option<PubKey>,
    writer: &mut W,
) -> near_sdk::borsh::io::Result<()> {
    near_sdk::borsh::BorshSerialize::serialize(key, writer)
}

use std::sync::atomic::{AtomicU8, Ordering};

/// Byte consumed by `deserialize_backup_key` that turned out NOT to be a
/// backup tag: states written by the original (pre-backup_key) lineage have
/// no backup field at all, so that byte is the first byte of the nonces
/// timeout. Stashed here and replayed by `deserialize_nonces`.
static PENDING_NONCE_PREFIX: AtomicU8 = AtomicU8::new(0xFF);

fn deserialize_backup_key<PubKey: BorshDeserialize, R: near_sdk::borsh::io::Read>(
    reader: &mut R,
) -> near_sdk::borsh::io::Result<Option<PubKey>> {
    let mut tag = [0u8; 1];
    reader.read_exact(&mut tag)?;
    match tag[0] {
        0x00 => Ok(None),
        0x01 => Ok(Some(PubKey::deserialize_reader(reader)?)),
        // Not a backup tag: a lineage state without a backup field. The byte
        // is the nonces timeout's first byte — replay it, backup = None.
        other => {
            PENDING_NONCE_PREFIX.store(other, Ordering::SeqCst);
            Ok(None)
        }
    }
}

/// Reader that yields one stashed byte before delegating.
struct PrefixReader<'a, R: near_sdk::borsh::io::Read> {
    prefix: Option<u8>,
    inner: &'a mut R,
}

impl<R: near_sdk::borsh::io::Read> near_sdk::borsh::io::Read for PrefixReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> near_sdk::borsh::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(b) = self.prefix.take() {
            buf[0] = b;
            return Ok(1);
        }
        self.inner.read(buf)
    }
}

fn serialize_nonces<W: near_sdk::borsh::io::Write>(
    nonces: &Nonces,
    writer: &mut W,
) -> near_sdk::borsh::io::Result<()> {
    near_sdk::borsh::BorshSerialize::serialize(nonces, writer)
}

fn deserialize_nonces<R: near_sdk::borsh::io::Read>(
    reader: &mut R,
) -> near_sdk::borsh::io::Result<Nonces> {
    let pending = PENDING_NONCE_PREFIX.swap(0xFF, Ordering::SeqCst);
    if pending != 0xFF {
        let mut prefixed = PrefixReader {
            prefix: Some(pending),
            inner: reader,
        };
        Nonces::deserialize_reader(&mut prefixed)
    } else {
        Nonces::deserialize_reader(reader)
    }
}

impl<PubKey> State<PubKey> {
    /// Create a default state with given public key.
    #[inline]
    pub const fn new(public_key: PubKey) -> Self {
        Self {
            signature_enabled: true,
            wallet_id: DEFAULT_WALLET_ID,
            public_key,
            backup_key: None,
            nonces: Nonces::new(DEFAULT_TIMEOUT),
            extensions: BTreeSet::new(),
            session_keys: BTreeMap::new(),
            mandates: BTreeMap::new(),
            mandate_spend: BTreeMap::new(),
        }
    }

    /// Set given `subwallet_id` instead of the
    /// [default](`State::DEFAULT_WALLET_ID`) one.
    /// This can be used to derive multiple wallet-contract from a single
    /// public key.
    #[must_use]
    #[inline]
    pub const fn wallet_id(mut self, wallet_id: u32) -> Self {
        self.wallet_id = wallet_id;
        self
    }

    /// Set given `timeout` instead of default the
    /// [default](`State::DEFAULT_TIMEOUT`) one.
    #[must_use]
    #[inline]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.nonces = Nonces::new(timeout);
        self
    }

    /// Enable extensions with given `account_ids`.
    #[must_use]
    #[inline]
    pub fn extensions(
        mut self,
        account_ids: impl IntoIterator<Item = impl Into<AccountId>>,
    ) -> Self {
        self.extensions
            .extend(account_ids.into_iter().map(Into::into));
        self
    }

    /// Returns whether authentication by signature is allowed
    #[inline]
    pub fn is_signature_allowed(&self) -> bool {
        // allow contract to work if it was mistakenly deployed with
        // `!signature_enabled` and empty extensions.
        self.signature_enabled || self.extensions.is_empty()
    }

    /// Returns whether the extension with given `account_id` is enabled.
    #[inline]
    pub fn has_extension(&self, account_id: impl AsRef<AccountIdRef>) -> bool {
        self.extensions.contains(account_id.as_ref())
    }

    /// Returns `data` for [`StateInit`] of Deterministic `AccountId` (NEP-616)
    #[inline]
    pub fn as_storage(&self) -> BTreeMap<Vec<u8>, Vec<u8>>
    where
        PubKey: BorshSerialize,
    {
        [(
            STATE_KEY.to_vec(),
            borsh::to_vec(self).unwrap_or_else(|_| unreachable!()),
        )]
        .into()
    }

    /// Returns [`StateInit`] of Deterministic `AccountId` (NEP-616).
    #[inline]
    pub fn state_init(&self, code: GlobalContractId) -> StateInit
    where
        PubKey: BorshSerialize,
    {
        StateInit::V1(StateInitV1 {
            code,
            data: self.as_storage(),
        })
    }
}
