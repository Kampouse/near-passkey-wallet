//! Agent spending mandate: standing allowance + spend ledger.
//!
//! "The agent is a blind kid; the human sets how much it may move."
//! A Mandate lets a session key move value WITHIN bounds — everything else
//! still requires the passkey-signed path (the owner). Two ledgers, two
//! directions:
//!   • outbound to third parties → capped per token + native, allowlisted
//!     per contract, fail-closed (unknown/unparseable = deny)
//!   • returns to owner (receiver = this wallet) → always allowed, logged
//!     (selling a mooning shitcoin home is never blocked; it's the system's
//!     preferred direction)

use std::collections::{BTreeMap, BTreeSet};

use near_sdk::{AccountId, near};

/// Standing allowance for a session key ("pocket money with rules").
#[near(serializers = [borsh, json])]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mandate {
    /// Master switch. `false` = behave exactly like pre-mandate contract
    /// (all value requires the passkey path).
    pub enabled: bool,

    /// Contracts the agent may move value THROUGH (token contracts, DEXes).
    /// Fail-closed: a contract not listed here can never carry third-party
    /// outbound value from this session.
    pub allowed_contracts: BTreeSet<AccountId>,

    /// Max third-party native outbound per window, in yoctoNEAR.
    pub cap_native: u128,

    /// Token contract → max third-party outbound per window, in token units.
    pub cap_tokens: BTreeMap<AccountId, u128>,

    /// Window length in seconds (spend resets each window).
    pub window_secs: u64,
}

/// What an agent has actually moved within the current window.
/// Ledger = what it HAS moved; cap = what it MAY move.
#[near(serializers = [borsh, json])]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Spend {
    /// Block timestamp (nanoseconds) when the current window started.
    pub window_start: u64,
    /// Native NEAR moved to third parties this window (yocto).
    pub native: u128,
    /// Token contract → units moved to third parties this window.
    pub tokens: BTreeMap<AccountId, u128>,
}

impl Spend {
    /// Roll the window if it expired. Returns `true` if reset happened.
    pub fn roll_window(&mut self, now_ns: u64, window_secs: u64) -> bool {
        let window_ns = (window_secs as u128) * 1_000_000_000u128;
        if now_ns.saturating_sub(self.window_start) as u128 >= window_ns {
            *self = Spend {
                window_start: now_ns,
                native: 0,
                tokens: BTreeMap::new(),
            };
            true
        } else {
            false
        }
    }
}

// Fuzz support: WalletOp derives Arbitrary under `test`/`arbitrary`.
// Mandate/Spend get simple deterministic impls (empty sets) — fuzzing the
// mandate struct itself isn't the point; the ops enum must compile.
#[cfg(any(feature = "arbitrary", test))]
mod arbitrary_impls {
    use super::*;
    use arbitrary::{Arbitrary, Unstructured};

    impl<'a> Arbitrary<'a> for Mandate {
        fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
            Ok(Self {
                enabled: bool::arbitrary(u)?,
                allowed_contracts: BTreeSet::new(),
                cap_native: u128::arbitrary(u)?,
                cap_tokens: BTreeMap::new(),
                window_secs: u64::arbitrary(u)?.max(1),
            })
        }
        #[inline]
        fn size_hint(_depth: usize) -> (usize, Option<usize>) {
            (1, None)
        }
    }

    impl<'a> Arbitrary<'a> for Spend {
        fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
            Ok(Self {
                window_start: u64::arbitrary(u)?,
                native: u128::arbitrary(u)?,
                tokens: BTreeMap::new(),
            })
        }
        #[inline]
        fn size_hint(_depth: usize) -> (usize, Option<usize>) {
            (1, None)
        }
    }
}

#[cfg(all(test, feature = "contract"))]
mod tests {
    use super::*;

    #[test]
    fn parse_ft_transfer_args_valid() {
        let args = br#"{"receiver_id":"kampy.testnet","amount":"1000000"}"#;
        let p = crate::contract::parse_ft_transfer_args(args).expect("should parse");
        assert_eq!(p.receiver.as_str(), "kampy.testnet");
        assert_eq!(p.amount, 1_000_000);
    }

    #[test]
    fn parse_ft_transfer_args_comma_grouped() {
        // human_num comma grouping — parsers normalize
        let args = br#"{"receiver_id":"kampy.testnet","amount":"1,000,000"}"#;
        let p = crate::contract::parse_ft_transfer_args(args).expect("commas normalize");
        assert_eq!(p.amount, 1_000_000);
    }

    #[test]
    fn parse_ft_transfer_args_rejects_non_numeric_amount() {
        let args = br#"{"receiver_id":"kampy.testnet","amount":"all"}"#;
        assert!(crate::contract::parse_ft_transfer_args(args).is_none());
    }

    #[test]
    fn parse_ft_transfer_args_rejects_missing_fields() {
        assert!(crate::contract::parse_ft_transfer_args(br#"{}"#).is_none());
        assert!(
            crate::contract::parse_ft_transfer_args(br#"{"receiver_id":"kampy.testnet"}"#)
                .is_none()
        );
    }

    #[test]
    fn parse_ft_transfer_args_rejects_bad_receiver() {
        let args = br#"{"receiver_id":"not an account!!","amount":"1"}"#;
        assert!(crate::contract::parse_ft_transfer_args(args).is_none());
    }

    #[test]
    fn spend_window_rolls_when_expired() {
        let mut s = Spend {
            window_start: 1_000_000_000,
            native: 500,
            tokens: BTreeMap::new(),
        };
        // window 60s → expired at +61s
        assert!(s.roll_window(1_000_000_000 + 61_000_000_000, 60));
        assert_eq!(s.native, 0);
        assert_eq!(s.window_start, 1_000_000_000 + 61_000_000_000);
    }

    #[test]
    fn spend_window_persists_when_active() {
        let mut s = Spend {
            window_start: 1_000_000_000,
            native: 500,
            tokens: BTreeMap::new(),
        };
        assert!(!s.roll_window(1_000_000_000 + 59_000_000_000, 60));
        assert_eq!(s.native, 500);
    }
}
