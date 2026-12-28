//! Wire-format guards for the time types persisted by the contract.
//!
//! `Deadline` and `std::time::Duration` have no direct borsh impls; the
//! contract serializes them through the `defuse-borsh-utils` adapters
//! (`TimestampNanoSeconds` / `DurationNanoSeconds`), which encode as
//! little-endian 8-byte integer counts. These tests pin that encoding so a
//! change cannot silently break stored state or request payloads.

use std::time::Duration;

use defuse_borsh_utils::adapters::{As, DurationNanoSeconds, TimestampNanoSeconds};
use defuse_deadline::Deadline;
use near_sdk::borsh::{BorshDeserialize, BorshSerialize, to_vec};

#[derive(BorshSerialize, BorshDeserialize)]
#[borsh(crate = "::near_sdk::borsh")]
struct DeadlineWire {
    #[borsh(
        serialize_with = "As::<TimestampNanoSeconds>::serialize",
        deserialize_with = "As::<TimestampNanoSeconds>::deserialize"
    )]
    deadline: Deadline,
}

#[derive(BorshSerialize, BorshDeserialize)]
#[borsh(crate = "::near_sdk::borsh")]
struct DurationWire {
    #[borsh(
        serialize_with = "As::<DurationNanoSeconds>::serialize",
        deserialize_with = "As::<DurationNanoSeconds>::deserialize"
    )]
    timeout: Duration,
}

#[test]
fn deadline_encodes_as_unix_nanos_i64_le() {
    let wire = DeadlineWire {
        deadline: Deadline::new(chrono::DateTime::from_timestamp(1_778_796_438, 0).unwrap()),
    };

    let bytes = to_vec(&wire).unwrap();
    assert_eq!(
        bytes.len(),
        8,
        "Deadline must encode as an 8-byte i64 of unix nanoseconds"
    );
    let expected = 1_778_796_438_i64 * 1_000_000_000;
    assert_eq!(bytes, expected.to_le_bytes());

    let decoded = DeadlineWire::try_from_slice(&bytes).unwrap();
    assert_eq!(wire.deadline, decoded.deadline);
}

#[test]
fn duration_encodes_as_u64_nanos_le() {
    let wire = DurationWire {
        timeout: Duration::from_secs(300),
    };

    let bytes = to_vec(&wire).unwrap();
    assert_eq!(
        bytes.len(),
        8,
        "Duration must encode as an 8-byte u64 of nanoseconds"
    );
    let expected = 300_u64 * 1_000_000_000;
    assert_eq!(bytes, expected.to_le_bytes());

    let decoded = DurationWire::try_from_slice(&bytes).unwrap();
    assert_eq!(wire.timeout, decoded.timeout);
}
