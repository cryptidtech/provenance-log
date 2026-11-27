#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for the entry and log version rules
//!
//! The current entry version is the only supported version: this suite
//! covers the version constants, entry decoding at the current version,
//! the builder's rejection of unsupported versions, and the wire-patched
//! version-differing entry and log binaries that the decode paths reject
//! with named errors.

use multi_key::{EncodedMultikey, Multikey};
use multi_proof::Multiproof;
use multi_trait::EncodeIntoBuffer;
use multi_vlad::{vlad, Vlad};
use provenance_log::error::{EntryError, LogError};
use provenance_log::{entry, log, Entry, Error, Log, SeqNo, Version};
use std::collections::BTreeMap;

/// Helper function to create a test multikey
fn create_test_key(_hint: &str) -> Multikey {
    EncodedMultikey::try_from(
        "fba2480260874657374206b6579010120cbd87095dc5863fcec46a66a1d4040a73cb329f92615e165096bd50541ee71c0"
    )
    .unwrap()
    .to_inner()
}

/// Helper function to create a test VLAD
///
/// The container payload frames the fixture message, so the message the
/// vlad signs carries the verifier multicontainer form
fn create_test_vlad(key: &Multikey) -> Vlad {
    let message = multi_vlad::verifier_container(b"version-rules-fixture");
    vlad::Builder::default()
        .with_signing_key(key)
        .with_message(&message)
        .try_build()
        .unwrap()
}

/// Builds a current-version test entry the decode paths can round-trip
fn current_entry(_key: &Multikey, vlad: &Vlad) -> Entry {
    entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap()
}

/// Re-encodes `entry` with its wire version replaced by `version`
///
/// The entry wire format is varuint(sigil) then varuint(version); the fixture
/// versions all encode as a single byte, so the patch is in-place.
fn patched_entry_version_bytes(entry: &Entry, version: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = entry.clone().into();
    let mut sigil_prefix = Vec::default();
    u64::from(entry::SIGIL).encode_into_buffer(&mut sigil_prefix);
    let version_index = sigil_prefix.len();
    assert!(
        version < 128,
        "the fixture versions must stay single-byte varints"
    );
    bytes[version_index] = u8::try_from(version).unwrap();
    bytes
}

/// Re-encodes `log` with its wire version replaced by `version`
///
/// The log wire format is varuint(sigil) then varuint(version); the fixture
/// versions all encode as a single byte, so the patch is in-place. The
/// sigil of a log is a multibyte varint, so the helper measures the sigil's
/// encoded prefix rather than assuming an offset.
fn patched_log_version_bytes(log: &Log, version: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = log.clone().into();
    let mut sigil_prefix = Vec::default();
    u64::from(log::SIGIL).encode_into_buffer(&mut sigil_prefix);
    let version_index = sigil_prefix.len();
    assert!(
        version < 128,
        "the fixture versions must stay single-byte varints"
    );
    bytes[version_index] = u8::try_from(version).unwrap();
    bytes
}

#[test]
fn test_version_constants() {
    assert_eq!(Version::CURRENT.as_u64(), 2);
    assert!(Version::CURRENT.is_supported());
    // version 1 was the core-module format: it is no longer a supported
    // version, exactly like any other version-differing number
    assert!(!Version::new(1).is_supported());
    assert!(!Version::new(3).is_supported());
    assert_eq!(entry::ENTRY_VERSION, 2);
    assert_eq!(log::LOG_VERSION, 2);
}

#[test]
fn test_the_entry_builder_rejects_unsupported_versions() {
    for version in [1u64, 3] {
        let result = entry::Builder::default()
            .with_version(Version::new(version))
            .with_vlad(&Vlad::default())
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()));
        assert!(matches!(
            result,
            Err(Error::Entry(EntryError::InvalidVersion(v))) if usize::try_from(version) == Ok(v)
        ));
    }
}

#[test]
fn test_entry_decode_rejects_version_differing_bytes() {
    let ephemeral = create_test_key("ephemeral");
    let vlad = create_test_vlad(&ephemeral);
    let current = current_entry(&ephemeral, &vlad);

    let version_one_bytes = patched_entry_version_bytes(&current, 1);
    let decoded = Entry::try_from(version_one_bytes.as_slice());
    assert!(matches!(
        decoded,
        Err(Error::Entry(EntryError::InvalidVersion(1)))
    ));

    let future_bytes = patched_entry_version_bytes(&current, 3);
    let decoded = Entry::try_from(future_bytes.as_slice());
    assert!(matches!(
        decoded,
        Err(Error::Entry(EntryError::InvalidVersion(3)))
    ));
}

#[test]
fn test_entry_decode_accepts_the_current_version() {
    let ephemeral = create_test_key("ephemeral");
    let vlad = create_test_vlad(&ephemeral);
    let current = current_entry(&ephemeral, &vlad);

    let decoded = Entry::try_from(Vec::from(current).as_slice()).unwrap();
    assert_eq!(decoded.version(), Version::CURRENT);
}

#[test]
fn test_the_log_derives_and_decodes_its_current_version() {
    let ephemeral = create_test_key("ephemeral");
    let vlad = create_test_vlad(&ephemeral);
    let current = current_entry(&ephemeral, &vlad);

    // the log's version is the builder's version: the single supported
    // log version, which decodes back from the wire unchanged
    let built = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default())
        .append_entry(&current)
        .try_build()
        .unwrap();
    assert_eq!(built.version, Version::CURRENT);

    let decoded = Log::try_from(Vec::from(built).as_slice()).unwrap();
    assert_eq!(decoded.version, Version::CURRENT);
}

#[test]
fn test_log_decode_rejects_version_differing_bytes() {
    let ephemeral = create_test_key("ephemeral");
    let vlad = create_test_vlad(&ephemeral);
    let current = current_entry(&ephemeral, &vlad);

    let built = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default())
        .append_entry(&current)
        .try_build()
        .unwrap();

    let version_one_bytes = patched_log_version_bytes(&built, 1);
    let decoded = Log::try_from(version_one_bytes.as_slice());
    assert!(matches!(
        decoded,
        Err(Error::Log(LogError::InvalidVersion(1)))
    ));

    let future_bytes = patched_log_version_bytes(&built, 3);
    let decoded = Log::try_from(future_bytes.as_slice());
    assert!(matches!(
        decoded,
        Err(Error::Log(LogError::InvalidVersion(3)))
    ));
}
