#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for log creation
//!
//! This test suite covers:
//! - Log builder validation
//! - Single and multi-entry log creation through the container flows
//! - Log appends through the structural gate
//! - Forked logs
//! - Entry builder validation, sequence numbers, and contexts

use multi_key::Multikey;
use multi_proof::Multiproof;
use multi_vlad::Vlad;
use provenance_log::{entry, log, Entry, Op, SeqNo, Value};

mod common;
use common::{
    build_entry, build_genesis, create_test_key, create_test_vlad, get_key_update_op, SUITE,
};

/// Creates a test VLAD with unique data based on hint
///
/// The hint rides the framed fixture payload, so every hint builds a
/// distinct VLCID
fn create_test_vlad_with_hint(key: &Multikey, hint: &str) -> Vlad {
    common::create_test_vlad_with_hint(key, hint.as_bytes())
}

#[test]
fn test_create_empty_log_fails() {
    // A log must have at least one entry
    let vlad = Vlad::default();
    let first_lock = Multiproof::default();

    let result = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .try_build();

    assert!(result.is_err());
}

#[test]
fn test_create_log_with_single_entry() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    // Create a genesis entry with its containers
    let ops = [
        get_key_update_op("/vlad/key", &key),
        get_key_update_op("/keys/primary", &key),
    ];
    let (first_lock, entry) = build_genesis(&vlad, &ops, &key, SUITE, "single entry");

    // Create the log
    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&entry)
        .try_build()
        .unwrap();

    // Verify log structure
    assert_eq!(log.vlad, vlad);
    assert_eq!(log.entries.len(), 1);
    assert_eq!(log.foot, log.head);
    assert_eq!(log.foot, entry.address());
}

#[test]
fn test_create_log_with_multiple_entries() {
    let key1 = create_test_key();
    let key2 = common::test_key(0x11);
    let key3 = common::test_key(0x22);
    let vlad = create_test_vlad(&key1);

    // The genesis entry: the author's keys at the log's key paths
    let ops1 = [
        get_key_update_op("/vlad/key", &key1),
        get_key_update_op("/keys/primary", &key1),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops1, &key1, SUITE, "multiple entries");
    let genesis_link = e1.address();

    // The second entry rotates /keys/primary to key2 and the unlock signs
    // with key1, which the state still publishes
    let e2 = build_entry(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[get_key_update_op("/keys/primary", &key2)],
        std::slice::from_ref(&first_lock),
        &key1,
        SUITE,
    );

    // The third entry rotates /keys/primary to key3 and the unlock signs
    // with key2, which e2's publish makes current
    let e3 = build_entry(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[get_key_update_op("/keys/primary", &key3)],
        std::slice::from_ref(&first_lock),
        &key2,
        SUITE,
    );

    // Create log with all entries
    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .try_build()
        .unwrap();

    // Verify log structure
    assert_eq!(log.entries.len(), 3);
    assert_eq!(log.foot, e1.address());
    assert_eq!(log.head, e3.address());

    // Verify entries are properly linked
    assert_eq!(e2.prev(), e1.address());
    assert_eq!(e3.prev(), e2.address());

    // Verify entry iteration
    let entries: Vec<&Entry> = log.iter().collect();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].seqno(), SeqNo::FIRST);
    assert_eq!(entries[1].seqno(), SeqNo::new(1));
    assert_eq!(entries[2].seqno(), SeqNo::new(2));
}

#[test]
fn test_log_append_entry() {
    let key1 = create_test_key();
    let vlad = create_test_vlad(&key1);

    // The genesis entry: the author's keys at the log's key paths
    let ops1 = [
        get_key_update_op("/vlad/key", &key1),
        get_key_update_op("/keys/primary", &key1),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops1, &key1, SUITE, "append entry");
    let genesis_link = e1.address();

    // Create log with first entry
    let mut log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .try_build()
        .unwrap();

    assert_eq!(log.entries.len(), 1);
    let original_head = log.head.clone();

    // The appended entry accepts the structural gate: it carries no ops,
    // so it publishes nothing and touches no path, and its lock container
    // stays the governing set. The container flow signs its unlock with
    // the key the state still publishes, so the full replay passes too.
    let e2 = build_entry(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[],
        std::slice::from_ref(&first_lock),
        &key1,
        SUITE,
    );
    log.try_append(&e2).unwrap();

    assert_eq!(log.entries.len(), 2);
    assert_eq!(log.foot, e1.address());
    assert_eq!(log.head, e2.address());
    assert_ne!(log.head, original_head);
}

#[test]
fn test_forking_logs() {
    let parent_key = create_test_key();
    let child_key = common::test_key(0x33);

    // Create parent VLAD with unique data
    let parent_vlad = create_test_vlad_with_hint(&parent_key, "parent_log");

    // Create parent log with one entry
    let ops = [
        get_key_update_op("/vlad/key", &parent_key),
        get_key_update_op("/keys/primary", &parent_key),
    ];
    let (first_lock, parent_entry) =
        build_genesis(&parent_vlad, &ops, &parent_key, SUITE, "parent log");

    let parent_log = log::Builder::new()
        .with_vlad(&parent_vlad)
        .with_first_lock(&first_lock)
        .append_entry(&parent_entry)
        .try_build()
        .unwrap();

    // Create child VLAD (fork reference) with unique data
    let child_vlad = create_test_vlad_with_hint(&child_key, "child_log");

    // Create child log with reference to parent
    let child_entry = entry::Builder::default()
        .with_vlad(&child_vlad)
        .with_seqno(SeqNo::FIRST)
        .with_prev(&parent_entry.address()) // Link to parent
        .with_unlock(&Multiproof::default())
        .with_ops(&[
            get_key_update_op("/vlad/key", &child_key),
            get_key_update_op("/keys/primary", &child_key),
            Op::Update(
                "/parent".try_into().unwrap(),
                Value::Data(Vec::from(parent_vlad)),
            ),
        ])
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();

    let child_log = log::Builder::new()
        .with_vlad(&child_vlad)
        .with_first_lock(&Multiproof::default())
        .append_entry(&child_entry)
        .try_build()
        .unwrap();

    // Verify parent and child are different logs
    assert_ne!(parent_log.vlad, child_log.vlad);
    assert_eq!(parent_log.entries.len(), 1);
    assert_eq!(child_log.entries.len(), 1);

    // Verify child references parent
    assert_eq!(child_entry.prev(), parent_entry.address());
}

#[test]
fn test_entry_builder_validation() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    // Missing VLAD should fail
    let result = entry::Builder::default()
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(std::collections::BTreeMap::new()));
    assert!(result.is_err());

    // Missing unlock container should fail
    let result = entry::Builder::default()
        .with_vlad(&vlad)
        .try_build(|_| Ok(std::collections::BTreeMap::new()));
    assert!(result.is_err());

    // Valid entry should succeed
    let result = entry::Builder::default()
        .with_vlad(&vlad)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(std::collections::BTreeMap::new()));
    assert!(result.is_ok());
}

#[test]
fn test_log_builder_validation() {
    let vlad = Vlad::default();
    let first_lock = Multiproof::default();

    // Missing VLAD should fail
    let result = log::Builder::new().with_first_lock(&first_lock).try_build();
    assert!(result.is_err());

    // Missing first lock should fail
    let result = log::Builder::new().with_vlad(&vlad).try_build();
    assert!(result.is_err());

    // Missing entries should fail (even with VLAD and first lock)
    let result = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .try_build();
    assert!(result.is_err());
}

#[test]
fn test_entry_sequence_numbers() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);
    let placeholder = Multiproof::default();

    // First entry should have seqno 0
    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&placeholder)
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    assert_eq!(e1.seqno(), SeqNo::FIRST);

    // Next entry should have seqno 1
    let e2 = entry::Builder::from(&e1)
        .with_unlock(&placeholder)
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    assert_eq!(e2.seqno(), SeqNo::new(1));

    // Next entry should have seqno 2
    let e3 = entry::Builder::from(&e2)
        .with_unlock(&placeholder)
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    assert_eq!(e3.seqno(), SeqNo::new(2));
}

#[test]
fn test_entry_context_calculation() {
    let vlad = Vlad::default();
    let placeholder = Multiproof::default();

    // Single operation context
    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_unlock(&placeholder)
        .with_ops(&[provenance_log::Op::Update(
            "/foo/bar".try_into().unwrap(),
            Value::default(),
        )])
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    assert_eq!(e1.context().to_string(), "/foo/");

    // Multiple operations with common branch
    let e2 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_unlock(&placeholder)
        .with_ops(&[
            provenance_log::Op::Update("/foo/bar".try_into().unwrap(), Value::default()),
            provenance_log::Op::Update("/foo/baz".try_into().unwrap(), Value::default()),
        ])
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    assert_eq!(e2.context().to_string(), "/foo/");

    // Multiple operations with different branches
    let e3 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_unlock(&placeholder)
        .with_ops(&[
            provenance_log::Op::Update("/foo/bar".try_into().unwrap(), Value::default()),
            provenance_log::Op::Update("/baz/qux".try_into().unwrap(), Value::default()),
        ])
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    assert_eq!(e3.context().to_string(), "/");

    // No operations should default to root
    let e4 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_unlock(&placeholder)
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    assert_eq!(e4.context().to_string(), "/");
}
