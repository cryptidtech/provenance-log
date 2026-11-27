#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for key-value store operations
//!
//! This test suite covers:
//! - Update operations
//! - Delete operations
//! - Noop operations
//! - Nested branch operations
//! - Key-value state after applying entries

use multi_proof::Multiproof;
use multi_vlad::Vlad;
use provenance_log::{entry, Entry, Kvp, Op, SeqNo, Value};
use std::collections::BTreeMap;

mod common;
use common::kvp_get;

/// Staged entries carry the placeholder unlock container: these tests
/// exercise the pair store's bookkeeping alone, so the entries carry no
/// signed evidence
fn kv_entry(ops: &[Op]) -> Entry {
    let vlad = Vlad::default();
    entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(ops)
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap()
}

/// Applies one entry's mutations to the pair store
fn apply<'a>(kvp: &mut Kvp<'a>, entry: &'a Entry) {
    kvp.set_entry(entry).unwrap();
    kvp.apply_entry_ops(entry).unwrap();
}

#[test]
fn test_update_operations() {
    // Create entry with update operations
    let entry = kv_entry(&[
        Op::Update("/foo".try_into().unwrap(), Value::Str("bar".to_string())),
        Op::Update("/baz".try_into().unwrap(), Value::Str("qux".to_string())),
        Op::Update("/count".try_into().unwrap(), Value::Data(vec![0, 1, 2, 3])),
    ]);

    // Apply operations to KVP
    let mut kvp = Kvp::default();
    apply(&mut kvp, &entry);

    // Verify state
    assert_eq!(kvp.len(), 3);
    let items: Vec<(&provenance_log::Key, &Value)> = kvp.iter().collect();
    assert_eq!(items.len(), 3);

    // Verify specific values
    assert_eq!(
        kvp_get(&kvp, "/foo").unwrap(),
        &Value::Str("bar".to_string())
    );
    assert_eq!(
        kvp_get(&kvp, "/baz").unwrap(),
        &Value::Str("qux".to_string())
    );
    assert_eq!(
        kvp_get(&kvp, "/count").unwrap(),
        &Value::Data(vec![0, 1, 2, 3])
    );
}

#[test]
fn test_delete_operations() {
    // Create first entry with updates
    let e1 = kv_entry(&[
        Op::Update("/foo".try_into().unwrap(), Value::Str("bar".to_string())),
        Op::Update("/baz".try_into().unwrap(), Value::Str("qux".to_string())),
        Op::Update("/keep".try_into().unwrap(), Value::Str("me".to_string())),
    ]);

    // Apply first entry
    let mut kvp = Kvp::default();
    apply(&mut kvp, &e1);
    assert_eq!(kvp.len(), 3);

    // Create second entry with deletes
    let e2 = entry::Builder::from(&e1)
        .with_ops(&[
            Op::Delete("/foo".try_into().unwrap()),
            Op::Delete("/baz".try_into().unwrap()),
        ])
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    // Apply second entry
    apply(&mut kvp, &e2);

    // Verify deletions
    assert_eq!(kvp.len(), 1);
    assert!(kvp_get(&kvp, "/foo").is_none());
    assert!(kvp_get(&kvp, "/baz").is_none());
    assert_eq!(
        kvp_get(&kvp, "/keep").unwrap(),
        &Value::Str("me".to_string())
    );
}

#[test]
fn test_noop_operations() {
    // Create entry with noop operations
    let entry = kv_entry(&[
        Op::Update("/foo".try_into().unwrap(), Value::Str("bar".to_string())),
        Op::Noop("/bar".try_into().unwrap()),
        Op::Update("/baz".try_into().unwrap(), Value::Str("qux".to_string())),
        Op::Noop("/qux".try_into().unwrap()),
    ]);

    // Apply operations
    let mut kvp = Kvp::default();
    apply(&mut kvp, &entry);

    // Verify noop doesn't affect state
    assert_eq!(kvp.len(), 2); // Only the two updates
    assert!(kvp_get(&kvp, "/foo").is_some());
    assert!(kvp_get(&kvp, "/baz").is_some());
    assert!(kvp_get(&kvp, "/bar").is_none()); // Noop doesn't create entries
    assert!(kvp_get(&kvp, "/qux").is_none());
}

#[test]
fn test_nested_branch_operations() {
    // Create entry with nested operations
    let entry = kv_entry(&[
        Op::Update(
            "/app/config/host".try_into().unwrap(),
            Value::Str("localhost".to_string()),
        ),
        Op::Update(
            "/app/config/port".try_into().unwrap(),
            Value::Str("8080".to_string()),
        ),
        Op::Update(
            "/app/data/users/alice".try_into().unwrap(),
            Value::Str("alice@example.com".to_string()),
        ),
        Op::Update(
            "/app/data/users/bob".try_into().unwrap(),
            Value::Str("bob@example.com".to_string()),
        ),
        Op::Update(
            "/system/version".try_into().unwrap(),
            Value::Str("1.0.0".to_string()),
        ),
    ]);

    // Apply operations
    let mut kvp = Kvp::default();
    apply(&mut kvp, &entry);

    // Verify nested structure
    assert_eq!(kvp.len(), 5);

    // Verify /app/config branch
    assert_eq!(
        kvp_get(&kvp, "/app/config/host").unwrap(),
        &Value::Str("localhost".to_string())
    );

    // Verify /app/data/users branch
    assert_eq!(
        kvp_get(&kvp, "/app/data/users/alice").unwrap(),
        &Value::Str("alice@example.com".to_string())
    );

    // Verify /system branch
    assert_eq!(
        kvp_get(&kvp, "/system/version").unwrap(),
        &Value::Str("1.0.0".to_string())
    );
}

#[test]
fn test_update_overwrites_existing_value() {
    // Create first entry
    let e1 = kv_entry(&[Op::Update(
        "/counter".try_into().unwrap(),
        Value::Str("1".to_string()),
    )]);

    let mut kvp = Kvp::default();
    apply(&mut kvp, &e1);

    // Verify initial value
    assert_eq!(
        kvp_get(&kvp, "/counter").unwrap(),
        &Value::Str("1".to_string())
    );

    // Create second entry that updates the value
    let e2 = entry::Builder::from(&e1)
        .with_ops(&[Op::Update(
            "/counter".try_into().unwrap(),
            Value::Str("2".to_string()),
        )])
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    apply(&mut kvp, &e2);

    // Verify updated value
    assert_eq!(kvp.len(), 1); // Still only one entry
    assert_eq!(
        kvp_get(&kvp, "/counter").unwrap(),
        &Value::Str("2".to_string())
    );
}

#[test]
fn test_kvp_undo_functionality() {
    // Create first entry
    let e1 = kv_entry(&[Op::Update(
        "/foo".try_into().unwrap(),
        Value::Str("bar".to_string()),
    )]);

    let mut kvp = Kvp::default();
    assert_eq!(kvp.undo_len(), 0);

    // Apply first entry
    apply(&mut kvp, &e1);
    assert_eq!(kvp.len(), 1);
    assert_eq!(kvp.undo_len(), 1);

    // Create second entry
    let e2 = entry::Builder::from(&e1)
        .with_ops(&[Op::Update(
            "/baz".try_into().unwrap(),
            Value::Str("qux".to_string()),
        )])
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    // Apply second entry
    apply(&mut kvp, &e2);
    assert_eq!(kvp.len(), 2);
    assert_eq!(kvp.undo_len(), 2);

    // Undo second entry
    let seqno = kvp.undo_entry().unwrap();
    assert_eq!(seqno, Some(SeqNo::FIRST));
    assert_eq!(kvp.len(), 1);
    assert_eq!(kvp.undo_len(), 1);
    assert!(kvp_get(&kvp, "/foo").is_some());
    assert!(kvp_get(&kvp, "/baz").is_none());

    // Undo first entry
    let seqno = kvp.undo_entry().unwrap();
    assert_eq!(seqno, None);
    assert_eq!(kvp.len(), 0);
    assert_eq!(kvp.undo_len(), 0);
}

#[test]
fn test_multiple_operations_on_same_key() {
    // Create entry with multiple operations on same key
    let entry = kv_entry(&[
        Op::Update("/counter".try_into().unwrap(), Value::Str("1".to_string())),
        Op::Update("/counter".try_into().unwrap(), Value::Str("2".to_string())),
        Op::Update("/counter".try_into().unwrap(), Value::Str("3".to_string())),
    ]);

    // Apply operations
    let mut kvp = Kvp::default();
    apply(&mut kvp, &entry);

    // Last write wins
    assert_eq!(kvp.len(), 1);
    assert_eq!(
        kvp_get(&kvp, "/counter").unwrap(),
        &Value::Str("3".to_string())
    );
}

#[test]
fn test_nil_value_handling() {
    // Create entry with Nil value
    let entry = kv_entry(&[
        Op::Update("/foo".try_into().unwrap(), Value::Str("bar".to_string())),
        Op::Update("/nil_key".try_into().unwrap(), Value::Nil),
    ]);

    // Apply operations
    let mut kvp = Kvp::default();
    apply(&mut kvp, &entry);

    // Verify Nil value is stored
    assert_eq!(kvp.len(), 2);
    assert!(kvp_get(&kvp, "/foo").is_some());

    // The nil value stays a nil value in the pair store, and the run
    // contexts serve it as the empty byte string
    assert!(matches!(kvp_get(&kvp, "/nil_key").unwrap(), Value::Nil));
    assert_eq!(kvp_get(&kvp, "/nil_key").unwrap().as_ref(), []);
}

#[test]
fn test_data_value_types() {
    // Create entry with different data types
    let entry = kv_entry(&[
        Op::Update(
            "/string".try_into().unwrap(),
            Value::Str("text data".to_string()),
        ),
        Op::Update(
            "/binary".try_into().unwrap(),
            Value::Data(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        ),
        Op::Update("/empty_data".try_into().unwrap(), Value::Data(vec![])),
    ]);

    // Apply operations
    let mut kvp = Kvp::default();
    apply(&mut kvp, &entry);

    // Verify different value types
    assert_eq!(kvp.len(), 3);

    assert_eq!(
        kvp_get(&kvp, "/string").unwrap(),
        &Value::Str("text data".to_string())
    );
    assert_eq!(
        kvp_get(&kvp, "/binary").unwrap(),
        &Value::Data(vec![0xDE, 0xAD, 0xBE, 0xEF])
    );
    assert_eq!(kvp_get(&kvp, "/empty_data").unwrap(), &Value::Data(vec![]));
}

#[test]
fn test_kvp_state_progression() {
    let mut kvp = Kvp::default();

    // Entry 1: Initialize some values
    let e1 = kv_entry(&[
        Op::Update("/a".try_into().unwrap(), Value::Str("1".to_string())),
        Op::Update("/b".try_into().unwrap(), Value::Str("2".to_string())),
    ]);

    apply(&mut kvp, &e1);
    assert_eq!(kvp.len(), 2);

    // Entry 2: Update one, delete one, add one
    let e2 = entry::Builder::from(&e1)
        .with_ops(&[
            Op::Update("/a".try_into().unwrap(), Value::Str("updated".to_string())),
            Op::Delete("/b".try_into().unwrap()),
            Op::Update("/c".try_into().unwrap(), Value::Str("3".to_string())),
        ])
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    apply(&mut kvp, &e2);
    assert_eq!(kvp.len(), 2); // a and c, b deleted

    // Entry 3: Add more values
    let e3 = entry::Builder::from(&e2)
        .with_ops(&[
            Op::Update("/d".try_into().unwrap(), Value::Str("4".to_string())),
            Op::Update("/e".try_into().unwrap(), Value::Str("5".to_string())),
        ])
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    apply(&mut kvp, &e3);
    assert_eq!(kvp.len(), 4); // a, c, d, e

    // Verify final state
    assert_eq!(
        kvp_get(&kvp, "/a").unwrap(),
        &Value::Str("updated".to_string())
    );
    assert!(kvp_get(&kvp, "/b").is_none());
    assert!(kvp_get(&kvp, "/c").is_some());
    assert!(kvp_get(&kvp, "/d").is_some());
    assert!(kvp_get(&kvp, "/e").is_some());
}
