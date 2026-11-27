#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Property-based tests for Log
//!
//! Tests:
//! - Log structure properties (foot, head, entry order, iteration)

use multi_proof::Multiproof;
use multi_trait::Null as _;
use multi_vlad::Vlad;
use provenance_log::{entry, log, Entry, Log};
use std::collections::BTreeMap;

fn placeholder_entry(vlad: &Vlad) -> Entry {
    entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(provenance_log::SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap()
}

fn placeholder_chain(vlad: &Vlad, count: usize) -> Vec<Entry> {
    let first = placeholder_entry(vlad);
    let mut chain = vec![first];
    for _ in 1..count {
        chain.push(
            entry::Builder::from(chain.last().unwrap())
                .with_unlock(&Multiproof::default())
                .try_build(|_| Ok(BTreeMap::new()))
                .unwrap(),
        );
    }
    chain
}

#[test]
fn test_log_entry_order_preserved() {
    // Property: log iteration should preserve entry sequence order
    let vlad = Vlad::default();
    let chain = placeholder_chain(&vlad, 4);

    // Create log with entries
    let mut builder = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default());
    for entry in &chain {
        builder = builder.append_entry(entry);
    }
    let log = builder.try_build().unwrap();

    // Collect entries in iteration order
    let entries: Vec<&Entry> = log.iter().collect();

    // Property: entries should be ordered by sequence number
    assert_eq!(entries.len(), 4);
    for i in 0..entries.len() - 1 {
        assert!(entries[i].seqno() < entries[i + 1].seqno());
    }

    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(entry.seqno().as_u64(), index as u64);
    }
}

#[test]
fn test_log_foot_head_relationship() {
    // Property: foot should be first entry, head should be last entry
    let vlad = Vlad::default();
    let chain = placeholder_chain(&vlad, 2);
    let (e0, e1) = (&chain[0], &chain[1]);

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default())
        .append_entry(e0)
        .append_entry(e1)
        .try_build()
        .unwrap();

    // Property: foot is first, head is last
    assert_eq!(log.foot, e0.address());
    assert_eq!(log.head, e1.address());

    let entries: Vec<&Entry> = log.iter().collect();
    assert_eq!(entries.first().unwrap().address(), log.foot);
    assert_eq!(entries.last().unwrap().address(), log.head);
}

#[test]
fn test_log_single_entry_foot_equals_head() {
    // Property: log with single entry should have foot == head
    let vlad = Vlad::default();
    let entry = placeholder_entry(&vlad);

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default())
        .append_entry(&entry)
        .try_build()
        .unwrap();

    // Property: single entry log has foot == head
    assert_eq!(log.foot, log.head);
    assert_eq!(log.foot, entry.address());
}

#[test]
fn test_log_serialization_roundtrip() {
    // Property: serialized log should deserialize to equivalent log
    let vlad = Vlad::default();
    let chain = placeholder_chain(&vlad, 2);

    let mut builder = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default());
    for entry in &chain {
        builder = builder.append_entry(entry);
    }
    let original = builder.try_build().unwrap();

    // Serialize and deserialize
    let serialized: Vec<u8> = original.clone().into();
    let deserialized = Log::try_from(serialized.as_slice()).unwrap();

    // Property: roundtrip preserves structure
    assert_eq!(original.vlad, deserialized.vlad);
    assert_eq!(original.head, deserialized.head);
    assert_eq!(original.foot, deserialized.foot);
    assert_eq!(original.entries.len(), deserialized.entries.len());
}

#[test]
fn test_log_entries_map_contains_all_entries() {
    // Property: entries map should contain exactly the entries added
    let vlad = Vlad::default();
    let chain = placeholder_chain(&vlad, 3);

    let mut builder = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default());
    for entry in &chain {
        builder = builder.append_entry(entry);
    }
    let log = builder.try_build().unwrap();

    // Property: all entries are in the map
    assert_eq!(log.entries.len(), 3);
    for entry in &chain {
        assert!(log.entries.contains_key(&entry.address()));
    }
}

#[test]
fn test_log_clone_equivalence() {
    // Property: cloned log should be equivalent to original
    let vlad = Vlad::default();
    let entry = placeholder_entry(&vlad);

    let original = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default())
        .append_entry(&entry)
        .try_build()
        .unwrap();

    let cloned = original.clone();

    // Property: all observable properties should be equal
    assert_eq!(original.vlad, cloned.vlad);
    assert_eq!(original.head, cloned.head);
    assert_eq!(original.foot, cloned.foot);
    assert_eq!(original.entries.len(), cloned.entries.len());
    assert_eq!(original.version, cloned.version);
}

#[test]
fn test_log_builder_preserves_vlad() {
    // Property: log should preserve the VLAD identity
    let vlad = Vlad::default();
    let entry = placeholder_entry(&vlad);

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default())
        .append_entry(&entry)
        .try_build()
        .unwrap();

    // Property: VLAD is preserved
    assert_eq!(log.vlad, vlad);
    assert_eq!(log.vlad, entry.vlad());
}

#[test]
fn test_log_iteration_count_matches_entries_len() {
    // Property: iteration count should match entries map size
    let vlad = Vlad::default();
    let chain = placeholder_chain(&vlad, 3);

    let mut builder = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&Multiproof::default());
    for entry in &chain {
        builder = builder.append_entry(entry);
    }
    let log = builder.try_build().unwrap();

    // Property: iteration count == map size
    let iter_count = log.iter().count();
    assert_eq!(iter_count, log.entries.len());
    assert_eq!(iter_count, 3);
}

#[test]
fn test_log_entry_linking_chain() {
    // Property: entries should form a valid chain via prev links
    let vlad = Vlad::default();
    let chain = placeholder_chain(&vlad, 3);

    // Property: prev links form a chain
    assert!(chain[0].prev().is_null());
    assert_eq!(chain[1].prev(), chain[0].address());
    assert_eq!(chain[2].prev(), chain[1].address());
}

#[test]
fn test_log_default_has_no_entries() {
    // Property: default log should have no entries
    let log = Log::default();

    assert_eq!(log.entries.len(), 0);
    assert!(log.head.is_null());
    assert!(log.foot.is_null());
}
