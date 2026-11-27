#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for entry and log serialization
//!
//! This test suite covers:
//! - Entry serialization round-trips
//! - Log serialization round-trips
//! - Address determinism and uniqueness
//! - Key, op, and value serializations

use multi_proof::Multiproof;
use multi_trait::TryDecodeFrom;
use multi_vlad::Vlad;
use provenance_log::{entry, log, Entry, Key, Log, Op, SeqNo, Value};
use std::collections::BTreeMap;

mod common;
use common::{
    build_genesis, create_test_key, create_test_vlad, get_key_update_op, test_key, SUITE,
};

#[test]
fn test_entry_serialization_roundtrip() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    // Create a genesis entry whose lock and unlock containers are real
    // multiproofs, so the round-trip exercises the container fields
    let ops = [
        get_key_update_op("/vlad/key", &key),
        get_key_update_op("/keys/primary", &key),
        Op::Update("/foo".try_into().unwrap(), Value::Str("bar".to_string())),
    ];
    let (_first_lock, original) = build_genesis(&vlad, &ops, &key, SUITE, "serialization");

    // Serialize
    let serialized: Vec<u8> = original.clone().into();
    assert_ne!(serialized, Vec::<u8>::new());

    // Deserialize
    let (deserialized, remaining) = Entry::try_decode_from(&serialized).unwrap();
    assert!(remaining.is_empty(), "Should consume all bytes");

    // Verify equality
    assert_eq!(original.seqno(), deserialized.seqno());
    assert_eq!(original.vlad(), deserialized.vlad());
    assert_eq!(original.prev(), deserialized.prev());
    assert_eq!(original.address(), deserialized.address());

    // Verify the containers survive the round-trip byte for byte
    let orig_locks: Vec<Vec<u8>> = original.locks().map(|l| Vec::from(l.clone())).collect();
    let deser_locks: Vec<Vec<u8>> = deserialized.locks().map(|l| Vec::from(l.clone())).collect();
    assert_eq!(orig_locks, deser_locks);
    assert_eq!(
        Vec::from(original.unlock().clone()),
        Vec::from(deserialized.unlock().clone())
    );

    // Verify operations match
    let orig_ops: Vec<&Op> = original.ops().collect();
    let deser_ops: Vec<&Op> = deserialized.ops().collect();
    assert_eq!(orig_ops.len(), deser_ops.len());
}

#[test]
fn test_entry_serialization_with_all_value_types() {
    // Create entry with all value types
    let original = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&[
            Op::Update(
                "/str".try_into().unwrap(),
                Value::Str("string value".to_string()),
            ),
            Op::Update(
                "/data".try_into().unwrap(),
                Value::Data(vec![0x01, 0x02, 0x03, 0x04]),
            ),
            Op::Update("/nil".try_into().unwrap(), Value::Nil),
        ])
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();

    // Serialize and deserialize
    let serialized: Vec<u8> = original.clone().into();
    let (deserialized, _) = Entry::try_decode_from(&serialized).unwrap();

    // Verify value types are preserved
    let orig_ops: Vec<&Op> = original.ops().collect();
    let deser_ops: Vec<&Op> = deserialized.ops().collect();
    assert_eq!(orig_ops.len(), 3);
    assert_eq!(deser_ops.len(), 3);
    assert_eq!(orig_ops, deser_ops);
}

#[test]
fn test_log_serialization_roundtrip() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    // Create a genesis entry with real containers
    let ops = [
        get_key_update_op("/vlad/key", &key),
        get_key_update_op("/keys/primary", &key),
    ];
    let (first_lock, entry) = build_genesis(&vlad, &ops, &key, SUITE, "log serialization");

    // Create log
    let original = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&entry)
        .try_build()
        .unwrap();

    // Serialize
    let serialized: Vec<u8> = original.clone().into();
    assert_ne!(serialized, Vec::<u8>::new());

    // Deserialize
    let (deserialized, remaining) = Log::try_decode_from(&serialized).unwrap();
    assert!(remaining.is_empty(), "Should consume all bytes");

    // Verify equality
    assert_eq!(original.vlad, deserialized.vlad);
    assert_eq!(original.head, deserialized.head);
    assert_eq!(original.foot, deserialized.foot);
    assert_eq!(original.entries.len(), deserialized.entries.len());
    assert_eq!(original.entries.len(), 1);
    assert_eq!(
        Vec::from(original.first_lock),
        Vec::from(deserialized.first_lock)
    );
}

#[test]
fn test_log_serialization_with_multiple_entries() {
    let key1 = create_test_key();
    let key2 = test_key(0x11);
    let vlad = create_test_vlad(&key1);

    // Create a genesis entry with real containers
    let ops = [
        get_key_update_op("/vlad/key", &key1),
        get_key_update_op("/keys/primary", &key1),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops, &key1, SUITE, "multi entry log");
    let genesis_link = e1.address();

    // Create second entry: one op that publishes a second key
    let e2 = common::build_entry(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[get_key_update_op("/keys/primary", &key2)],
        std::slice::from_ref(&first_lock),
        &key1,
        SUITE,
    );

    let e3 = common::build_entry(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Update(
            "/data".try_into().unwrap(),
            Value::Str("test".to_string()),
        )],
        std::slice::from_ref(&first_lock),
        &key2,
        SUITE,
    );

    // Create log
    let original = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .try_build()
        .unwrap();

    // Serialize and deserialize
    let serialized: Vec<u8> = original.clone().into();
    let (deserialized, _) = Log::try_decode_from(&serialized).unwrap();

    // Verify structure
    assert_eq!(original.entries.len(), 3);
    assert_eq!(deserialized.entries.len(), 3);
    assert_eq!(original.foot, deserialized.foot);
    assert_eq!(original.head, deserialized.head);

    // Verify all entries are present
    for (address, entry) in &original.entries {
        assert!(deserialized.entries.contains_key(address));
        let deser_entry = &deserialized.entries[address];
        assert_eq!(entry.seqno(), deser_entry.seqno());
        assert_eq!(entry.address(), deser_entry.address());
    }
}

#[test]
fn test_entry_address_determinism() {
    // Create two identical entries
    let e1 = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&[Op::Update(
            "/foo".try_into().unwrap(),
            Value::Str("bar".to_string()),
        )])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let e2 = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&[Op::Update(
            "/foo".try_into().unwrap(),
            Value::Str("bar".to_string()),
        )])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    // Addresses should be identical for identical entries
    assert_eq!(e1.address(), e2.address());

    // Serialized form should also be identical
    let s1: Vec<u8> = e1.into();
    let s2: Vec<u8> = e2.into();
    assert_eq!(s1, s2);
}

#[test]
fn test_entry_address_uniqueness() {
    // Create different entries
    let e1 = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&[Op::Update(
            "/foo".try_into().unwrap(),
            Value::Str("bar".to_string()),
        )])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let e2 = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&[Op::Update(
            "/foo".try_into().unwrap(),
            Value::Str("baz".to_string()),
        )])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    // Addresses should be different
    assert_ne!(e1.address(), e2.address());
}

#[test]
fn test_key_serialization() {
    // Test root key
    let root = Key::default();
    let serialized: Vec<u8> = root.clone().into();
    let (deserialized, _) = Key::try_decode_from(&serialized).unwrap();
    assert_eq!(root, deserialized);

    // Test branch key
    let branch = Key::try_from("/foo/bar/baz/").unwrap();
    let serialized: Vec<u8> = branch.clone().into();
    let (deserialized, _) = Key::try_decode_from(&serialized).unwrap();
    assert_eq!(branch, deserialized);

    // Test leaf key
    let leaf = Key::try_from("/foo/bar/baz").unwrap();
    let serialized: Vec<u8> = leaf.clone().into();
    let (deserialized, _) = Key::try_decode_from(&serialized).unwrap();
    assert_eq!(leaf, deserialized);
}

#[test]
fn test_op_serialization() {
    // Test Update
    let update = Op::Update("/foo".try_into().unwrap(), Value::Str("bar".to_string()));
    let serialized: Vec<u8> = update.clone().into();
    let (deserialized, _) = Op::try_decode_from(&serialized).unwrap();
    assert_eq!(update, deserialized);

    // Test Delete
    let delete = Op::Delete("/foo".try_into().unwrap());
    let serialized: Vec<u8> = delete.clone().into();
    let (deserialized, _) = Op::try_decode_from(&serialized).unwrap();
    assert_eq!(delete, deserialized);

    // Test Noop
    let noop = Op::Noop("/foo".try_into().unwrap());
    let serialized: Vec<u8> = noop.clone().into();
    let (deserialized, _) = Op::try_decode_from(&serialized).unwrap();
    assert_eq!(noop, deserialized);
}

#[test]
fn test_value_serialization() {
    // Test Nil
    let nil = Value::Nil;
    let serialized: Vec<u8> = nil.clone().into();
    let (deserialized, _) = Value::try_decode_from(&serialized).unwrap();
    assert_eq!(nil, deserialized);

    // Test Str
    let str_val = Value::Str("test string".to_string());
    let serialized: Vec<u8> = str_val.clone().into();
    let (deserialized, _) = Value::try_decode_from(&serialized).unwrap();
    assert_eq!(str_val, deserialized);

    // Test Data
    let data_val = Value::Data(vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let serialized: Vec<u8> = data_val.clone().into();
    let (deserialized, _) = Value::try_decode_from(&serialized).unwrap();
    assert_eq!(data_val, deserialized);
}

#[test]
fn test_large_entry_serialization() {
    // Create entry with many operations
    let mut ops = Vec::new();
    for i in 0..100 {
        ops.push(Op::Update(
            format!("/key{i}").try_into().unwrap(),
            Value::Str(format!("value{i}")),
        ));
    }

    let original = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&ops)
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();

    // Serialize and deserialize
    let serialized: Vec<u8> = original.clone().into();
    let (deserialized, _) = Entry::try_decode_from(&serialized).unwrap();

    // Verify all operations preserved
    let orig_ops: Vec<&Op> = original.ops().collect();
    let deser_ops: Vec<&Op> = deserialized.ops().collect();
    assert_eq!(orig_ops.len(), 100);
    assert_eq!(deser_ops.len(), 100);
    assert_eq!(orig_ops, deser_ops);
}

#[test]
fn test_empty_operations_serialization() {
    // Entry with no operations
    let entry = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();

    // Serialize and deserialize
    let serialized: Vec<u8> = entry.clone().into();
    let (deserialized, _) = Entry::try_decode_from(&serialized).unwrap();

    // Verify empty operations preserved
    assert_eq!(entry.ops().count(), 0);
    assert_eq!(deserialized.ops().count(), 0);
}

#[test]
fn test_address_is_a_canonical_multihash() {
    // the migration to plain multihash links carries the entry's address
    // itself: the address of the default entry is a canonical multihash,
    // not the cid-framed form the earlier links carried
    let entry = entry::Builder::default()
        .with_vlad(&Vlad::default())
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();

    let encoded: Vec<u8> = Vec::from(entry.address());
    // blake3 (0x1e) then the 32-byte digest length (0x20)
    assert_eq!(&encoded[..2], &[0x1e, 0x20]);
    assert_eq!(encoded.len(), 34);
}
