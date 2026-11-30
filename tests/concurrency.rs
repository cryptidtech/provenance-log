#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for concurrent access and type-safety contracts
//!
//! This test suite covers:
//! - Send and Sync contracts of the log's types
//! - Concurrent log reads, iteration, and serialization
//! - Entry clone and Arc sharing semantics

use multi_proof::Multiproof;
use multi_trait::Null as _;
use multi_vlad::Vlad;
use provenance_log::{entry, log, Entry, Key, Log, Op, SeqNo, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;

mod common;
use common::{create_test_key, create_test_vlad, get_key_update_op};

#[test]
fn test_entry_is_send() {
    // Compile-time test that Entry implements Send
    fn assert_send<T: Send>() {}
    assert_send::<Entry>();
}

#[test]
fn test_entry_is_sync() {
    // Compile-time test that Entry implements Sync
    fn assert_sync<T: Sync>() {}
    assert_sync::<Entry>();
}

#[test]
fn test_log_is_send() {
    // Compile-time test that Log implements Send
    fn assert_send<T: Send>() {}
    assert_send::<Log>();
}

#[test]
fn test_log_is_sync() {
    // Compile-time test that Log implements Sync
    fn assert_sync<T: Sync>() {}
    assert_sync::<Log>();
}

#[test]
fn test_concurrent_log_reads() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    // The suite never verifies: the log builder seeds the first lock from
    // the vlad's message and runs no pairing, so the placeholder
    // containers ride unverified
    let placeholder = Multiproof::default();

    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_locks(std::slice::from_ref(&placeholder))
        .with_unlock(&placeholder)
        .with_ops(&[
            get_key_update_op("/vlad/key", &key),
            get_key_update_op("/keys/primary", &key),
        ])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let e2 = entry::Builder::from(&e1)
        .with_locks(std::slice::from_ref(&placeholder))
        .with_unlock(&placeholder)
        .with_ops(&[Op::Update(
            "/data".try_into().unwrap(),
            Value::Str("test".to_string()),
        )])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&e1)
        .append_entry(&e2)
        .try_build()
        .unwrap();

    // Share log across threads using Arc
    let log = Arc::new(log);
    let mut handles = vec![];

    // Spawn multiple threads that read the log concurrently
    for thread_id in 0..10 {
        let log_clone = Arc::clone(&log);
        let handle = thread::spawn(move || {
            // Read log entries
            let entry_count = log_clone.iter().count();
            assert_eq!(entry_count, 2, "Thread {thread_id} should see 2 entries");

            // Access log fields
            assert!(!log_clone.head.is_null());
            assert!(!log_clone.foot.is_null());
            assert_eq!(log_clone.entries.len(), 2);

            thread_id
        });
        handles.push(handle);
    }

    // Wait for all threads to complete
    let mut results = vec![];
    for handle in handles {
        let result = handle.join().unwrap();
        results.push(result);
    }

    // Verify all threads completed successfully
    assert_eq!(results.len(), 10);
}

#[test]
fn test_concurrent_entry_address_computation() {
    let vlad = Vlad::default();
    let entry = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&[Op::Update(
            "/test".try_into().unwrap(),
            Value::Str("data".to_string()),
        )])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    // Share entry across threads
    let entry = Arc::new(entry);
    let mut handles = vec![];

    // Spawn threads that compute the address concurrently
    for _ in 0..10 {
        let entry_clone = Arc::clone(&entry);
        let handle = thread::spawn(move || entry_clone.address());
        handles.push(handle);
    }

    // Collect all addresses
    let mut addresses = vec![];
    for handle in handles {
        let address = handle.join().unwrap();
        addresses.push(address);
    }

    // All addresses should be identical (OnceCell ensures thread-safe lazy init)
    for address in &addresses[1..] {
        assert_eq!(addresses[0], *address);
    }
}

#[test]
fn test_concurrent_log_iteration() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    // Create a log; the builder runs no pairing, so the entry's
    // placeholder containers ride unverified
    let placeholder = Multiproof::default();

    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_locks(std::slice::from_ref(&placeholder))
        .with_unlock(&placeholder)
        .with_ops(&[get_key_update_op("/vlad/key", &key)])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&e1)
        .try_build()
        .unwrap();

    let log = Arc::new(log);
    let mut handles = vec![];

    // Multiple threads iterate over the log
    for thread_id in 0..5 {
        let log_clone = Arc::clone(&log);
        let handle = thread::spawn(move || {
            let mut count = 0;
            for entry in log_clone.iter() {
                assert_eq!(entry.seqno(), SeqNo::FIRST);
                count += 1;
            }
            assert_eq!(count, 1, "Thread {thread_id} should iterate over 1 entry");
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn test_entry_clone_is_safe() {
    let vlad = Vlad::default();
    let entry = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    // Clone entry multiple times
    let entries: Vec<Entry> = (0..10).map(|_| entry.clone()).collect();

    // All clones should be equal
    for cloned in &entries {
        assert_eq!(entry.seqno(), cloned.seqno());
        assert_eq!(entry.address(), cloned.address());
    }
}

#[test]
fn test_log_clone_is_safe() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);
    let entry = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&entry)
        .try_build()
        .unwrap();

    // Clone log multiple times
    let logs: Vec<Log> = (0..10).map(|_| log.clone()).collect();

    // All clones should be equal
    for cloned in &logs {
        assert_eq!(log.head, cloned.head);
        assert_eq!(log.foot, cloned.foot);
        assert_eq!(log.entries.len(), cloned.entries.len());
    }
}

#[test]
fn test_arc_entry_sharing() {
    let vlad = Vlad::default();
    let entry = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .with_ops(&[Op::Update(
            "/shared".try_into().unwrap(),
            Value::Str("data".to_string()),
        )])
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let entry = Arc::new(entry);
    let mut handles = vec![];

    // Share entry reference across threads
    for _ in 0..5 {
        let entry_ref = Arc::clone(&entry);
        let handle = thread::spawn(move || {
            // Read entry data
            let seqno = entry_ref.seqno();
            let address = entry_ref.address();
            let ops: Vec<&Op> = entry_ref.ops().collect();

            assert_eq!(seqno, SeqNo::FIRST);
            assert!(!address.is_null());
            assert_eq!(ops.len(), 1);
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    // Original entry still accessible
    assert_eq!(entry.seqno(), SeqNo::FIRST);
}

#[test]
fn test_kvp_is_send() {
    // Compile-time test that Kvp implements Send
    fn assert_send<T: Send>() {}
    assert_send::<provenance_log::Kvp>();
}

#[test]
fn test_concurrent_serialization() {
    let vlad = Vlad::default();
    let entry = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let entry = Arc::new(entry);
    let mut handles = vec![];

    // Multiple threads serialize the same entry
    for _ in 0..5 {
        let entry_clone = Arc::clone(&entry);
        let handle = thread::spawn(move || {
            let serialized: Vec<u8> = (*entry_clone).clone().into();
            serialized
        });
        handles.push(handle);
    }

    // All serializations should be identical
    let mut serializations = vec![];
    for handle in handles {
        let serialized = handle.join().unwrap();
        serializations.push(serialized);
    }

    for serialized in &serializations[1..] {
        assert_eq!(serializations[0], *serialized);
    }
}

#[test]
fn test_key_is_send_sync() {
    // Compile-time test
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<Key>();
    assert_sync::<Key>();
}

#[test]
fn test_multiproof_is_send_sync() {
    // Compile-time test
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<Multiproof>();
    assert_sync::<Multiproof>();
}

#[test]
fn test_op_is_send_sync() {
    // Compile-time test
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<Op>();
    assert_sync::<Op>();
}

#[test]
fn test_value_is_send_sync() {
    // Compile-time test
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<Value>();
    assert_sync::<Value>();
}

#[test]
fn test_thread_local_storage_safety() {
    // Test that entries can be stored in thread-local storage
    let vlad = Vlad::default();

    thread_local! {
        static ENTRY: std::cell::RefCell<Option<Entry>> = const { std::cell::RefCell::new(None) };
    }

    let handle = thread::spawn(move || {
        let entry = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        ENTRY.with(|e| {
            *e.borrow_mut() = Some(entry.clone());
        });

        ENTRY.with(|e| {
            let borrowed = e.borrow();
            assert!(borrowed.is_some());
            borrowed.as_ref().unwrap().seqno()
        })
    });

    let seqno = handle.join().unwrap();
    assert_eq!(seqno, SeqNo::FIRST);
}

#[test]
fn test_btreemap_concurrent_reads() {
    // Test that BTreeMap in Log is safe for concurrent reads; the log
    // builder runs no pairing, so the entries' placeholder containers ride
    // unverified
    let key = create_test_key();
    let vlad = create_test_vlad(&key);
    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let e2 = entry::Builder::from(&e1)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&e1)
        .append_entry(&e2)
        .try_build()
        .unwrap();

    let log = Arc::new(log);
    let mut handles = vec![];

    // Multiple threads read from the BTreeMap
    for _ in 0..5 {
        let log_clone = Arc::clone(&log);
        let handle = thread::spawn(move || {
            let count = log_clone.entries.len();
            let keys: Vec<_> = log_clone.entries.keys().collect();
            (count, keys.len())
        });
        handles.push(handle);
    }

    for handle in handles {
        let (count, keys_len) = handle.join().unwrap();
        assert_eq!(count, 2);
        assert_eq!(keys_len, 2);
    }
}
