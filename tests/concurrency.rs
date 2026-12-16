// SPDX-License-Identifier: Apache-2.0

//! Integration tests for concurrent access and type-safety contracts
//!
//! The suite covers the Send and Sync contracts of the log's types, the
//! concurrent reads and iteration of one shared log, the clone and Arc
//! sharing semantics of the entries, and the determinism of concurrent
//! verification.

mod common;

use common::Site;
use multi_trait::EncodeInto as _;
use provenance_log::genesis::Genesis;
use provenance_log::{Entry, Kvp, Log, OneTimePairs};
use std::sync::{Arc, Barrier};

/// static Send and Sync assertions for the log's types
fn statics() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Entry>();
    assert_send_sync::<Log>();
    assert_send_sync::<Kvp>();
    assert_send_sync::<OneTimePairs>();
}

#[test]
fn the_log_types_are_send_and_sync() {
    statics();
}

#[test]
fn the_shared_log_reads_concurrently() {
    let site = Site::new();
    let Genesis { log, .. } = site.set;
    let shared = Arc::new(log);
    let head = shared.head.clone();
    let expected = Vec::from(&head);
    let barrier = Arc::new(Barrier::new(4));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let log = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                // every reader walks the same chain in the same order and
                // reads the same links and entry bytes
                let addresses: Vec<Vec<u8>> =
                    log.iter().map(|entry| Vec::from(entry.address())).collect();
                (addresses, log.encode_into())
            })
        })
        .collect();
    for reader in readers {
        let (addresses, wired) = reader.join().expect("the reader joins");
        assert_eq!(
            addresses,
            Vec::from([expected.clone()]),
            "the chain reads in order",
        );
        assert!(
            Log::try_from(wired.as_slice())
                .expect("the wire decodes")
                .head
                == head,
            "the encoded head rides to every reader",
        );
    }
    assert_eq!(shared.iter().count(), 1, "the shared log keeps its entries");
}

#[test]
fn the_cloned_and_shared_entries_match_across_threads() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    // the clone and the Arc share read the same address and the same
    // canonical wire bytes
    let cloned = genesis_entry.clone();
    let shared = Arc::new(cloned);
    let wired = genesis_entry.encode_canonical();
    let barrier = Arc::new(Barrier::new(4));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let shared = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                (shared.address().clone(), shared.encode_canonical())
            })
        })
        .collect();
    for reader in readers {
        let (address, bytes) = reader.join().expect("the reader joins");
        assert_eq!(&address, genesis_entry.address(), "the address shares");
        assert_eq!(bytes, wired, "the wire bytes share");
    }
}

#[test]
fn the_concurrent_verification_of_one_log_is_deterministic() {
    let site = Site::new();
    let Genesis { log, .. } = site.set;
    let shared = Arc::new(log);
    let barrier = Arc::new(Barrier::new(4));
    let verifiers: Vec<_> = (0..4)
        .map(|_| {
            let log = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let counts: Vec<u32> = log
                    .verify()
                    .map(|item| item.expect("the log verifies").count.as_u32())
                    .collect();
                let record = counts;
                let replayed: Vec<u32> = log
                    .verify()
                    .map(|item| item.expect("the log verifies").count.as_u32())
                    .collect();
                (record, replayed)
            })
        })
        .collect();
    for verifier in verifiers {
        let (once, twice) = verifier.join().expect("the verifier joins");
        assert_eq!(once, twice, "the two passes agree");
        assert_eq!(once, Vec::from([0_u32]), "the genesis counts zero");
    }
}

#[test]
fn the_store_reads_of_one_state_race_safely() {
    let site = Site::new();
    let committed = Arc::new(site.committed);
    let paths: Arc<Vec<&'static str>> =
        Arc::new(Vec::from(["/keys/primary", "/keys/recovery", "/entry"]));
    let barrier = Arc::new(Barrier::new(4));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let committed = Arc::clone(&committed);
            let paths = Arc::clone(&paths);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let mut locks = 0;
                for path in paths.as_ref() {
                    let key: provenance_log::Key =
                        (*path).try_into().expect("the store path parses");
                    if committed.node(&key).is_some() {
                        locks += 1;
                    }
                }
                locks
            })
        })
        .collect();
    for reader in readers {
        assert_eq!(
            reader.join().expect("the reader joins"),
            3,
            "every store reader sees every node",
        );
    }
}
