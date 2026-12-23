// SPDX-License-Identifier: Apache-2.0

//! Integration tests for concurrent access and type-safety contracts
//!
//! The suite covers the Send and Sync contracts of the log's types, the
//! concurrent reads and iteration of one shared log, the clone and Arc
//! sharing semantics of the entries, and the determinism of concurrent
//! verification.

mod common;

#[cfg(not(feature = "pqc"))]
use common::Site;
#[cfg(not(feature = "pqc"))]
use multi_trait::EncodeInto as _;
use provenance_log::{Entry, Kvp, Log, OneTimePairs};
#[cfg(not(feature = "pqc"))]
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

/// the shared fixtures run over the standing site, whose VLAD rides the
/// stateless classical key the cross-thread reads demand
///
/// The `pqc` profile's VLAD gate admits only the one-time depth-one
/// merkle-Lamport key rows, so the shared-fixture tests run in the
/// standard, `fips`, and `compat` builds.
#[cfg(not(feature = "pqc"))]
#[test]
fn the_shared_log_reads_concurrently() {
    let site = Site::new();
    let shared = Arc::new(site.log);
    let head = shared.head.clone();
    let expected = head.encode_into();
    let barrier = Arc::new(Barrier::new(4));
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let log = Arc::clone(&shared);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                // every reader walks the same chain in the same order and
                // reads the same links and entry bytes
                let addresses: Vec<Vec<u8>> = log
                    .iter()
                    .map(|entry| entry.address().encode_into())
                    .collect();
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

#[cfg(not(feature = "pqc"))]
#[test]
fn the_cloned_and_shared_entries_match_across_threads() {
    let site = Site::new();
    let genesis_entry = site.log.entries[&site.log.foot].clone();
    // the clone and the Arc share read the same address and the same
    // canonical wire bytes
    let shared = Arc::new(genesis_entry.clone());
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

#[cfg(not(feature = "pqc"))]
#[test]
fn the_concurrent_verification_of_one_log_is_deterministic() {
    let site = Site::new();
    let shared = Arc::new(site.log);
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

#[cfg(not(feature = "pqc"))]
#[test]
fn the_store_reads_of_one_state_race_safely() {
    let site = Site::new();
    let committed = Arc::new(site.committed);
    let paths: Arc<Vec<&'static str>> = Arc::new(Vec::from(["/keys/primary", "/keys/recovery"]));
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
                    if committed.get_value(&key).is_some() {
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
            2,
            "every store reader sees every node",
        );
    }
}
