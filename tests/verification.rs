#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for verification scenarios
//!
//! This test suite covers:
//! - Valid signature verification
//! - Invalid signature rejection
//! - Lock container precedence over an entry's governing set
//! - Multi-entry verification chains with key rotation
//! - Verification failure on a broken entry chain
//! - The verify report's pairing run count

mod common;

use common::{
    build_entry, build_genesis, companion_lock, create_test_key, create_test_vlad,
    get_key_update_op, kvp_get, proposed_position, test_key, SUITE,
};
use multi_hash::Multihash;
use provenance_log::error::LogError;
use provenance_log::{container, entry, log, Error, Key, Op, SeqNo, Value};
use std::collections::BTreeMap;

#[test]
fn test_valid_signature_verification() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    // The genesis entry with its real containers: the first lock governs
    // it and the unlock carries the author's signature evidence
    let ops = [
        get_key_update_op("/vlad/key", &key),
        get_key_update_op("/keys/primary", &key),
    ];
    let (first_lock, genesis) = build_genesis(&vlad, &ops, &key, SUITE, "valid signature");

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&genesis)
        .try_build()
        .unwrap();

    // Verify the log
    let mut verify_count = 0;
    for result in log.verify() {
        let (count, _, _) = result.unwrap();
        assert_eq!(count, 1, "the governing lock's pairing runs once");
        verify_count += 1;
    }
    assert_eq!(verify_count, 1, "Should verify exactly one entry");
}

#[test]
fn test_invalid_signature_rejection() {
    let key = create_test_key();
    let wrong_key = test_key(0x5E);
    let vlad = create_test_vlad(&key);

    // The entry's unlock carries the wrong signer's evidence while the ops
    // publish the real key at the state path the lock's program resolves
    let ops = [
        get_key_update_op("/vlad/key", &key),
        get_key_update_op("/keys/primary", &key),
    ];
    let (first_lock, genesis) = build_genesis(&vlad, &ops, &wrong_key, SUITE, "invalid signature");

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&genesis)
        .try_build()
        .unwrap();

    // Verify the log - the run's key resolution compares the unlock's
    // published key with the state's key, so the wrong signer's pairing
    // rejects and the entry reports no winning run
    let mut found_error = false;
    for result in log.verify() {
        if let Err(error) = result {
            assert!(
                error.to_string().contains("no lock container verified"),
                "the rejection names the pairing's outcome: {error}"
            );
            found_error = true;
            break;
        }
    }
    assert!(
        found_error,
        "Verification should fail with invalid signature"
    );
}

#[test]
fn test_lock_script_precedence() {
    let key1 = create_test_key();
    let key2 = test_key(0x11);
    let vlad = create_test_vlad(&key1);

    // The genesis entry: the root key at the canonical state path, the
    // secondary key at its own path, and both governing containers
    let genesis_link = Multihash::default();
    let ops = [
        get_key_update_op("/vlad/key", &key1),
        get_key_update_op("/keys/primary", &key1),
        get_key_update_op("/keys/secondary", &key2),
    ];
    let position = proposed_position(&vlad, 0, None, &genesis_link, &ops, &[]);
    let first_lock = container::first_lock(SUITE, &position, "precedence").unwrap();
    // the secondary key's companion: the lock program that serves that
    // state path, and the context attribute the root pattern rule reads
    let secondary = companion_lock("/keys/secondary", SUITE, &position, "secondary companion");
    let unlock = container::build_unlock(&key1, SUITE, &position).unwrap();
    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(&[first_lock.clone(), secondary.clone()])
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();

    // The second entry carries the same governing set. The root key signs
    // it, so the root lock's pairing verifies first and the companion
    // never runs
    let e2_ops = [Op::Update(
        Key::try_from("/root/entry").unwrap(),
        Value::Str("root work".to_string()),
    )];
    let e2 = build_entry(
        &vlad,
        1,
        Some(&e1.address()),
        &e1.address(),
        &e2_ops,
        &[first_lock.clone(), secondary.clone()],
        &key1,
        SUITE,
    );

    // The third entry carries the same governing set. The secondary key
    // signs it: the root lock's resolution compares the unlock's key with
    // the root state path's key and loses, and the companion's resolution
    // matches and wins
    let e3_ops = [Op::Update(
        Key::try_from("/secondary/entry").unwrap(),
        Value::Str("secondary work".to_string()),
    )];
    let e3 = build_entry(
        &vlad,
        2,
        Some(&e2.address()),
        &e1.address(),
        &e3_ops,
        &[first_lock.clone(), secondary.clone()],
        &key2,
        SUITE,
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .try_build()
        .unwrap();

    // The run counts report the precedence: the first verifying lock wins
    let mut counts = vec![];
    for result in log.verify() {
        assert!(result.is_ok(), "both signers' entries verify");
        let (count, _, _) = result.unwrap();
        counts.push(count);
    }
    assert_eq!(counts, vec![1, 1, 2]);

    // The entry carries its governing containers in the order the pairing
    // runs them
    let carried: Vec<Vec<u8>> = e2.locks().map(|lock| Vec::from(lock.clone())).collect();
    assert_eq!(carried.len(), 2);
    assert_eq!(carried[0], Vec::from(first_lock));
    assert_eq!(carried[1], Vec::from(secondary));
}

#[test]
fn test_multi_entry_verification_chain() {
    let key1 = create_test_key();
    let key2 = test_key(0x11);
    let key3 = test_key(0x22);
    let vlad = create_test_vlad(&key1);

    // The genesis entry publishes the first author
    let ops = [
        get_key_update_op("/vlad/key", &key1),
        get_key_update_op("/keys/primary", &key1),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops, &key1, SUITE, "multi entry chain");
    let genesis_link = e1.address();

    // The second entry deletes the identity path and rotates the state key
    // the root lock's program resolves; the unlock signs with key1, which
    // the state still publishes
    let e2 = build_entry(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[
            Op::Delete(Key::try_from("/vlad/key").unwrap()),
            get_key_update_op("/keys/primary", &key2),
        ],
        std::slice::from_ref(&first_lock),
        &key1,
        SUITE,
    );

    // The third entry rotates again; the unlock signs with key2, which the
    // previous entry's publish made current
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

    // Create log
    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .try_build()
        .unwrap();

    // Verify all entries
    let mut verify_count = 0;
    for result in log.verify() {
        assert!(result.is_ok(), "All entries should verify successfully");
        let (count, verified_entry, kvp) = result.unwrap();
        assert_eq!(count, 1, "every entry pairs through one governing lock");
        assert_eq!(verified_entry.seqno().as_u64(), verify_count);
        assert!(kvp_get(&kvp, "/keys/primary").is_some());
        verify_count += 1;
    }
    assert_eq!(verify_count, 3, "Should verify all three entries");
}

#[test]
fn test_verification_fails_on_broken_chain() {
    let key1 = create_test_key();
    let vlad = create_test_vlad(&key1);

    // The genesis entry and a proper seqno 1 entry
    let ops = [
        get_key_update_op("/vlad/key", &key1),
        get_key_update_op("/keys/primary", &key1),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops, &key1, SUITE, "broken chain");
    let genesis_link = e1.address();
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

    // A spliced third entry: its prev link names the genesis instead of
    // the seqno 1 entry's address the chain stores. The decode paths stay
    // permissive and the log builder accepts the entry, but the replay
    // rejects the splice at the prev-link bind
    let e3 = build_entry(
        &vlad,
        2,
        Some(&genesis_link),
        &genesis_link,
        &[],
        std::slice::from_ref(&first_lock),
        &key1,
        SUITE,
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .try_build()
        .unwrap();
    assert_eq!(log.entries.len(), 3);

    // The replay rejects the splice with the named error
    let mut results = log.verify();
    assert!(results.next().unwrap().is_ok());
    assert!(results.next().unwrap().is_ok());
    match results.next() {
        Some(Err(error)) => match error {
            Error::Log(LogError::VerifyFailed { msg, .. }) => {
                assert!(
                    msg.contains("prev link does not match"),
                    "the splice names the prev bind: {msg}"
                );
            }
            other => panic!("the replay rejects the splice: {other:?}"),
        },
        Some(Ok(_)) => panic!("the spliced entry must not verify"),
        None => panic!("the replay stops at the splice"),
    }
    assert!(results.next().is_none(), "the pass ends at the splice");
}

/// Two identical lock containers report one run: the first verifying lock
/// wins and the second never pairs
#[test]
fn test_check_counter_mechanism() {
    let key = create_test_key();
    let vlad = create_test_vlad(&key);

    let ops = [
        get_key_update_op("/vlad/key", &key),
        get_key_update_op("/keys/primary", &key),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops, &key, SUITE, "counter");
    let genesis_link = e1.address();

    // The second entry carries the governing set twice
    let e2 = build_entry(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/counted").unwrap(),
            Value::Str("counted entry".to_string()),
        )],
        &[first_lock.clone(), first_lock.clone()],
        &key,
        SUITE,
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .try_build()
        .unwrap();

    let mut counts = vec![];
    for result in log.verify() {
        assert!(result.is_ok());
        let (count, _, _) = result.unwrap();
        counts.push(count);
    }
    assert_eq!(counts, vec![1, 1], "the first verifying lock wins one run");
}
