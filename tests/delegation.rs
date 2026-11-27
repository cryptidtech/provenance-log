#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for delegation scenarios
//!
//! The container model's delegation flows: a log's root lock governs every
//! entry the root state's key signs, and a path-scoped companion lock
//! serves one branch's state key. An entry whose unlock binds its own
//! published path through the context attribute pairs through the
//! companion whose program resolves that branch's key, and a signer the
//! branch does not publish loses on every governing container. The gate's
//! blob duty proves the statement over the affected path's target record,
//! and the replay binds the branch identity through the governing
//! containers' state resolutions.

mod common;

use common::{
    build_entry, build_genesis, companion_lock, create_test_key, create_test_vlad,
    get_key_update_op, proposed_position, test_key, SUITE,
};
use multi_hash::Multihash;
use multi_key::Multikey;
use multi_proof::Multiproof;
use multi_vlad::Vlad;
use provenance_log::{container, entry, log, Entry, Key, Op, SeqNo, Value};
use std::collections::BTreeMap;

#[test]
fn test_delegation_basic_flow() {
    let root = create_test_key();
    let vlad = create_test_vlad(&root);

    // Entry 1: the genesis publishes the root key at the state path
    let ops = [
        get_key_update_op("/vlad/key", &root),
        get_key_update_op("/keys/primary", &root),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops, &root, SUITE, "delegation");
    let genesis_link = e1.address();

    // Entries 2 and 3: the root key signs work on delegated branches too,
    // because the root lock's program governs the whole log
    let e2 = build_entry(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/admin/policy").unwrap(),
            Value::Str("policy v1".to_string()),
        )],
        std::slice::from_ref(&first_lock),
        &root,
        SUITE,
    );

    let e3 = build_entry(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/admin/schedule").unwrap(),
            Value::Str("schedule v1".to_string()),
        )],
        std::slice::from_ref(&first_lock),
        &root,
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

    // Verify all entries: the root signer pairs through the root lock
    let mut counts = vec![];
    for result in log.verify() {
        assert!(result.is_ok(), "the root signer's entries verify");
        let (count, _, _) = result.unwrap();
        counts.push(count);
    }
    assert_eq!(counts, vec![1, 1, 1]);
}

/// The genesis of a delegated log: the root key at the canonical state
/// path, the branch's key at its own path, and the root lock plus the
/// branch's path-scoped companion
fn delegated_genesis(
    vlad: &Vlad,
    admin_key: &Multikey,
    root: &Multikey,
    comment: &str,
) -> (Multiproof, Multiproof, Entry) {
    let genesis_link = Multihash::default();
    let ops = [
        get_key_update_op("/vlad/key", root),
        get_key_update_op("/keys/primary", root),
        get_key_update_op("/admin/pubkey", admin_key),
    ];
    let position = proposed_position(vlad, 0, None, &genesis_link, &ops, &[]);
    let first_lock = container::first_lock(SUITE, &position, comment).unwrap();
    let admin_lock = companion_lock("/admin/pubkey", SUITE, &position, "admin companion");
    let unlock = container::build_unlock(root, SUITE, &position).unwrap();
    let genesis = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(&[first_lock.clone(), admin_lock.clone()])
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    (first_lock, admin_lock, genesis)
}

#[test]
fn test_delegation_prevents_cross_branch_modification() {
    let root = test_key(0xC8);
    let admin = test_key(0x11);
    let stranger = test_key(0x22);
    let vlad = create_test_vlad(&root);

    let (first_lock, admin_lock, e1) = delegated_genesis(&vlad, &admin, &root, "cross branch");
    let genesis_link = e1.address();
    let governing = [first_lock.clone(), admin_lock];

    // Entry 2: the branch's own key modifies its branch. The root lock's
    // resolution compares the unlock's key with the root state path's key
    // and rejects; the companion's resolution serves the branch's key and
    // wins
    let e2 = common::build_entry_with_authorization(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/admin/policy").unwrap(),
            Value::Str("admin v1".to_string()),
        )],
        &governing,
        &admin,
        SUITE,
        "/admin/policy",
    );

    // Entry 3: a signer the branch does not publish tries the same work.
    // Both governing containers' resolutions reject the unlock's key, so
    // the entry reports no winning run
    let e3 = common::build_entry_with_authorization(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/admin/policy").unwrap(),
            Value::Str("stranger v1".to_string()),
        )],
        &governing,
        &stranger,
        SUITE,
        "/admin/policy",
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .try_build()
        .unwrap();

    let mut results = log.verify();
    let (count, verified, _) = results.next().unwrap().unwrap();
    assert_eq!(verified.address(), e1.address());
    assert_eq!(count, 1, "the genesis pairs through the root lock");
    let (count, _, _) = results.next().unwrap().unwrap();
    assert_eq!(
        count, 2,
        "the branch signer loses the root and wins the companion"
    );
    let rejection = results.next().unwrap();
    match rejection {
        Err(error) => assert!(
            error.to_string().contains("no lock container verified"),
            "a signer the branch does not publish finds no winning container: {error}"
        ),
        Ok((_, _, _)) => {
            panic!("the stranger's entry must find no winning container")
        }
    }
    assert!(results.next().is_none(), "the pass ends at the rejection");
}

#[test]
fn test_delegation_hierarchy_chain() {
    let root = test_key(0xC8);
    let level1 = test_key(0x11);
    let level2 = test_key(0x22);
    let vlad = create_test_vlad(&root);

    // The genesis publishes every level's key and carries a companion for
    // each delegated branch
    let genesis_link = Multihash::default();
    let ops = [
        get_key_update_op("/vlad/key", &root),
        get_key_update_op("/keys/primary", &root),
        get_key_update_op("/level1/pubkey", &level1),
        get_key_update_op("/level1/level2/pubkey", &level2),
    ];
    let position = proposed_position(&vlad, 0, None, &genesis_link, &ops, &[]);
    let first_lock = container::first_lock(SUITE, &position, "hierarchy").unwrap();
    let level1_lock = companion_lock("/level1/pubkey", SUITE, &position, "level 1 companion");
    let level2_lock = companion_lock(
        "/level1/level2/pubkey",
        SUITE,
        &position,
        "level 2 companion",
    );
    let unlock = container::build_unlock(&root, SUITE, &position).unwrap();
    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(&[first_lock.clone(), level1_lock.clone(), level2_lock.clone()])
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    let genesis_link = e1.address();
    let governing = [first_lock.clone(), level1_lock, level2_lock];

    // Level 1 modifies its own branch: the root loses, the level 1
    // companion wins
    let e2 = common::build_entry_with_authorization(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/level1/config").unwrap(),
            Value::Str("config v1".to_string()),
        )],
        &governing,
        &level1,
        SUITE,
        "/level1/config",
    );

    // Level 2 modifies its deeper branch: both shallower containers lose
    // and the level 2 companion wins
    let e3 = common::build_entry_with_authorization(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/level1/level2/config").unwrap(),
            Value::Str("config v1".to_string()),
        )],
        &governing,
        &level2,
        SUITE,
        "/level1/level2/config",
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .try_build()
        .unwrap();

    let mut counts = vec![];
    for result in log.verify() {
        assert!(
            result.is_ok(),
            "each level's signer pairs through its own companion"
        );
        let (count, _, _) = result.unwrap();
        counts.push(count);
    }
    assert_eq!(
        counts,
        vec![1, 2, 3],
        "every level loses the shallower containers first"
    );
}

#[test]
fn test_delegation_rotation() {
    let root = test_key(0xC8);
    let admin_old = test_key(0x11);
    let admin_new = test_key(0x22);
    let vlad = create_test_vlad(&root);

    let (first_lock, admin_lock, e1) = delegated_genesis(&vlad, &admin_old, &root, "rotation");
    let genesis_link = e1.address();
    let governing = [first_lock.clone(), admin_lock];

    // Entry 2: the root key rotates the branch's published key. The root
    // signer pairs through the root lock
    let e2 = build_entry(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[get_key_update_op("/admin/pubkey", &admin_new)],
        &governing,
        &root,
        SUITE,
    );

    // Entry 3: the rotated key works on its branch
    let e3 = common::build_entry_with_authorization(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/admin/policy").unwrap(),
            Value::Str("rotated v1".to_string()),
        )],
        &governing,
        &admin_new,
        SUITE,
        "/admin/policy",
    );

    // Entry 4: the stale key's evidence no longer pairs. The root rejects
    // it and the companion resolves the rotated key, so the stale signer
    // finds no winning container
    let e4 = common::build_entry_with_authorization(
        &vlad,
        3,
        Some(&e3.address()),
        &genesis_link,
        &[Op::Update(
            Key::try_from("/admin/policy").unwrap(),
            Value::Str("stale v1".to_string()),
        )],
        &governing,
        &admin_old,
        SUITE,
        "/admin/policy",
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .append_entry(&e2)
        .append_entry(&e3)
        .append_entry(&e4)
        .try_build()
        .unwrap();

    let mut counts = vec![];
    let mut rejected_at = None;
    for (index, result) in log.verify().enumerate() {
        if let Ok((count, _, _)) = result {
            counts.push(count);
        } else {
            rejected_at = Some(index);
            break;
        }
    }
    assert_eq!(counts, vec![1, 1, 2]);
    assert_eq!(
        rejected_at,
        Some(3),
        "the stale branch signer's entry rejects"
    );
}

#[test]
fn test_delegation_gate_accepts_the_branch_authorization() {
    let root = test_key(0xC8);
    let admin = test_key(0x11);
    let stranger = test_key(0x22);
    let vlad = create_test_vlad(&root);

    let (first_lock, admin_lock, e1) = delegated_genesis(&vlad, &admin, &root, "gate");
    let genesis_link = e1.address();
    let governing = [first_lock.clone(), admin_lock];

    // A log with the genesis admitted
    let mut site = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&e1)
        .try_build()
        .unwrap();

    // The branch's own authorization for a pending entry: the unlock is
    // the path-attributed authorization whose statement the pairing runs
    // resolve, and the entry's proofs carry the same container blob for
    // the affected path. The pending record touches the path with no
    // update op, so the gate's duties are the authorization alone and the
    // replay binds the unlock through the companion
    let ops = [Op::Noop(Key::try_from("/admin/policy").unwrap())];
    let position = proposed_position(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &ops,
        &governing,
    );
    let authorization =
        container::path_authorization_pop(&admin, SUITE, &position, "/admin/policy").unwrap();
    let admission = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(1))
        .with_prev(&genesis_link)
        .with_ops(&ops)
        .with_locks(&governing)
        .with_unlock(&authorization.proof)
        .try_build(|_| {
            Ok(BTreeMap::from([(
                "admin/authorization".to_string(),
                Vec::from(authorization.proof.clone()),
            )]))
        })
        .unwrap();

    // The gate's duties admit the branch signer's proposal, and the replay
    // pairs its unlock through the companion
    site.try_append(&admission).unwrap();
    assert_eq!(site.entries.len(), 2);

    // The stranger's authorization blob proves the statement alone: the
    // gate's duty still resolves, and the replay binds the branch identity
    // through the governing containers' state resolutions, so the append
    // rejects through the pairing's outcome
    let stranger_position = proposed_position(
        &vlad,
        2,
        Some(&admission.address()),
        &genesis_link,
        &ops,
        &governing,
    );
    let stranger_authorization =
        container::path_authorization_pop(&stranger, SUITE, &stranger_position, "/admin/policy")
            .unwrap();
    let stranger_admission = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(2))
        .with_prev(&admission.address())
        .with_ops(&ops)
        .with_locks(&governing)
        .with_unlock(&stranger_authorization.proof)
        .try_build(|_| {
            Ok(BTreeMap::from([(
                "admin/authorization".to_string(),
                Vec::from(stranger_authorization.proof.clone()),
            )]))
        })
        .unwrap();

    let outcome = site.try_append(&stranger_admission);
    match outcome {
        Err(error) => assert!(
            error.to_string().contains("no lock container verified"),
            "the replay binds the branch identity: {error}"
        ),
        Ok(()) => panic!("the stranger's proposal must not admit"),
    }
    assert_eq!(
        site.entries.len(),
        2,
        "the rejected proposal commits nothing"
    );
}

/// The unlock the author signs names the path it speaks for, and the
/// pending entry's canonical published path is the path the path check
/// binds it to
#[test]
fn test_delegation_unlock_context_binds_the_published_path() {
    let root = test_key(0xC8);
    let admin = test_key(0x11);
    let vlad = create_test_vlad(&root);

    let (first_lock, _admin_lock, e1) = delegated_genesis(&vlad, &admin, &root, "context bind");
    let genesis_link = e1.address();

    // The branch signer's entry under the branch: the canonical published
    // path of the entry is the affected path the authorization names
    let ops = [Op::Update(
        Key::try_from("/admin/policy").unwrap(),
        Value::Str("admin work".to_string()),
    )];
    let e_admin = common::build_entry_with_authorization(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &ops,
        &[first_lock],
        &admin,
        SUITE,
        "/admin/policy",
    );

    let update = provenance_log::proposal_position(&e_admin, &vlad, &genesis_link).unwrap();
    assert_eq!(
        update.published_path, "/admin/policy",
        "the canonical published path is the affected path"
    );
}
