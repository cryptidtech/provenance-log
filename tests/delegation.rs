#![allow(
    clippy::needless_collect,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::match_same_arms
)]
// SPDX-License-Identifier: Apache-2.0
//! Integration tests for delegation scenarios
//!
//! The container model's delegation flows: a log's root lock governs every
//! entry the root state's key signs, and a path-scoped companion lock
//! serves one branch's state key. An unlock minted over a companion
//! carries the companion's context attribute, so the entry it authorizes
//! publishes at the branch path the companion governs, and a signer the
//! branch does not publish loses on every governing container. The gate
//! admits the branch's proposal over the entry's own authorization
//! material, and the replay binds the branch identity through the winning
//! companion's state resolution.

mod common;

use common::{
    build_entry, build_entry_with_authorization, build_genesis, companion_lock, create_test_key,
    create_test_vlad, entry_proofs, get_key_update_op, proposed_position, test_key,
};
use multi_hash::Multihash;
use multi_key::Multikey;
use multi_proof::{Multiproof, SuppliedValues};
use multi_trait::Null as _;
use multi_vlad::Vlad;
use provenance_log::{container, entry, log, proposal_position, Entry, Key, Op, SeqNo, Value};

#[test]
fn test_delegation_basic_flow() {
    let root = create_test_key();
    let vlad = create_test_vlad(&root);

    // Entry 1: the genesis publishes the root key at the state path
    let ops = [
        get_key_update_op("/vlad/key", &root),
        get_key_update_op("/keys/primary", &root),
    ];
    let (first_lock, e1) = build_genesis(&vlad, &ops, &root);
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
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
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
/// path, the branch's key at its own path, and the log's first lock plus
/// the branch's path-scoped companion
///
/// The first lock is the verifier container the vlad's mint signed, and
/// the companion seals over the staged genesis position: neither the
/// entry's locks nor its unlock ride the position's content bytes, so the
/// companion and the unlock's mint bind the composition the replay
/// recomposes for the real entry.
fn delegated_genesis(
    vlad: &Vlad,
    admin_key: &Multikey,
    root: &Multikey,
) -> (Multiproof, Multiproof, Entry) {
    let genesis_link = Multihash::default();
    let ops = [
        get_key_update_op("/vlad/key", root),
        get_key_update_op("/keys/primary", root),
        get_key_update_op("/admin/pubkey", admin_key),
    ];
    let first_lock = container::first_lock(vlad).unwrap();
    let staged = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    let update = proposal_position(&staged, vlad, &genesis_link).unwrap();
    let admin_lock = companion_lock("/admin/pubkey", &update.position(), "admin companion");
    let locks = [first_lock.clone(), admin_lock.clone()];
    let unlock =
        container::build_unlock(root, &first_lock, &update, &SuppliedValues::new()).unwrap();
    let genesis = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(&locks)
        .with_unlock(&unlock.unlock)
        .try_build(|_| Ok(entry_proofs(&unlock.material)))
        .unwrap();
    (first_lock, admin_lock, genesis)
}

#[test]
fn test_delegation_prevents_cross_branch_modification() {
    let root = test_key(0xC8);
    let admin = test_key(0x11);
    let stranger = test_key(0x22);
    let vlad = create_test_vlad(&root);

    let (first_lock, admin_lock, e1) = delegated_genesis(&vlad, &admin, &root);
    let genesis_link = e1.address();
    let governing = [first_lock, admin_lock];

    // Entry 2: the branch's own key speaks for its branch. The unlock
    // mints over the branch companion, so it carries the branch path as
    // its context. The root lock's resolution binds the root state's key
    // and rejects; the companion's resolution serves the branch's key and
    // wins
    let e2 = build_entry_with_authorization(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[Op::Noop(Key::try_from("/admin/pubkey").unwrap())],
        &governing,
        &admin,
    );

    // Entry 3: a signer the branch does not publish tries the same work.
    // Both governing containers' resolutions reject the unlock's key, so
    // the entry reports no winning run
    let e3 = build_entry_with_authorization(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Noop(Key::try_from("/admin/pubkey").unwrap())],
        &governing,
        &stranger,
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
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
    let first_lock = container::first_lock(&vlad).unwrap();
    let level1_lock = companion_lock("/level1/pubkey", &position, "level 1 companion");
    let level2_lock = companion_lock("/level1/level2/pubkey", &position, "level 2 companion");
    let staged = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(&[first_lock.clone(), level1_lock.clone(), level2_lock.clone()])
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    let update = proposal_position(&staged, &vlad, &genesis_link).unwrap();
    let unlock =
        container::build_unlock(&root, &first_lock, &update, &SuppliedValues::new()).unwrap();
    let e1 = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(&[first_lock.clone(), level1_lock.clone(), level2_lock.clone()])
        .with_unlock(&unlock.unlock)
        .try_build(|_| Ok(entry_proofs(&unlock.material)))
        .unwrap();
    let genesis_link = e1.address();
    let governing = [first_lock, level1_lock, level2_lock];

    // Level 1 speaks for its own branch: the unlock mints over the level 1
    // companion, so the root loses and the level 1 companion wins
    let e2 = build_entry_over(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &[Op::Noop(Key::try_from("/level1/pubkey").unwrap())],
        &governing,
        1,
        &level1,
    );

    // Level 2 speaks for its deeper branch: both shallower containers lose
    // and the level 2 companion wins
    let e3 = build_entry_with_authorization(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Noop(Key::try_from("/level1/level2/pubkey").unwrap())],
        &governing,
        &level2,
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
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

    let (first_lock, admin_lock, e1) = delegated_genesis(&vlad, &admin_old, &root);
    let genesis_link = e1.address();
    let governing = [first_lock, admin_lock];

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
    );

    // Entry 3: the rotated key works on its branch
    let e3 = build_entry_with_authorization(
        &vlad,
        2,
        Some(&e2.address()),
        &genesis_link,
        &[Op::Noop(Key::try_from("/admin/pubkey").unwrap())],
        &governing,
        &admin_new,
    );

    // Entry 4: the stale key's evidence no longer pairs. The root rejects
    // it and the companion resolves the rotated key, so the stale signer
    // finds no winning container
    let e4 = build_entry_with_authorization(
        &vlad,
        3,
        Some(&e3.address()),
        &genesis_link,
        &[Op::Noop(Key::try_from("/admin/pubkey").unwrap())],
        &governing,
        &admin_old,
    );

    let log = log::Builder::new()
        .with_vlad(&vlad)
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

    let (first_lock, admin_lock, e1) = delegated_genesis(&vlad, &admin, &root);
    let genesis_link = e1.address();
    let governing = [first_lock, admin_lock];

    // A log with the genesis admitted
    let mut site = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&e1)
        .try_build()
        .unwrap();

    // The branch's own authorization for a pending entry: the unlock mints
    // over the branch companion, and the entry's proofs carry the mint's
    // authorization material for the gate's duty. The pending record
    // touches the branch path with no update op, so the gate's duties are
    // the authorization alone and the replay pairs the unlock through the
    // companion
    let ops = [Op::Noop(Key::try_from("/admin/pubkey").unwrap())];
    let staged = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(1))
        .with_prev(&genesis_link)
        .with_ops(&ops)
        .with_locks(&governing)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    let update = proposal_position(&staged, &vlad, &genesis_link).unwrap();
    let unlock =
        container::build_unlock(&admin, &governing[1], &update, &SuppliedValues::new()).unwrap();
    let admission = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(1))
        .with_prev(&genesis_link)
        .with_ops(&ops)
        .with_locks(&governing)
        .with_unlock(&unlock.unlock)
        .try_build(|_| Ok(entry_proofs(&unlock.material)))
        .unwrap();

    // The gate's duties admit the branch signer's proposal, and the replay
    // pairs its unlock through the companion
    site.try_append(&admission).unwrap();
    assert_eq!(site.entries.len(), 2);

    // The stranger's proposal mints over the same companion with the
    // stranger key: the gate's duty still resolves, and the replay binds
    // the branch identity through the governing containers' state
    // resolutions, so the append rejects through the pairing's outcome
    let stranger_staged = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(2))
        .with_prev(&admission.address())
        .with_ops(&ops)
        .with_locks(&governing)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    let stranger_update = proposal_position(&stranger_staged, &vlad, &genesis_link).unwrap();
    let stranger_unlock = container::build_unlock(
        &stranger,
        &governing[1],
        &stranger_update,
        &SuppliedValues::new(),
    )
    .unwrap();
    let stranger_admission = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(2))
        .with_prev(&admission.address())
        .with_ops(&ops)
        .with_locks(&governing)
        .with_unlock(&stranger_unlock.unlock)
        .try_build(|_| Ok(entry_proofs(&stranger_unlock.material)))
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

/// Builds a delegated entry whose unlock mints over one governing lock the
/// entry carries at an inner position
///
/// The fixture helpers mint over an entry's first or last governing lock;
/// the hierarchy flows need an unlock over a middle companion, so the
/// helper stages the entry, composes its position, and mints over the
/// lock at `mint_index`. The entry carries the whole governing set.
fn build_entry_over(
    vlad: &Vlad,
    seqno: u64,
    prev: Option<&Multihash>,
    genesis_link: &Multihash,
    ops: &[Op],
    locks: &[Multiproof],
    mint_index: usize,
    secret: &Multikey,
) -> Entry {
    let mut staged = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::new(seqno))
        .with_ops(ops)
        .with_locks(locks)
        .with_unlock(&Multiproof::null());
    if let Some(prev) = prev {
        staged = staged.with_prev(prev);
    }
    let staged = staged
        .try_build(|_| Ok(std::collections::BTreeMap::new()))
        .unwrap();
    let update = proposal_position(&staged, vlad, genesis_link).unwrap();
    let unlock =
        container::build_unlock(secret, &locks[mint_index], &update, &SuppliedValues::new())
            .unwrap();
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::new(seqno))
        .with_ops(ops)
        .with_locks(locks)
        .with_unlock(&unlock.unlock);
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder
        .try_build(|_| Ok(entry_proofs(&unlock.material)))
        .unwrap()
}

/// The unlock the author signs names the path it speaks for, and the
/// pending entry's canonical published path is the path the path check
/// binds it to
#[test]
fn test_delegation_unlock_context_binds_the_published_path() {
    let root = test_key(0xC8);
    let admin = test_key(0x11);
    let vlad = create_test_vlad(&root);

    let (first_lock, _admin_lock, e1) = delegated_genesis(&vlad, &admin, &root);
    let genesis_link = e1.address();

    // The branch signer's entry under the branch: the canonical published
    // path of the entry is the affected path the unlock's context names
    let ops = [Op::Update(
        Key::try_from("/admin/policy").unwrap(),
        Value::Str("admin work".to_string()),
    )];
    let e_admin = build_entry_with_authorization(
        &vlad,
        1,
        Some(&genesis_link),
        &genesis_link,
        &ops,
        &[first_lock],
        &admin,
    );

    let update = provenance_log::proposal_position(&e_admin, &vlad, &genesis_link).unwrap();
    assert_eq!(
        update.published_path, "/admin/policy",
        "the canonical published path is the affected path"
    );
}
