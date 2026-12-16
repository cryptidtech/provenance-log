// SPDX-License-Identifier: Apache-2.0

//! Integration tests for log creation
//!
//! The suite covers the log builder's assembly and its rejections, the
//! genesis shape rule of the replay, the sequence-number identity and
//! VLAD rules the pass enforces, single and multi-entry log creation,
//! the entry builder's own version gate, and the fork model through two
//! independent ceremonies: the parent records the fork at its plain
//! paths, the child records its parent, and no prev link crosses logs.

#[path = "common/mod.rs"]
mod common;

use common::{
    address_of, append_entry, build_appended_entry, digest_of, entry_op, file_op, folder_op,
    public_bytes, publication, stage_appended_entry, stateful_key, NullProvider, Signer, Site,
};
use multi_hash::Multihash;
use multi_trait::EncodeInto as _;
use multi_vlad::Vlad;
use provenance_log::entry::{BuildInputs, ENTRY_PROOF_NAME};
use provenance_log::error::{EntryError, Error, LogError};
use provenance_log::genesis::Genesis;
use provenance_log::node::NodeUpdate;
use provenance_log::op::Op;
use provenance_log::transcripts::{
    entry_authorization_prover, ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK,
};
use provenance_log::types::{CheckCount, SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::Kvp;
use provenance_log::Log;

#[test]
fn the_log_builder_assembles_and_fills_the_links() {
    let site = Site::new();
    let Genesis { log, vlad, .. } = site.set;
    // the builder fills the foot and the head from the entries the
    // caller leaves unset, and the caller-given links win
    let rebuilt = provenance_log::log::Builder::new()
        .with_vlad(&vlad)
        .with_entries(&log.entries)
        .try_build()
        .expect("the log rebuilds from its entries");
    assert_eq!(rebuilt.vlad, log.vlad, "the vlad carries over");
    assert_eq!(rebuilt.foot, log.foot, "the foot fills");
    assert_eq!(rebuilt.head, log.head, "the head fills");
    let explicit = provenance_log::log::Builder::new()
        .with_vlad(&vlad)
        .with_foot(&rebuilt.foot)
        .with_head(&replayed_head(&log))
        .with_entries(&log.entries)
        .try_build()
        .expect("the explicit links build");
    assert_eq!(explicit.head, replayed_head(&log), "the explicit head wins");
}

/// the head link the wire stores for one log, through the codec round
/// trip
#[must_use]
fn replayed_head(log: &Log) -> Multihash {
    let replayed = Log::try_from(log.encode_into().as_slice()).expect("the log wire decodes");
    replayed.head
}

#[test]
fn the_log_builder_rejects_a_missing_or_null_vlad() {
    let rejected = provenance_log::log::Builder::new().try_build();
    assert!(rejected.is_err(), "a vlad-less build rejects: {rejected:?}");
    let rejected = provenance_log::log::Builder::new()
        .with_vlad(&Vlad::default())
        .try_build();
    assert!(rejected.is_err(), "the null-vlad build rejects");
    let site = Site::new();
    let Genesis { log, .. } = site.set;
    let rebuilt = provenance_log::log::Builder::new()
        .with_vlad(&log.vlad)
        .with_entries(&log.entries)
        .try_build();
    assert!(rebuilt.is_ok(), "the vlad-bearing build accepts");
}

#[test]
fn the_pass_rejects_a_log_whose_genesis_is_stripped() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    // one appended entry over the site's own state, and the genesis
    // link stripped: the first processed entry is no genesis, so the
    // pass refuses the replay
    let mut signer = Signer::new(primary_key);
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let entry = stage_appended_entry(
        &log,
        &vlad,
        &site.committed,
        &[folder_op("/notes", &standing)],
        &common::standing_inputs(&signer, Vec::new()),
        &mut signer,
    );
    let genesis_link = log.foot.clone();
    log.entries.remove(&genesis_link);
    let link = entry.address().clone();
    log.entries.insert(link, entry);
    let mut reported = log.verify();
    match reported.next() {
        Some(Err(Error::Log(LogError::VerifyFailed { msg, .. }))) => assert!(
            msg.contains("genesis"),
            "the stripped genesis leaves a non-genesis first entry: {msg}",
        ),
        other => panic!("the stripped genesis rejects: {other:?}"),
    }
}

#[test]
fn the_pass_rejects_a_seqno_gap() {
    let site = Site::new();
    let Genesis {
        log,
        vlad,
        primary_key,
        ..
    } = site.set;
    // one entry at seqno two over the site's own vlad: the prev link is
    // the head, and the missing seqno one rejects the pass
    let mut signer = Signer::new(primary_key);
    let (gap, _proposed) = build_appended_entry(
        &vlad,
        &site.committed,
        SeqNo::new(2),
        &log.head,
        &Multihash::default(),
        &[],
        Vec::new(),
        &mut signer,
    );
    let link = gap.address().clone();
    let mut pending = log;
    pending.entries.insert(link, gap);
    let pass: Result<Vec<_>, Error> = pending.verify().collect();
    assert!(
        matches!(&pass, Err(Error::Log(LogError::InvalidSeqno))),
        "the seqno gap rejects: {pass:?}",
    );
}

#[test]
fn the_pass_rejects_an_entry_of_another_vlad() {
    let site = Site::new();
    let other = Site::new();
    let Genesis { mut log, .. } = site.set;
    // a stage of the other ceremony over its own state rides the other
    // VLAD: the pass keeps this log's genesis and rejects the outsider
    // entry's identity before every chain check
    let Genesis {
        vlad: foreign_vlad,
        genesis_entry: foreign_genesis,
        primary_key: foreign_primary,
        ..
    } = other.set;
    let foreign_committed = other.committed;
    let mut foreign_signer = Signer::new(foreign_primary);
    let foreign = build_appended_entry(
        &foreign_vlad,
        &foreign_committed,
        SeqNo::new(1),
        foreign_genesis.address(),
        &Multihash::default(),
        &[],
        Vec::new(),
        &mut foreign_signer,
    )
    .0;
    let link = foreign.address().clone();
    log.entries.insert(link, foreign);
    let mut reported = log.verify();
    assert!(
        reported.next().expect("the first item yields").is_ok(),
        "this log's own genesis verifies",
    );
    match reported.next() {
        Some(Err(Error::Log(LogError::VerifyFailed { msg, .. }))) => assert!(
            msg.contains("VLAD"),
            "the foreign-vlad entry rejects its identity: {msg}",
        ),
        other => panic!("the foreign-vlad entry rejects: {other:?}"),
    }
}

#[test]
fn a_multi_entry_log_appends_in_order_and_advances() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let leaf = address_of(&KEY_PUBLICATION_LOCK);
    // the first entry replaces the primary key with a fresh two-leaf
    // key: the signer ring carries the primary for the entry proof and
    // the fresh key for its publication proof
    let fresh = stateful_key();
    let mut signer = Signer::with_keys(Vec::from([primary_key, fresh.clone()]));
    let ops = vec![
        Op::Update(
            "/keys/primary".try_into().expect("the path parses"),
            NodeUpdate {
                kind: None,
                value: Some(Value::Data(public_bytes(&fresh))),
                lock: Some(leaf),
            },
        ),
        folder_op("/notes", &standing),
        file_op("/notes/hello", Value::Str(String::from("hello")), &standing),
    ];
    let replaced = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::from([publication("/keys/primary", &fresh)]),
        &mut signer,
    );
    // the publication proof rides the trimmed name, and the entry proof
    // rides the standing name
    assert!(replaced.proof(ENTRY_PROOF_NAME).is_some());
    assert!(replaced.proof("keys/primary").is_some());
    assert_eq!(replaced.seqno(), SeqNo::new(1));
    // the replaced key signs the next entry: the ring advanced past the
    // publication leaf, so the next ring state signs the entry proof
    let mut signer = Signer::new(signer.key_of(1).clone());
    let second = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &[file_op(
            "/notes/again",
            Value::Str(String::from("again")),
            &standing,
        )],
        Vec::new(),
        &mut signer,
    );
    assert_eq!(second.seqno(), SeqNo::new(2));
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(1)],
    );
    assert_eq!(log.head, *second.address(), "the head advanced");
    assert_eq!(log.iter().count(), 3, "the log carries three entries");
}

#[test]
fn the_entry_builder_rejects_an_unsupported_version() {
    let site = Site::new();
    let Genesis { vlad, .. } = site.set;
    // the builder stages the caller's version, and an unsupported one
    // rejects at the build, before any prover run
    let inputs = BuildInputs {
        authorization_lock: ENTRY_AUTHORIZATION_LOCK.clone(),
        authorization_prover: entry_authorization_prover(b"the version rejects first"),
        publications: Vec::new(),
        genesis: false,
    };
    let rejected = provenance_log::entry::Builder::new()
        .with_version(Version::new(2))
        .with_vlad(&vlad)
        .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &inputs);
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(2)))),
        "the unsupported version rejects: {rejected:?}",
    );
}

#[test]
fn the_fork_model_rides_two_ceremonies_and_plain_nodes() {
    // the parent log records the fork at its plain paths, and the child
    // log runs its own canonical genesis: two independent VLADs and two
    // canonical genesis entries that share no link
    let parent = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = parent.set;
    let mut committed = parent.committed;
    let child = Site::new();
    let Genesis {
        vlad: child_vlad,
        genesis_entry: child_genesis,
        primary_key: child_primary,
        ..
    } = child.set;
    let mut signer = Signer::new(primary_key);
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    // the fork record stores the child key's fingerprint, not its raw
    // public bytes: an update op whose written value decodes as a public
    // key classifies as a key publication, so a foreign key at a plain
    // path rejects at the leaf-purpose rule
    let child_public = public_bytes(&child_primary);
    let ops = vec![
        folder_op("/forks", &standing),
        folder_op("/forks/child", &standing),
        file_op(
            "/forks/child/vlad",
            Value::Data(child_vlad.encode_into()),
            &standing,
        ),
        file_op(
            "/forks/child/pubkey",
            Value::Data(Vec::from(&digest_of(&child_public))),
            &standing,
        ),
    ];
    let _forked = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::new(),
        &mut signer,
    );
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the parent log verifies").count)
        .collect();
    assert_eq!(counts, vec![CheckCount::new(0), CheckCount::new(1)]);
    // the child genesis stands on its own VLAD, with the null prev link
    // of every canonical genesis
    assert!(child_genesis.is_genesis());
    assert_eq!(
        child_genesis.prev_bytes(),
        Vec::from(&Multihash::default()).as_slice(),
    );
    assert_ne!(child_vlad.encode_into(), vlad.encode_into());
    // the parent records the fork names over its plain nodes
    assert_eq!(
        committed
            .get_value(&"/forks/child/vlad".try_into().expect("the path parses"))
            .cloned(),
        Some(Value::Data(child_vlad.encode_into())),
    );
    assert_eq!(
        committed
            .get_value(&"/forks/child/pubkey".try_into().expect("the path parses"))
            .cloned(),
        Some(Value::Data(Vec::from(&digest_of(&child_public)))),
    );
}

#[test]
fn the_child_records_its_parent_at_its_plain_path() {
    // the child's first non-genesis entry records the parent's VLAD at
    // its plain /parent path, under the child's own standing lock
    let parent = Site::new();
    let child = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = child.set;
    let mut committed = child.committed;
    let mut signer = Signer::new(primary_key);
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let ops = vec![file_op(
        "/parent",
        Value::Data(parent.set.vlad.encode_into()),
        &standing,
    )];
    let entry = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::new(),
        &mut signer,
    );
    assert!(!entry.is_genesis());
    assert_eq!(entry.locks().len(), 1);
    assert_eq!(
        address_of(&entry.locks()[0]),
        standing,
        "the child entry carries its own standing lock",
    );
    // the plain /parent path stays an ordinary node inside the child
    assert_eq!(
        committed
            .get_value(&"/parent".try_into().expect("the path parses"))
            .cloned(),
        Some(Value::Data(parent.set.vlad.encode_into())),
    );
    // the child binding stays the standing lock the genesis bound, and
    // no prev link crosses the logs
    assert_eq!(
        committed.node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&standing),
    );
}

#[test]
fn an_entry_rebinding_the_entry_node_appends() {
    // an entry that rebinds /entry over the standing lock carries the
    // standing container, and the append rides the gate's exact set
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    let fresh = stateful_key();
    let mut signer = Signer::with_keys(Vec::from([primary_key, fresh.clone()]));
    let ops = vec![
        Op::Update(
            "/keys/primary".try_into().expect("the path parses"),
            NodeUpdate {
                kind: None,
                value: Some(Value::Data(common::public_bytes(&fresh))),
                lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
            },
        ),
        entry_op(&address_of(&ENTRY_AUTHORIZATION_LOCK)),
    ];
    let entry = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::from([publication("/keys/primary", &fresh)]),
        &mut signer,
    );
    assert_eq!(entry.locks().len(), 2);
    assert_eq!(
        address_of(&entry.locks()[0]),
        address_of(&ENTRY_AUTHORIZATION_LOCK),
        "the authorization lock rides first",
    );
    assert_eq!(
        address_of(&entry.locks()[1]),
        address_of(&KEY_PUBLICATION_LOCK),
        "the publication lock rides at the published path",
    );
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(counts, vec![CheckCount::new(0), CheckCount::new(1)]);
}
