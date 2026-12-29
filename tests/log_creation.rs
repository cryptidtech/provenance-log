// SPDX-License-Identifier: Apache-2.0

//! Integration tests for log creation
//!
//! The suite covers the log builder's assembly and its rejections, the
//! genesis shape rule of the replay, the sequence-number identity and
//! VLAD rules the pass enforces, single and multi-entry log creation,
//! the entry builder's own version gate, and the fork model through two
//! independent sites: the parent records the fork at its plain paths,
//! the child records its parent, and no prev link crosses logs.

#[path = "common/mod.rs"]
mod common;

use common::{
    NullProvider, Signer, Site, append_entry_over, append_site_entry, build_entry, data_op,
    delete_op, digest_of, links_of, ml_dsa_key_of, next_seqno, public_bytes, site_lock,
    standing_bindings, standing_inputs, value_op,
};
use multi_cid::Cid;
use multi_trait::EncodeInto as _;
use multi_trait::Null as _;
use multi_vlad::Vlad;
use provenance_log::Kvp;
use provenance_log::Log;
use provenance_log::entry::BuildInputs;
use provenance_log::error::{EntryError, Error, LogError};
use provenance_log::lock::{LockBinding, ProofName};
use provenance_log::types::{CheckCount, SeqNo, Version};
use provenance_log::value::Value;
use std::collections::BTreeMap;

#[test]
fn the_log_builder_assembles_and_fills_the_links() {
    let site = Site::new();
    // the builder fills the foot and the head from the entries the
    // caller leaves unset, and the caller-given links win
    let rebuilt = provenance_log::log::Builder::new()
        .with_vlad(&site.vlad)
        .with_entries(&site.log.entries)
        .try_build()
        .expect("the log rebuilds from its entries");
    assert_eq!(rebuilt.vlad, site.log.vlad, "the vlad carries over");
    assert_eq!(rebuilt.foot, site.log.foot, "the foot fills");
    assert_eq!(rebuilt.head, site.log.head, "the head fills");
    let explicit = provenance_log::log::Builder::new()
        .with_vlad(&site.vlad)
        .with_foot(&rebuilt.foot)
        .with_head(&replayed_head(&site.log))
        .with_entries(&site.log.entries)
        .try_build()
        .expect("the explicit links build");
    assert_eq!(
        explicit.head,
        replayed_head(&site.log),
        "the explicit head wins"
    );
}

/// the head link the wire stores for one log, through the codec round
/// trip
#[must_use]
fn replayed_head(log: &Log) -> Cid {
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
    let rebuilt = provenance_log::log::Builder::new()
        .with_vlad(&site.log.vlad)
        .with_entries(&site.log.entries)
        .try_build();
    assert!(rebuilt.is_ok(), "the vlad-bearing build accepts");
}

#[test]
fn the_pass_rejects_a_log_whose_genesis_is_stripped() {
    let mut site = Site::new();
    // one appended entry over the site's own state, and the genesis
    // link stripped: the first processed entry is no genesis, so the
    // pass refuses the replay
    let bindings = standing_bindings(&site);
    let entry = append_site_entry(
        &mut site,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        bindings,
        Vec::new(),
    );
    let genesis_link = site.log.foot.clone();
    let mut stripped = site.log;
    stripped.entries.remove(&genesis_link);
    let link = entry.address().clone();
    stripped.entries.insert(link, entry);
    let mut reported = stripped.verify();
    // the foot link anchors the chain at the genesis entry: with the
    // genesis stripped the anchor names no entry of the map, and the
    // pass rejects at its foot before any entry runs
    match reported.next() {
        Some(Err(Error::Log(LogError::FootLinkMismatch))) => {}
        other => panic!("the stripped genesis rejects at its foot anchor: {other:?}"),
    }
}

/// one signer over a fresh copy of the given site signer's ring head
///
/// The copy keeps its own sink, so the copies of one test sign without
/// touching the site signer's state.
#[must_use]
fn signer_of(site: &Site) -> common::Signer {
    common::Signer::new(site.signer.key().clone())
}

#[test]
fn the_pass_rejects_a_seqno_gap() {
    let site = Site::new();
    // one entry at seqno two over the site's own vlad: the prev link is
    // the head, and the missing seqno one rejects the pass
    let governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&site.signer, governing.clone(), governing);
    let (gap, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        SeqNo::new(2),
        &site.log.head,
        &Cid::null(),
        &[],
        &inputs,
        &mut signer_of(&site),
    );
    // the head link advances with the gap entry, so the pass reads the
    // chain the links name: the anchors hold, and the seqno gap
    // rejects in the continuity checks of the pass
    let link = gap.address().clone();
    let mut pending = site.log;
    pending.head = link.clone();
    pending.entries.insert(link, gap);
    let pass: Result<Vec<_>, Error> = pending.verify().collect();
    assert!(
        matches!(&pass, Err(Error::Log(LogError::InvalidSeqno))),
        "the seqno gap rejects: {pass:?}",
    );
}

#[test]
fn the_pass_rejects_an_entry_of_another_vlad() {
    let mut site = Site::new();
    let other = Site::new();
    // a stage of the other site over its own state rides the other
    // VLAD: the pass keeps this log's genesis and rejects the outsider
    // entry's identity before every chain check
    let foreign_governing = vec![other.root_binding.clone()];
    let foreign_inputs =
        standing_inputs(&other.signer, foreign_governing.clone(), foreign_governing);
    let (foreign, _proposed) = build_entry(
        &other.vlad,
        &other.committed,
        SeqNo::new(1),
        &other.log.head,
        &Cid::null(),
        &[],
        &foreign_inputs,
        &mut signer_of(&other),
    );
    let link = foreign.address().clone();
    // the head link advances with the foreign stage, so the pass reads
    // the chain the links name: the anchors hold, and the replay
    // rejects the outsider entry's identity
    site.log.head = link.clone();
    site.log.entries.insert(link, foreign);
    let mut reported = site.log.verify();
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
    let mut site = Site::new();
    // the first entry replaces the primary key with a fresh key: the
    // /keys binding run proves the possession of the published key, and
    // the entry proof rides the standing root lock over the site signer
    let fresh = ml_dsa_key_of(33);
    let fresh_public = public_bytes(&fresh);
    // the signer admits the fresh key, so the build proves the
    // possession of the key it publishes, and the published key holds
    // the standing authorization for the following entries
    let mut replaced_signer = Signer::new(fresh.clone());
    site.signer.add_key(fresh);
    let ops = vec![
        data_op("/keys/primary", &fresh_public),
        value_op("/notes/hello", Value::Str(String::from("hello"))),
    ];
    let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let replaced = append_site_entry(
        &mut site,
        &ops,
        bindings,
        Vec::from([Some(fresh_public.clone())]),
    );
    // the possession proof rides the /keys run name, and the entry
    // proof rides the standing name
    assert!(replaced.proof(&ProofName::entry()).is_some());
    assert!(replaced.proof(&ProofName::op_lock(0, 1)).is_some());
    assert_eq!(replaced.seqno(), SeqNo::new(1));
    // the published fresh key holds the standing authorization now: the
    // next entry signs under it, and the standing root's primary route
    // verifies its proof against the committed state key
    let second_inputs = standing_inputs(
        &replaced_signer,
        standing_bindings(&site),
        standing_bindings(&site),
    );
    let second = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[value_op("/notes/again", Value::Str(String::from("again")))],
        &second_inputs,
        &mut replaced_signer,
    );
    assert_eq!(second.seqno(), SeqNo::new(2));
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(1)],
        "genesis, two appends over the standing primary route",
    );
    assert_eq!(site.log.head, *second.address(), "the head advanced");
    assert_eq!(site.log.iter().count(), 3, "the log carries three entries");
    assert_eq!(
        site.committed
            .get_value(&"/keys/primary".try_into().expect("the path parses"))
            .cloned(),
        Some(Value::Data(fresh_public)),
    );
}

#[test]
fn the_entry_builder_rejects_an_unsupported_version() {
    let site = Site::new();
    // the builder stages the caller's version, and an unsupported one
    // rejects at the build, before any prover run
    let governing = vec![site.root_binding.clone()];
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: Vec::from(b"the version rejects first"),
        bindings: governing.clone(),
        governing,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let rejected = provenance_log::entry::Builder::new()
        .with_version(Version::new(2))
        .with_vlad(&site.vlad)
        .try_build(&Kvp::new(), &Kvp::new(), &NullProvider, &inputs);
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(2)))),
        "the unsupported version rejects: {rejected:?}",
    );
}

#[test]
fn the_fork_model_rides_two_sites_and_plain_paths() {
    // the parent log records the fork at its plain paths, and the child
    // log runs its own site build: two independent VLADs and two
    // genesis entries that share no link
    let mut parent = Site::new();
    let child = Site::new();
    // the fork record stores the child key's digest: the keys rule
    // binds every multikey value to /keys/, so a plain path carries a
    // digest and not the key bytes
    let child_public = public_bytes(child.signer.key());
    let ops = vec![
        value_op("/forks/child/vlad", Value::Data(child.vlad.encode_into())),
        value_op(
            "/forks/child/pubkey",
            Value::Data(Vec::from(&digest_of(&child_public))),
        ),
    ];
    let parent_bindings = standing_bindings(&parent);
    let _forked = append_site_entry(&mut parent, &ops, parent_bindings, Vec::new());
    let counts: Vec<CheckCount> = parent
        .log
        .verify()
        .map(|item| item.expect("the parent log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1)],
        "the appended entry passes at the standing root's second check",
    );
    // the child genesis stands on its own VLAD, with the null prev link
    // of every genesis entry
    let child_genesis_link = child.log.foot.clone();
    let child_genesis = &child.log.entries[&child_genesis_link];
    assert!(child_genesis.is_genesis());
    assert_eq!(child_genesis.prev(), &Cid::null());
    assert_ne!(child.vlad.encode_into(), parent.vlad.encode_into());
    // the parent records the fork names over its plain paths
    assert_eq!(
        parent
            .committed
            .get_value(&"/forks/child/vlad".try_into().expect("the path parses"))
            .cloned(),
        Some(Value::Data(child.vlad.encode_into())),
    );
    assert_eq!(
        parent
            .committed
            .get_value(&"/forks/child/pubkey".try_into().expect("the path parses"))
            .cloned(),
        Some(Value::Data(Vec::from(&digest_of(&child_public)))),
    );
}

#[test]
fn the_child_records_its_parent_at_its_plain_path() {
    // the child's first non-genesis entry records the parent's VLAD at
    // its plain /parent path, under the child's own root binding
    let parent = Site::new();
    let mut child = Site::new();
    let ops = vec![value_op("/parent", Value::Data(parent.vlad.encode_into()))];
    let child_bindings = standing_bindings(&child);
    let entry = append_site_entry(&mut child, &ops, child_bindings, Vec::new());
    assert!(!entry.is_genesis());
    assert_eq!(entry.locks().len(), 2);
    assert_eq!(
        entry.locks()[0].lock(),
        &child.root_lock,
        "the child entry carries its own root binding",
    );
    // the plain /parent path stays an ordinary value inside the child
    assert_eq!(
        child
            .committed
            .get_value(&"/parent".try_into().expect("the path parses"))
            .cloned(),
        Some(Value::Data(parent.vlad.encode_into())),
    );
    // the child binding stays the root lock the genesis bound, and no
    // prev link crosses the logs
    assert_eq!(child.root_binding.path().as_str(), "/");
}

#[test]
fn an_entry_adding_a_secondary_binding_appends() {
    // an entry whose binding list adds one delegate lock at a branch
    // path appends: the root authorization covers the binding list, and
    // no per-target bind run exists for a collection whose only cover
    // is the root binding
    let mut site = Site::new();
    let delegate = site_lock(&public_bytes(site.signer.key()));
    let bindings = vec![
        site.root_binding.clone(),
        site.keys_binding.clone(),
        LockBinding::new(
            "/notes/".try_into().expect("the branch path parses"),
            delegate,
        )
        .expect("the branch binds"),
    ];
    // the delegate binding installs with no run of its own: its seat
    // covers the targets of the following entries, and this entry's own
    // op rides the authorization of the standing root binding alone
    let governing = standing_bindings(&site);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: site.signer.public(),
        bindings,
        governing,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let entry = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &inputs,
        &mut site.signer,
    );
    assert_eq!(entry.locks().len(), 3);
    assert!(entry.proof(&ProofName::entry()).is_some());
    let names: Vec<&str> = entry.proof_names().map(ProofName::as_str).collect();
    assert_eq!(
        names,
        Vec::<&str>::from(["entry"]),
        "the install rides the entry proof alone"
    );
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1)],
        "the secondary binding's entry passes at the standing root's second check",
    );
}

#[test]
fn the_links_follow_the_lipmaa_rule() {
    let mut site = Site::new();
    let one_bindings = standing_bindings(&site);
    let _one = append_site_entry(
        &mut site,
        &[value_op("/notes/one", Value::Str(String::from("one")))],
        one_bindings,
        Vec::new(),
    );
    // the second append and the third: the lipmaa link of one lipmaa
    // position names its target, and a plain position carries the null
    // link
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    assert_eq!(prev, site.log.head.clone(), "the prev link heads");
    let two = if seqno.is_lipmaa() {
        lipmaa
    } else {
        Cid::null()
    };
    let second_bindings = standing_bindings(&site);
    let second = append_site_entry(
        &mut site,
        &[value_op("/notes/two", Value::Str(String::from("two")))],
        second_bindings,
        Vec::new(),
    );
    assert_eq!(second.lipmaa(), &two, "the lipmaa link follows the rule");
    let count = site
        .log
        .verify()
        .inspect(|item| {
            item.as_ref().expect("the log verifies");
        })
        .count();
    assert_eq!(count, 3, "three entries verify");
}

#[test]
fn a_delete_op_removes_one_value() {
    let mut site = Site::new();
    let one_bindings = standing_bindings(&site);
    let _one = append_site_entry(
        &mut site,
        &[data_op("/notes/one", b"one")],
        one_bindings,
        Vec::new(),
    );
    let del_bindings = standing_bindings(&site);
    let _removed = append_site_entry(
        &mut site,
        &[delete_op("/notes/one")],
        del_bindings,
        Vec::new(),
    );
    let key = "/notes/one".try_into().expect("the path parses");
    assert_eq!(site.committed.get_value(&key), None, "the delete lands");
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(1)],
        "both appends pass at the standing root's second check",
    );
}
