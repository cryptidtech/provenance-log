// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the verification flows
//!
//! The suite covers the standing entry-authorization run over appended
//! entries and the reported check counts, a foreign signer's rejection,
//! the entry proof erasure, the canonical proof order, key replacement,
//! the lock rules of the acceptance gate, the entry-authorization proof
//! of a genesis entry, the binding that a later publication makes
//! necessary, the recovery-key priority, and the delegation lock change
//! on `/entry`.

#[path = "common/mod.rs"]
mod common;

use common::{
    address_of, append_entry, append_entry_over, build_entry, bytes_value, custom_verifier,
    entry_op, file_op, folder_op, links_of, next_seqno, public_bytes, publication, push, reference,
    stage_appended_entry, standing_inputs, stateful_key, Signer, Site,
};
use multi_hash::Multihash;
use multi_trait::EncodeInto as _;
use multi_transcript::Command;
use provenance_log::context::EvalError;
use provenance_log::entry::canonical_address;
use provenance_log::entry::{BuildInputs, Publication};
use provenance_log::error::{EntryError, ProposalError};
use provenance_log::genesis::Genesis;
use provenance_log::node::{LockAddress, NodeKind, NodeUpdate};
use provenance_log::op::Op;
use provenance_log::pairs::Kvp;
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::proposal::gate;
use provenance_log::transcripts::{
    entry_authorization_prover, verify_lock, ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK,
};
use provenance_log::types::{CheckCount, SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{Entry, Error};
use std::sync::LazyLock;

/// the delegation verifier of the delegation flow, whose two checks bind
/// the published key at `/keys/delegate`
static DELEGATION_LOCK: LazyLock<Multiproof> =
    LazyLock::new(|| common::ea_verifier_over("/keys/delegate"));

#[test]
fn a_site_log_verifies_and_reports_its_flows() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    let mut signer = Signer::new(primary_key);
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let ops = vec![
        folder_op("/notes", &standing),
        file_op("/notes/hello", Value::Str(String::from("hello")), &standing),
    ];
    let entry = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::new(),
        &mut signer,
    );
    // the genesis run returns Success(0), and a primary-key proof passes
    // the second check: Success(1)
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(counts, vec![CheckCount::new(0), CheckCount::new(1)]);
    // the last item carries the appended entry, the state its ops leave,
    // and the one-time positions its runs consumed
    let mut items: Vec<_> = log.verify().collect();
    assert_eq!(items.len(), 2);
    let last = items
        .pop()
        .expect("two entries")
        .expect("the second entry verifies");
    assert_eq!(last.entry, entry, "the last item is the appended entry");
    assert_eq!(
        last.state
            .get_value(&"/notes/hello".try_into().expect("the path parses")),
        Some(&Value::Str(String::from("hello"))),
        "the state carries the op",
    );
    assert!(
        !last.consumed.is_empty(),
        "the appended entry consumed one-time positions",
    );
    // the entry carries exactly its evaluated lock, at the standing
    // address the committed /entry node binds
    assert_eq!(entry.locks().len(), 1);
    assert_eq!(
        LockAddress::of_lock(&entry.locks()[0]).expect("the lock digests"),
        standing,
    );
}

#[test]
fn a_foreign_signer_rejects_the_append() {
    let site = Site::new();
    let Genesis { mut log, vlad, .. } = site.set;
    let committed = site.committed;
    let mut foreign = Signer::new(stateful_key());
    // the build signs the entry proof under the foreign key, and the
    // standing verifier resolves the committed keys, so every check fails
    let inputs = standing_inputs(&foreign, Vec::new());
    let entry = stage_appended_entry(&log, &vlad, &committed, &[], &inputs, &mut foreign);
    let before = log.entries.len();
    let rejected = log.try_append(&entry);
    assert!(
        matches!(&rejected, Err(Error::Eval(EvalError::Provider { .. }))),
        "the foreign signature rejects at replay: {rejected:?}",
    );
    assert_eq!(log.entries.len(), before, "the log stayed unchanged");
    // the direct lock run over a fresh one-time ledger also keeps the
    // foreign signature from any passing check
    let seed = provenance_log::pairs::OneTimePairs::new();
    let provider =
        provenance_log::provider::PlogProvider::new(Purpose::EventAuthorization, Vec::new())
            .with_seed(&seed);
    let run = verify_lock(
        &ENTRY_AUTHORIZATION_LOCK,
        &committed,
        &committed,
        &entry,
        &provider,
        None,
    );
    assert_eq!(run.expect("the run evaluates"), None);
}

#[test]
fn the_erased_entry_proof_rejects_the_run() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut signer = Signer::new(primary_key);
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let ops = vec![folder_op("/notes", &standing)];
    // the staged entry rides the next seqno without committing, so the
    // replay gate of the erased variant is the caller's decision
    let entry = stage_appended_entry(
        &log,
        &vlad,
        &site.committed,
        &ops,
        &standing_inputs(&signer, Vec::new()),
        &mut signer,
    );
    assert!(entry.proof("entry").is_some(), "the entry proof carries");
    // the erased wire drops one proof from the proofs map, and the decode
    // of the erased wire loses the entry proof alone
    let erased = entry.encode_without_proof(Some("entry"));
    let decoded = Entry::try_from(erased.as_slice()).expect("the erased wire decodes");
    assert!(decoded.proof("entry").is_none(), "the proof erased");
    assert_eq!(
        decoded.proof_names().count(),
        0,
        "the entry carried one proof alone",
    );
    // the reserved /proofs resolution of a missing proof hands the run a
    // folder read, and the codec rejects the framed signature inside
    let rejected = verify_lock(
        &ENTRY_AUTHORIZATION_LOCK,
        &site.committed,
        &site.committed,
        &decoded,
        &provenance_log::provider::PlogProvider::new(Purpose::EventAuthorization, Vec::new()),
        None,
    );
    assert!(
        matches!(&rejected, Err(EvalError::Provider { .. })),
        "the erased proof rejects: {rejected:?}",
    );
    // and the log replay of the erased entry rejects the same way
    let rejected = log.try_append(&decoded);
    assert!(
        matches!(&rejected, Err(Error::Eval(EvalError::Provider { .. }))),
        "the erased entry rejects at replay: {rejected:?}",
    );
}

#[test]
fn the_wire_rejects_an_out_of_order_proof_list() {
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
    // one entry with the entry proof and one publication proof: the map
    // carries the names in ascending order
    let op = Op::Update(
        "/keys/relay".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Data(public_bytes(&fresh))),
            lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
        },
    );
    let entry = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &[op],
        Vec::from([publication("/keys/relay", &fresh)]),
        &mut signer,
    );
    let names: Vec<&str> = entry.proof_names().collect();
    assert_eq!(
        names,
        vec!["entry", "keys/relay"],
        "the ascending map order"
    );
    // the canonical wire digests into the address, and one replay of the
    // wire decodes to the same entry bytes
    let canonical = entry.encode_canonical();
    let replayed = Entry::try_from(canonical.as_slice()).expect("the canonical wire decodes");
    assert_eq!(replayed, entry);
    assert_eq!(
        canonical_address(&canonical).expect("the address digests"),
        *entry.address(),
        "the address digests the canonical bytes",
    );
    // the same two proofs in one reversed wire list reject with the
    // unordered-proofs rule: the wire order is canonical
    let proofs: Vec<(&str, &[u8])> = entry.proofs().collect();
    let mut reversed = entry.encode_body();
    reversed.extend(
        u64::try_from(proofs.len())
            .expect("the count fits")
            .encode_into(),
    );
    for (name, bytes) in proofs.iter().rev() {
        reversed.extend(
            u64::try_from(name.len())
                .expect("the name length fits")
                .encode_into(),
        );
        reversed.extend_from_slice(name.as_bytes());
        reversed.extend(
            u64::try_from(bytes.len())
                .expect("the byte length fits")
                .encode_into(),
        );
        reversed.extend_from_slice(bytes);
    }
    let rejected = Entry::try_from(reversed.as_slice());
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::UnorderedProofs))),
        "the reversed proof list rejects: {rejected:?}",
    );
}

#[test]
fn key_replacement_takes_effect_for_the_next_appends() {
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
    // the first entry publishes the fresh key at the primary path and is
    // itself authorized under the committed old primary
    let op = Op::Update(
        "/keys/primary".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Data(public_bytes(&fresh))),
            lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
        },
    );
    let _appended = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &[op],
        Vec::from([publication("/keys/primary", &fresh)]),
        &mut signer,
    );
    assert_eq!(
        committed.get_value(&"/keys/primary".try_into().expect("the path parses")),
        Some(&Value::Data(public_bytes(&fresh))),
        "the committed primary holds the replacement",
    );
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(counts, vec![CheckCount::new(0), CheckCount::new(1)]);
    // a signature of an unpublished key now fails every check of the
    // standing verifier, so its append rejects
    let outsider_signer = Signer::new(stateful_key());
    let inputs = standing_inputs(&outsider_signer, Vec::new());
    let mut staging = Signer::new(outsider_signer.key().clone());
    let rejected_entry = stage_appended_entry(&log, &vlad, &committed, &[], &inputs, &mut staging);
    let rejected = log.try_append(&rejected_entry);
    assert!(
        matches!(&rejected, Err(Error::Eval(EvalError::Provider { .. }))),
        "the unpublished key's signature rejects: {rejected:?}",
    );
    // the replacement key's next leaf authorizes the next entry under
    // the committed primary
    let mut staging = Signer::new(signer.key_of(1).clone());
    let inputs = standing_inputs(&staging, Vec::new());
    let next = stage_appended_entry(&log, &vlad, &committed, &[], &inputs, &mut staging);
    log.try_append(&next)
        .expect("the committed primary authorizes the next entry");
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(1)],
    );
}

#[test]
fn a_prover_container_used_as_a_lock_rejects() {
    let site = Site::new();
    let Genesis {
        vlad,
        genesis_entry,
        primary_key,
        ..
    } = site.set;
    let mut signer = Signer::new(primary_key);
    // an empty state whose /entry node binds a prover container
    let prover = entry_authorization_prover(b"any handle");
    let mut committed = Kvp::new();
    committed
        .apply_op(&entry_op(&address_of(&prover)))
        .expect("the binding applies");
    let inputs = BuildInputs {
        authorization_lock: prover,
        authorization_prover: entry_authorization_prover(&signer.public()),
        publications: Vec::new(),
        genesis: false,
    };
    // the entry rides a non-genesis shape, so the gate's authorization
    // branch resolves the committed binding and rejects its prover role
    let (entry, _proposed) = build_entry(
        &vlad,
        &committed,
        SeqNo::new(1),
        genesis_entry.address(),
        &Multihash::default(),
        &[],
        &inputs,
        &mut signer,
    );
    // rule one of the lock rules rejects at the resolver: a lock is a
    // verifier container
    let rejected = gate(&entry, &committed);
    assert!(
        matches!(rejected, Err(Error::Proposal(ProposalError::ProverLock))),
        "the prover container as a lock rejects: {rejected:?}",
    );
}

#[test]
fn the_two_check_rule_rejects_a_thin_authorization_lock() {
    let site = Site::new();
    let Genesis {
        vlad,
        genesis_entry,
        primary_key,
        ..
    } = site.set;
    let mut signer = Signer::new(primary_key);
    // the thin verifier carries one detached check command
    let thin = custom_verifier(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            bytes_value(&64_u64.encode_into()),
            reference("/keys/primary"),
        ],
        vec![
            push(0),
            push(1),
            push(2),
            Command::Absorb,
            push(3),
            push(4),
            Command::Squeeze,
            Command::Over,
            Command::Over,
            push(5),
            Command::CheckDetachedSignature,
            Command::Pop,
        ],
    );
    let mut committed = Kvp::new();
    committed
        .apply_op(&entry_op(&address_of(&thin)))
        .expect("the binding applies");
    let inputs = BuildInputs {
        authorization_lock: thin,
        authorization_prover: entry_authorization_prover(&signer.public()),
        publications: Vec::new(),
        genesis: false,
    };
    // the entry rides a non-genesis shape, so the gate's authorization
    // branch resolves the committed binding and rejects its check count
    let (entry, _proposed) = build_entry(
        &vlad,
        &committed,
        SeqNo::new(1),
        genesis_entry.address(),
        &Multihash::default(),
        &[],
        &inputs,
        &mut signer,
    );
    let rejected = gate(&entry, &committed);
    assert!(
        matches!(
            rejected,
            Err(Error::Proposal(ProposalError::ThinAuthorization {
                checks: 1
            }))
        ),
        "the thin authorization lock rejects: {rejected:?}",
    );
}

#[test]
fn a_leaf_lock_of_a_foreign_purpose_rejects() {
    let site = Site::new();
    let Genesis {
        log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let committed = site.committed;
    let fresh = stateful_key();
    let mut signer = Signer::with_keys(Vec::from([primary_key, fresh.clone()]));
    // the op's value is a public Multikey, so the op is a key publication
    // whose proposed binding points at the entry-authorization lock
    let op = Op::Update(
        "/keys/relay".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Data(public_bytes(&fresh))),
            lock: Some(address_of(&ENTRY_AUTHORIZATION_LOCK)),
        },
    );
    let publication = Publication {
        path: "/keys/relay".try_into().expect("the path parses"),
        lock: ENTRY_AUTHORIZATION_LOCK.clone(),
        prover: entry_authorization_prover(&public_bytes(&fresh)),
    };
    let inputs = standing_inputs(&signer, Vec::from([publication]));
    let (entry, _proposed) = build_entry(
        &vlad,
        &committed,
        next_seqno(&log),
        &log.head,
        &Multihash::default(),
        &[op],
        &inputs,
        &mut signer,
    );
    // the resolved leaf lock carries the foreign purpose, and the
    // resolution rejects before the exact-set comparison runs
    let rejected = gate(&entry, &committed);
    assert!(
        matches!(
            rejected,
            Err(Error::Proposal(ProposalError::LeafPurposeNotKeyPublication))
        ),
        "the foreign leaf purpose rejects: {rejected:?}",
    );
}

#[test]
fn the_missing_evaluated_lock_rejects_the_gate() {
    let site = Site::new();
    let Genesis {
        vlad, primary_key, ..
    } = site.set;
    let mut signer = Signer::new(primary_key);
    // the committed /entry node binds the key-publication lock, and the
    // entry carries the standing entry-authorization lock alone, so the
    // binding the state names resolves no carried container
    let mut committed = site.committed;
    committed
        .apply_op(&entry_op(&address_of(&KEY_PUBLICATION_LOCK)))
        .expect("the binding applies");
    let inputs = standing_inputs(&signer, Vec::new());
    let (entry, _proposed) = build_entry(
        &vlad,
        &committed,
        SeqNo::new(2),
        &Multihash::default(),
        &Multihash::default(),
        &[],
        &inputs,
        &mut signer,
    );
    let rejected = gate(&entry, &committed);
    assert!(
        matches!(
            rejected,
            Err(Error::Proposal(ProposalError::MissingEvaluatedLock { .. }))
        ),
        "the missing evaluated lock rejects: {rejected:?}",
    );
}

#[test]
fn a_stored_binding_becomes_necessary_when_the_path_publishes() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    let fresh = stateful_key();
    let relay = stateful_key();
    // the first entry publishes the fresh key at the primary path, and
    // stores the relay placeholder whose file binds the key-publication
    // address without publishing a key: the binding stays unevaluated
    let ops = vec![
        Op::Update(
            "/keys/primary".try_into().expect("the path parses"),
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Data(public_bytes(&fresh))),
                lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
            },
        ),
        file_op(
            "/keys/relay",
            Value::Str(String::from("placeholder")),
            &address_of(&KEY_PUBLICATION_LOCK),
        ),
    ];
    let mut signer = Signer::with_keys(Vec::from([primary_key, fresh.clone()]));
    let _appended = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::from([publication("/keys/primary", &fresh)]),
        &mut signer,
    );
    // the second entry publishes the relay key at the bound path: the
    // stored binding becomes the evaluated leaf lock of the entry
    let ops = vec![Op::Update(
        "/keys/relay".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Data(public_bytes(&relay))),
            lock: None,
        },
    )];
    let mut signer = Signer::with_keys(Vec::from([signer.key_of(1).clone(), relay.clone()]));
    let _appended = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::from([publication("/keys/relay", &relay)]),
        &mut signer,
    );
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(1)],
    );
    assert_eq!(
        committed.get_value(&"/keys/relay".try_into().expect("the path parses")),
        Some(&Value::Data(public_bytes(&relay))),
        "the relay key published",
    );
}

#[test]
fn the_recovery_key_priority_orders_the_check_counts() {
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
    // the first entry replaces the threshold recovery key with the fresh
    // key, and stays authorized under the primary: Success(1)
    let op = Op::Update(
        "/keys/recovery".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Data(public_bytes(&fresh))),
            lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
        },
    );
    let _appended = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &[op],
        Vec::from([publication("/keys/recovery", &fresh)]),
        &mut signer,
    );
    // the fresh key's next leaf signs the next entry, and the standing
    // verifier's first check binds the replaced recovery key: Success(0)
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let _appended = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &[
            folder_op("/notes", &standing),
            file_op(
                "/notes/recovered",
                Value::Str(String::from("recovered")),
                &standing,
            ),
        ],
        Vec::new(),
        &mut Signer::new(signer.key_of(1).clone()),
    );
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(0)],
    );
}

#[test]
fn the_genesis_entry_carries_exactly_its_publication_locks() {
    let site = Site::new();
    let entry = &site.set.genesis_entry;
    // the genesis runs the VLAD's genesis lock, which no locks list
    // carries, so the entry carries its publication leaf locks alone
    assert!(entry.is_genesis());
    assert_eq!(entry.locks().len(), 1);
    assert_eq!(
        LockAddress::of_lock(&entry.locks()[0]).expect("the lock digests"),
        address_of(&KEY_PUBLICATION_LOCK),
    );
    let names: Vec<&str> = entry.proof_names().collect();
    assert_eq!(names, vec!["entry", "keys/primary", "keys/recovery"]);
    // the structural gate accepts the genesis entry over the empty state
    gate(entry, &Kvp::new()).expect("the genesis gate accepts");
    // and the committed state binds /entry to the standing lock, which
    // every following entry resolves
    assert_eq!(
        site.committed
            .node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&address_of(&ENTRY_AUTHORIZATION_LOCK)),
    );
}

#[test]
fn the_delegation_lock_change_rides_the_following_key() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    let delegate = stateful_key();
    let mut signer = Signer::with_keys(Vec::from([primary_key, delegate.clone()]));
    // the first entry publishes the delegate key and changes the /entry
    // binding to the delegation lock, under the standing authorization
    let delegation = DELEGATION_LOCK.clone();
    let ops = vec![
        Op::Update(
            "/keys/delegate".try_into().expect("the path parses"),
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Data(public_bytes(&delegate))),
                lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
            },
        ),
        entry_op(&address_of(&delegation)),
    ];
    let _appended = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::from([publication("/keys/delegate", &delegate)]),
        &mut signer,
    );
    // the committed binding now names the delegation lock, and the
    // delegate's next leaf authorizes the next entry of the log
    assert_eq!(
        committed.node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&address_of(&delegation)),
        "the binding changed",
    );
    let mut delegate_signer = Signer::new(signer.key_of(1).clone());
    let inputs = BuildInputs {
        authorization_lock: delegation.clone(),
        authorization_prover: entry_authorization_prover(&public_bytes(&delegate)),
        publications: Vec::new(),
        genesis: false,
    };
    let entry = append_entry_over(
        &mut log,
        &vlad,
        &mut committed,
        &[],
        &inputs,
        &mut delegate_signer,
    );
    // the delegation proof passes at the first check: Success(0)
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(0)],
    );
    // the entry carries exactly the delegation lock
    assert_eq!(entry.locks().len(), 1);
    assert_eq!(
        LockAddress::of_lock(&entry.locks()[0]).expect("the lock digests"),
        address_of(&delegation),
    );
}

#[test]
fn the_concurrent_verification_of_one_log_is_deterministic() {
    let site = Site::new();
    let Genesis { log, .. } = site.set;
    let counts: Vec<CheckCount> = log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    let shared = std::sync::Arc::new(log);
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let log = std::sync::Arc::clone(&shared);
            std::thread::spawn(move || {
                log.verify()
                    .map(|item| item.expect("the concurrent pass verifies").count)
                    .collect::<Vec<CheckCount>>()
            })
        })
        .collect();
    for handle in handles {
        assert_eq!(
            handle.join().expect("the thread runs"),
            counts,
            "every concurrent pass agrees",
        );
    }
}

#[test]
fn an_appended_entry_links_the_head_and_advances_it() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let committed = site.committed;
    let mut signer = Signer::new(primary_key);
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let ops = vec![folder_op("/notes", &standing)];
    let seqno = next_seqno(&log);
    let links = links_of(&log, seqno);
    let prev_wire = Vec::from(&links.0);
    let lipmaa_wire = Vec::from(&links.1);
    let null_wire = Vec::from(&Multihash::default());
    let (entry, _proposed) = build_entry(
        &vlad,
        &committed,
        seqno,
        &links.0,
        &links.1,
        &ops,
        &standing_inputs(&signer, Vec::new()),
        &mut signer,
    );
    // the previous link is the head of the log before the append
    assert_eq!(entry.prev_bytes(), prev_wire.as_slice(), "the head link");
    // the lipmaa link rides the lipmaa position of the sequence number,
    // and stays null elsewhere
    if seqno.is_lipmaa() {
        assert_eq!(entry.lipmaa_bytes(), lipmaa_wire.as_slice(), "the backlink");
    } else {
        assert_eq!(entry.lipmaa_bytes(), null_wire.as_slice(), "the null link");
    }
    log.try_append(&entry).expect("the entry appends");
    assert_eq!(log.head, *entry.address(), "the head advanced");
    assert_eq!(&log.foot, log.iter().next().expect("one entry").address());
    drop(committed);
}

#[test]
fn the_wire_version_patch_of_one_entry_rejects() {
    let site = Site::new();
    let Genesis {
        vlad, primary_key, ..
    } = site.set;
    let committed = site.committed;
    let mut signer = Signer::new(primary_key);
    let inputs = standing_inputs(&signer, Vec::new());
    let (entry, _proposed) = build_entry(
        &vlad,
        &committed,
        SeqNo::FIRST,
        &Multihash::default(),
        &Multihash::default(),
        &[],
        &inputs,
        &mut signer,
    );
    assert_eq!(entry.version(), Version::CURRENT);
    // the version field of the wire sits behind the two-byte sigil
    // varuint of 0x1209, so one patched byte makes an unsupported version
    let mut wired = entry.encode_canonical();
    wired[2] = 2;
    let rejected = Entry::try_from(wired.as_slice());
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(2)))),
        "the patched version rejects: {rejected:?}",
    );
}
