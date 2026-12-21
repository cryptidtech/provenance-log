// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the verification flows
//!
//! The suite covers the standing entry-authorization run over appended
//! entries and the reported check counts, a foreign signer's rejection,
//! the entry proof erasure, the canonical proof order, key replacement,
//! the lock rules of the acceptance gate, the entry-authorization proof
//! of a genesis entry, the binding that a later publication makes
//! necessary, the recovery-key priority, the delegation lock change
//! on `/entry`, the SHA3-512 sigil run of the entry context under the
//! `fips` feature, the unresolved `signer` reference of a direct prover
//! run, and the full-set rebind of an out-of-set verifier guard.

#[path = "common/mod.rs"]
mod common;

use common::{
    NullProvider, Signer, Site, address_of, append_entry, append_entry_over, build_entry,
    bytes_value, custom_lock, ea_lock_over, ea_verifier_over, entry_op, file_op, folder_op,
    links_of, next_seqno, public_bytes, publication, push, reference, stage_appended_entry,
    standing_inputs, stateful_key,
};
use multi_hash::Multihash;
use multi_proof::{Builder, Context as _, FullSet, PublicValue, Stack};
use multi_trait::EncodeInto as _;
use multi_transcript::{Instruction, TranscriptRole, ValueIndex};
use provenance_log::context::{EntryContext, EvalError};
use provenance_log::engine::LockInstruction;
use provenance_log::entry::canonical_address;
use provenance_log::entry::{BuildInputs, Publication};
use provenance_log::error::{EntryError, ProposalError};
use provenance_log::genesis::Genesis;
use provenance_log::node::{LockAddress, NodeKind, NodeUpdate};
use provenance_log::op::Op;
use provenance_log::pairs::Kvp;
use provenance_log::proof::{Family, Multiproof, Purpose};
use provenance_log::proposal::gate;
use provenance_log::transcripts::{
    ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK, prove, verify_lock,
};
use provenance_log::types::{CheckCount, SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{Entry, Error, PlogEngine};
use std::sync::LazyLock;

/// the delegation lock of the delegation flow, whose verifier checks both
/// bind the published key at `/keys/delegate`, and whose prover signs the
/// same challenge with the key the relative name `signer` names
static DELEGATION_LOCK: LazyLock<Multiproof> = LazyLock::new(|| ea_lock_over("/keys/delegate"));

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
fn a_lock_without_a_prover_rejects_the_proof_run() {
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
    let ops = vec![folder_op("/notes", &standing)];
    let entry = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &ops,
        Vec::new(),
        &mut signer,
    );
    // the verifier-only container is a valid lock: the direct verifier
    // run over the entry checks the proof at the primary key and passes
    let lock = ea_verifier_over("/keys/primary");
    let provider = signer.provider(Purpose::EventAuthorization);
    let checked = verify_lock(&lock, &committed, &committed, &entry, &provider, None);
    assert_eq!(
        checked
            .expect("the verifier-only lock verifies")
            .map(|pass| pass.count),
        Some(CheckCount::new(0)),
        "the verifier-only lock is a valid checking container",
    );
    // the proof run of the same container rejects: the container carries
    // no prover transcript, and the named error reports it
    let failed = prove(
        &lock,
        &committed,
        &committed,
        &entry,
        &provider,
        None,
        &signer.public(),
    );
    assert!(
        matches!(failed, Err(EvalError::MissingProver)),
        "the empty prover transcript rejects the proof run: {failed:?}",
    );
    // and the build over the same container rejects at its prover run
    let inputs = BuildInputs {
        authorization_lock: lock,
        authorization_signer: signer.public(),
        publications: Vec::new(),
        genesis: false,
    };
    let rejected = provenance_log::entry::Builder::new()
        .with_vlad(&vlad)
        .with_prev(&Multihash::default())
        .with_lipmaa(&Multihash::default())
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&[])
        .try_build(&committed, &committed, &provider, &inputs);
    assert!(
        matches!(rejected, Err(Error::Eval(EvalError::MissingProver))),
        "the build over the prover-less lock rejects: {rejected:?}",
    );
}

#[test]
fn the_two_signer_paths_rule_rejects_a_thin_authorization_lock() {
    let site = Site::new();
    let Genesis {
        vlad,
        genesis_entry,
        primary_key,
        ..
    } = site.set;
    let mut signer = Signer::new(primary_key);
    // the thin verifier carries one detached check command, and its
    // prover signs the same challenge with the key the relative name
    // `signer` names, so the build completes and the lock rules reject
    // the one-path form at the gate
    let thin = custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/primary"),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            LockInstruction::Over,
            LockInstruction::Over,
            push(5),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Pop,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    );
    let mut committed = Kvp::new();
    committed
        .apply_op(&entry_op(&address_of(&thin)))
        .expect("the binding applies");
    let inputs = BuildInputs {
        authorization_lock: thin,
        authorization_signer: signer.public(),
        publications: Vec::new(),
        genesis: false,
    };
    // the entry rides a non-genesis shape, so the gate's authorization
    // branch resolves the committed binding and rejects its signer paths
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
            Err(Error::Proposal(ProposalError::AuthorizationLockThin {
                paths: 1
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
        lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        signer: public_bytes(&fresh),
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
    let delegation = (*DELEGATION_LOCK).clone();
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
        authorization_signer: public_bytes(&delegate),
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

/// the provider that passes every check, and its verdict
///
/// The check-answer provider of the SHA3-512 sigil run of the default
/// build: the one plain check of the verifier transcript passes, so the
/// default-build run proves the sigil. The `fips` build rejects the
/// sigil before any provider call, so the twin carries no cfg twin of
/// its own.
#[cfg(not(feature = "fips"))]
mod passing {
    use multi_proof::{CryptoProvider, MpcithInputs, Verdict};
    use provenance_log::provider::{PassDetail, PassDetailled};

    /// the provider whose every check passes
    #[derive(Debug)]
    pub struct PassProvider;

    /// the error of the passing provider, which no method raises
    #[derive(Debug)]
    pub struct PassError;

    impl core::fmt::Display for PassError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "the passing provider does no work")
        }
    }

    impl std::error::Error for PassError {}

    /// the check verdict of the passing provider, always passed
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PassVerdict;

    impl Verdict for PassVerdict {
        fn passed(&self) -> bool {
            true
        }
    }

    impl PassDetailled for PassVerdict {
        fn pass_detail(&self) -> Option<&PassDetail> {
            None
        }
    }

    impl CryptoProvider for PassProvider {
        type Check = PassVerdict;
        type Error = PassError;

        fn hash(&self, data: &[u8], _codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
            Ok(data.to_vec())
        }

        fn sign(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok([0x11, 0x22].to_vec())
        }

        fn encapsulate(
            &self,
            _plaintext: &[u8],
            _public_key: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok([0x33, 0x44].to_vec())
        }

        fn check_decapsulate(
            &self,
            _sealed: &[u8],
            _expected: &[u8],
            _key_handle: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_combined_signature(
            &self,
            _signature: &[u8],
            _expected_msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_detached_signature(
            &self,
            _context: &[u8],
            _signature: &[u8],
            _msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_preimage(
            &self,
            _preimage: &[u8],
            _digest: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn prove_possession(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(b"possession-proof".to_vec())
        }

        fn check_possession(
            &self,
            _context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }
    }
}

/// the event-authorization lock whose public value 0 carries the sigil
/// of SHA3-512
///
/// The builder owns public value 0, so the caller's three byte values
/// take the positions `1..=3` of the table, and the verifier checks one
/// detached signature over them. Every check-answer provider passes that
/// check.
#[must_use]
fn sha3_sigil_lock() -> Multiproof {
    Builder::<Purpose, Family, PlogEngine>::engine(Purpose::EventAuthorization, Family::Signature)
        .public_values(vec![
            PublicValue::Bytes(b"proof-bytes".to_vec()),
            PublicValue::Bytes(b"message-bytes".to_vec()),
            PublicValue::Bytes(b"public-key-bytes".to_vec()),
        ])
        .hash(multi_codec::Codec::Sha3512)
        .verifier(vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::CheckDetachedSignature,
        ])
        .try_build()
        .expect("the SHA3-512 lock builds")
}

/// the lock with the sigil of SHA3-512 in public value 0 runs in a
/// default build: the one plain check passes, so the run reports the
/// pass at count zero
#[cfg(not(feature = "fips"))]
#[test]
fn the_sha3_sigil_lock_runs_in_the_default_build() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    // the interpreter builds its transcript state from public value 0,
    // and the SHA3-512 sigil starts one multi-sponge run of the default
    // build, so the check-answer provider carries the pass through
    let lock = sha3_sigil_lock();
    let provider = passing::PassProvider;
    let checked = verify_lock(
        &lock,
        &site.committed,
        &site.committed,
        &genesis_entry,
        &provider,
        None,
    );
    assert_eq!(
        checked
            .expect("the SHA3-512 lock runs")
            .map(|pass| pass.count),
        Some(CheckCount::new(0)),
        "the SHA3-512 sigil runs in the default build",
    );
}

/// the lock with the sigil of SHA3-512 in public value 0 fails in a
/// `fips` build with `EvalError::UnsupportedHash { code: 0x14 }`
///
/// The `fips` build accepts only the sigil of SHA2-512 at the run start,
/// so the rejection happens before the first instruction, and the run
/// makes no provider call: the null provider is a stand-in for one.
#[cfg(feature = "fips")]
#[test]
fn the_sha3_sigil_lock_rejects_in_the_fips_build() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    let lock = sha3_sigil_lock();
    let rejected = verify_lock(
        &lock,
        &site.committed,
        &site.committed,
        &genesis_entry,
        &NullProvider,
        None,
    );
    assert!(
        matches!(&rejected, Err(EvalError::UnsupportedHash { code }) if *code == 0x14),
        "the SHA3-512 sigil rejects in the fips build: {rejected:?}",
    );
}

/// a prover run with no `signer` binding fails with
/// `EvalError::UnresolvedReference`, naming `signer`
///
/// The public one-shot `prove` always binds the relative name `signer`,
/// so the test drives the entry context directly: with the signer name
/// left unbound, the prover run of a lock whose transcript pushes the
/// `signer` reference rejects at the push.
#[test]
fn a_prover_run_without_a_signer_binding_rejects() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    // the verifier transcript satisfies the one-check rule of the
    // builder and stays unread: the run below opens the prover
    // transcript alone, whose absorb and squeeze steps fold the fixed
    // byte values and whose last push resolves relative name `signer`
    let lock = custom_lock(
        Purpose::EventAuthorization,
        vec![
            bytes_value(b"absorb-label"),
            bytes_value(b"absorb-data"),
            bytes_value(b"squeeze-label"),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(1),
            push(2),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(4),
            LockInstruction::Sign,
        ],
    );
    // the run start passes for the empty stack and the SHA2-512 sigil,
    // and the instructions behind the push call no provider, so the
    // rejection of the run is the push of the unbound reference alone
    let committed = Kvp::new();
    let proposed = Kvp::new();
    let mut stack = Stack::new();
    let rejected = EntryContext::new(
        &mut stack,
        &committed,
        &proposed,
        &genesis_entry,
        &lock,
        &NullProvider,
        TranscriptRole::Prover,
        None,
    )
    .and_then(|mut context| context.evaluate());
    assert!(
        matches!(&rejected, Err(EvalError::UnresolvedReference { name }) if name == "signer"),
        "the unbound signer reference rejects: {rejected:?}",
    );
}

/// a `FullSet` container with an out-of-set instruction fails
/// `rebind::<PlogEngine>` with `InstructionNotInSet { tag: 21 }`
///
/// The container wire of the log carries the lock-engine instruction
/// set, so the rebind to the lock engine converts each transcript
/// instruction through the set: the verifier `check_ne_verify` guard of
/// tag 21 is one CHECK and rides the verifier transcript, and the set of
/// the log carries no such guard.
#[test]
fn a_full_set_container_with_an_out_of_set_instruction_fails_the_rebind() {
    let container =
        Builder::<Purpose, Family, FullSet>::new(Purpose::EventAuthorization, Family::Signature)
            .public_values(vec![
                PublicValue::Bytes(b"one".to_vec()),
                PublicValue::Bytes(b"two".to_vec()),
            ])
            .verifier(vec![
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckNeVerify,
            ])
            .try_build()
            .expect("the full-table container builds");
    // the rebind of the container to the lock engine rejects the guard
    // of the verifier transcript before the empty prover transcript runs
    let rejected = container.rebind::<PlogEngine>();
    assert!(
        matches!(
            &rejected,
            Err(multi_proof::Error::Transcript(
                multi_transcript::Error::InstructionNotInSet { tag: 21 }
            ))
        ),
        "the out-of-set guard rejects the rebind: {rejected:?}",
    );
}
