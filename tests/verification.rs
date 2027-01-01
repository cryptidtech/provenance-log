// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the verification flows
//!
//! The suite covers the standing root binding over appended entries and
//! the reported check counts, a foreign signer's rejection, the entry
//! proof erasure, the canonical proof order, key replacement, the root
//! binding that takes effect for the following entries, the published
//! proof names of the genesis entry, the concurrent verification of one
//! log, the entry links, the wire version patch, the direct run of a
//! prover-less lock, the SHA3-512 sigil run of the entry context, the
//! unresolved `signer` reference of a direct prover run, the full-set
//! rebind of an out-of-set verifier guard, the KEM publications of the
//! `/kem/` tree, and the run-order tests that ride the root-first
//! schedule of one target's binding runs.

#[path = "common/mod.rs"]
mod common;

use common::{
    NullProvider, Signer, Site, append_entry_over, append_site_entry, build_entry, bytes_value,
    custom_lock, custom_verifier, data_op, delete_op, folder_lock, links_of, ml_dsa_key_of,
    next_seqno, public_bytes, push, reference, rule_vlad_cid, stage_appended_entry,
    standing_bindings, standing_inputs, stateful_key, value_op,
};
use multi_cid::Cid;
use multi_codec::Codec;
use multi_proof::provider::CryptoProvider as _;
use multi_proof::{Builder, Context as _, FullSet, PublicValue, Stack};
use multi_trait::EncodeInto as _;
use multi_trait::Null as _;
use multi_transcript::{Instruction, TranscriptRole, ValueIndex};
use provenance_log::Log;
use provenance_log::context::{EntryContext, EvalError, EvalOutcome};
use provenance_log::engine::LockInstruction;
use provenance_log::entry;
use provenance_log::entry::BuildInputs;
use provenance_log::entry::canonical_address;
use provenance_log::error::{EntryError, Error, LogError, ProposalError};
use provenance_log::lock::{
    LockBinding, ProofName,
    ProofNameError::{Empty, InvalidIndex, UnknownForm},
};
use provenance_log::node::LockAddress;
use provenance_log::op::Op;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::{Family, Multiproof, Purpose};
use provenance_log::proposal::gate;
use provenance_log::provider::{PlogProvider, ProviderError};
use provenance_log::transcripts::KEY_PUBLICATION_LOCK;
use provenance_log::types::{CheckCount, SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{Entry, Key, PlogEngine};
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
fn a_site_log_verifies_and_reports_its_flows() {
    let mut site = Site::new();
    let bindings = standing_bindings(&site);
    let entry = append_site_entry(
        &mut site,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        bindings,
        Vec::new(),
    );
    // the standing root's primary route passes at its second check: the
    // recovery check runs first and fails
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1)],
        "the site's primary route passes at the standing lock's second check",
    );
    // the last item carries the appended entry, the state its ops leave,
    // and the one-time positions its runs consumed
    let mut items: Vec<_> = site.log.verify().collect();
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
    // the site keys carry no one-time leaves, so the runs of the site
    // consume nothing
    assert!(
        last.consumed.is_empty(),
        "no one-time leaf rides a stateless signer",
    );
    // the entry carries exactly the standing bindings, the root binding
    // and the key-publication binding at /keys, and the root lock is the
    // lock the site bound at the ceremony
    assert_eq!(entry.locks().len(), 2);
    let entry_lock = LockAddress::of_lock(entry.locks()[0].lock()).expect("the lock digests");
    let site_lock = LockAddress::of_lock(&site.root_lock).expect("the site lock digests");
    assert_eq!(entry_lock, site_lock, "the entry carries the site lock");
}

#[test]
fn a_foreign_signer_rejects_the_append() {
    let mut site = Site::new();
    let committed = site.committed.clone();
    // the staged entry signs under a foreign key, and the root binding
    // lock checks the committed site key, so the replay rejects
    let mut foreign = Signer::new(stateful_key());
    let site_governing = standing_bindings(&site);
    let inputs = standing_inputs(&foreign, site_governing.clone(), site_governing);
    let entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &committed,
        &[],
        &inputs,
        &mut foreign,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&entry);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the foreign signature rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    // the direct verifier run over the root binding lock with a provider
    // that holds no key keeps the foreign proof from any passing check
    let mut stack = Stack::new();
    let run = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        &entry,
        &site.root_lock,
        &provenance_log::provider::PlogProvider::new(Purpose::EventAuthorization, Vec::new()),
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    // the foreign signature rides a codec the committed keys pair not:
    // the pairing mismatch is a failed check, not an abort, so the run
    // completes with no passing check and the lock admits nothing
    assert!(
        matches!(&run, Ok(EvalOutcome::Verified(None))),
        "the foreign proof passes no check: {run:?}",
    );
}

#[test]
fn the_erased_entry_proof_rejects_the_append() {
    let mut site = Site::new();
    // the staged entry rides the next sequence number without
    // committing, so the replay of the erased variant is the caller's
    // decision
    let site_governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&site.signer, site_governing.clone(), site_governing);
    let entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &inputs,
        &mut site.signer,
    );
    assert!(
        entry.proof(&ProofName::entry()).is_some(),
        "the proof carries"
    );
    // the erased wire drops the entry proof from the proofs map, and the
    // decode of the erased wire loses the entry proof alone
    let erased = entry.encode_without_proof(Some(&ProofName::entry()));
    let decoded = Entry::try_from(erased.as_slice()).expect("the erased wire decodes");
    assert!(
        decoded.proof(&ProofName::entry()).is_none(),
        "the proof erased",
    );
    assert_eq!(
        decoded.proof_names().count(),
        0,
        "the entry carried one proof alone",
    );
    // the exact-proofs rule of the gate rejects the missing entry proof
    let rejected = gate(&decoded, &site.committed, &[site.root_binding.clone()]);
    assert!(
        matches!(
            &rejected,
            Err(Error::Proposal(ProposalError::MissingProof { name }))
                if name == "entry",
        ),
        "the erased proof rejects at the gate: {rejected:?}",
    );
    // and the replay of the log over the erased entry rejects: the
    // verifier transcript reads `/proofs/entry` from an empty proof map
    let rejected = site.log.try_append(&decoded);
    assert!(rejected.is_err(), "the erased entry rejects: {rejected:?}");
}

#[test]
fn the_wire_rejects_an_out_of_order_proof_list() {
    let mut site = Site::new();
    // one entry with the entry proof and one possession proof: the map
    // carries the names in ascending order
    let fresh = ml_dsa_key_of(33);
    let fresh_public = public_bytes(&fresh);
    site.signer.add_key(fresh);
    let bindings = standing_bindings(&site);
    let entry = append_site_entry(
        &mut site,
        &[data_op("/keys/relay", &fresh_public)],
        bindings,
        Vec::from([Some(fresh_public)]),
    );
    let names: Vec<&str> = entry.proof_names().map(ProofName::as_str).collect();
    assert_eq!(
        names,
        vec!["entry", "op/0/lock/1"],
        "the ascending map order",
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
    let proofs: Vec<(&ProofName, &[u8])> = entry.proofs().collect();
    let mut reversed = entry.encode_body();
    reversed.extend(
        u64::try_from(proofs.len())
            .expect("the count fits")
            .encode_into(),
    );
    for (name, bytes) in proofs.iter().rev() {
        reversed.extend(
            u64::try_from(name.as_str().len())
                .expect("the name length fits")
                .encode_into(),
        );
        reversed.extend_from_slice(name.as_str().as_bytes());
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
fn key_replacement_publishes_and_keeps_the_standing_authorization() {
    let mut site = Site::new();
    let fresh = ml_dsa_key_of(33);
    let fresh_public = public_bytes(&fresh);
    // the signer admits the fresh key, so the build proves the
    // possession of the key it publishes
    site.signer.add_key(fresh.clone());
    let bindings = standing_bindings(&site);
    let _appended = append_site_entry(
        &mut site,
        &[data_op("/keys/primary", &fresh_public.clone())],
        bindings,
        Vec::from([Some(fresh_public.clone())]),
    );
    assert_eq!(
        site.committed
            .get_value(&"/keys/primary".try_into().expect("the path parses")),
        Some(&Value::Data(fresh_public)),
        "the committed primary holds the replacement",
    );
    // a signature of a key the root binding lock knows not fails every
    // check of the verifier, so its append rejects
    let outsider = Signer::new(stateful_key());
    let site_governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&outsider, site_governing.clone(), site_governing);
    let mut staging = Signer::new(outsider.key().clone());
    let rejected_entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut staging,
    );
    let rejected = site.log.try_append(&rejected_entry);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the unpublished key's signature rejects: {rejected:?}",
    );
    // the standing authorization rides the published key: the next
    // append signs under the key the state publishes now
    let mut replaced_signer = Signer::new(fresh);
    let bindings = standing_bindings(&site);
    let inputs = standing_inputs(&replaced_signer, bindings.clone(), bindings);
    let _next = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[value_op("/notes/after", Value::Str(String::from("after")))],
        &inputs,
        &mut replaced_signer,
    );
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(1)],
        "the appends verify over the replaced primary",
    );
}

/// the event-authorization lock whose two checks read the recovery key
/// first and the primary key second
///
/// The verifier folds the entry proof and the message into the squeeze
/// label the way the standing locks do, copies the challenge for both
/// checks, and checks the detached signature against the state key the
/// reference names. The prover repeats the fold and the squeeze and
/// signs with the key the relative name `signer` names.
#[must_use]
fn two_path_lock() -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/recovery"),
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
            push(6),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(7),
            LockInstruction::Sign,
        ],
    )
}

#[test]
fn a_new_root_binding_takes_effect_for_the_following_entries() {
    // the first entry swaps the root binding to the two-path lock and
    // publishes the fresh recovery key, under the genesis root binding
    let mut site = Site::new();
    let fresh_recovery = ml_dsa_key_of(44);
    let fresh_recovery_public = public_bytes(&fresh_recovery);
    site.signer.add_key(fresh_recovery.clone());
    let two_path = two_path_lock();
    // the swap stages the standing key-publication binding with the new
    // root, so the following entries publish over it
    let standing_pair = LockBinding::canonical(vec![
        LockBinding::new(Key::default(), two_path.clone()).expect("the root binds"),
        LockBinding::new(
            Key::try_from("/keys/").expect("the keys path parses"),
            (*KEY_PUBLICATION_LOCK).clone(),
        )
        .expect("the keys binding binds"),
    ])
    .expect("the binding pair canonicalizes");
    let bindings = standing_pair.clone();
    let _swap = append_site_entry(
        &mut site,
        &[data_op("/keys/recovery", &fresh_recovery_public)],
        bindings,
        Vec::from([Some(fresh_recovery_public)]),
    );
    // the swap-entry itself still rides the genesis root binding: the
    // primary route passes at the standing lock's second check
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1)],
        "the swap entry rides the genesis root binding",
    );
    // the next entry signs under the primary, whose check the two-path
    // lock reads second: the pass counts the failed first check
    let mut primary = Signer::with_keys(vec![site.signer.key().clone()]);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: two_path.clone(),
        authorization_signer: public_bytes(primary.key()),
        bindings: standing_pair.clone(),
        governing: standing_pair.clone(),
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let _primary_entry = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &inputs,
        &mut primary,
    );
    // the next entry signs under the fresh recovery, whose check the
    // two-path lock reads first: the recovery pass reopens the key
    // management, so the entry rotates both standing keys
    let rotated_recovery = ml_dsa_key_of(45);
    let rotated_recovery_public = public_bytes(&rotated_recovery);
    let rotated_primary = ml_dsa_key_of(46);
    let rotated_primary_public = public_bytes(&rotated_primary);
    let mut recovery = Signer::with_keys(vec![
        fresh_recovery.clone(),
        rotated_recovery,
        rotated_primary,
    ]);
    let rotation_ops = vec![
        data_op("/keys/recovery", &rotated_recovery_public),
        data_op("/keys/primary", &rotated_primary_public),
    ];
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: two_path,
        authorization_signer: public_bytes(&fresh_recovery),
        bindings: standing_pair.clone(),
        governing: standing_pair,
        op_signers: vec![Some(rotated_recovery_public), Some(rotated_primary_public)],
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let _recovered_entry = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &rotation_ops,
        &inputs,
        &mut recovery,
    );
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![
            CheckCount::new(0),
            CheckCount::new(1),
            CheckCount::new(1),
            CheckCount::new(0),
        ],
        "the two-path lock orders the check counts over the state keys",
    );
}

#[test]
fn the_genesis_entry_carries_exactly_its_published_proofs() {
    let site = Site::new();
    // the genesis runs the VLAD's genesis lock, whose binding list the
    // entry carries: the root binding of the genesis lock, and the
    // standing key-publication binding at /keys, whose runs carry the
    // possession proofs of the published keys, and the genesis VLAD
    // pair whose vlad proof the entry publishes
    assert!(site.log.entries[&site.log.foot].is_genesis());
    let genesis = &site.log.entries[&site.log.foot];
    assert_eq!(genesis.locks().len(), 2);
    assert_eq!(
        genesis.locks()[0].lock().encode(),
        site.root_lock.encode(),
        "the genesis carries the root binding of the genesis lock",
    );
    assert_eq!(
        genesis.locks()[1].path().as_str(),
        "/keys/",
        "the genesis carries the standing key-publication binding",
    );
    let names: Vec<&str> = genesis.proof_names().map(ProofName::as_str).collect();
    assert_eq!(
        names,
        vec!["entry", "op/0/lock/1", "op/1/lock/1", "vlad"],
        "the genesis publishes the entry proof, the run-named proofs, and the vlad proof",
    );
    // the root binding of the genesis entry is the genesis lock the VLAD
    // carries as its message: the compare the gate holds a genesis
    // binding list to
    assert_eq!(
        genesis.locks()[0].path(),
        &Key::default(),
        "the binding rides the root path",
    );
    // and the committed state publishes both keys
    assert!(
        site.committed
            .get_value(&"/keys/primary".try_into().expect("the path parses"))
            .is_some(),
    );
    assert!(
        site.committed
            .get_value(&"/keys/recovery".try_into().expect("the path parses"))
            .is_some(),
    );
}

#[test]
fn the_concurrent_verification_of_one_log_is_deterministic() {
    let site = Site::new();
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    let shared = std::sync::Arc::new(site.log);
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
    let seqno = next_seqno(&site.log);
    let links = links_of(&site.log, seqno);
    let prev_wire = links.0.encode_into();
    let lipmaa_wire = links.1.encode_into();
    let null_wire = Cid::null().encode_into();
    let governing = standing_bindings(&site);
    let inputs = standing_inputs(&site.signer, governing.clone(), governing);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &links.0,
        &links.1,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &inputs,
        &mut site.signer.clone(),
    );
    // the previous link is the head of the log before the append
    assert_eq!(
        entry.prev().encode_into().as_slice(),
        prev_wire.as_slice(),
        "the head link"
    );
    // the lipmaa link rides the lipmaa position of the sequence number,
    // and stays null elsewhere
    if seqno.is_lipmaa() {
        assert_eq!(
            entry.lipmaa().encode_into().as_slice(),
            lipmaa_wire.as_slice(),
            "the backlink"
        );
    } else {
        assert_eq!(
            entry.lipmaa().encode_into().as_slice(),
            null_wire.as_slice(),
            "the null link"
        );
    }
    let mut log = site.log;
    log.try_append(&entry).expect("the entry appends");
    assert_eq!(log.head, *entry.address(), "the head advanced");
    assert_eq!(&log.foot, log.iter().next().expect("one entry").address());
}

#[test]
fn the_wire_version_patch_of_one_entry_rejects() {
    let site = Site::new();
    let governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&site.signer, governing.clone(), governing);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        SeqNo::FIRST,
        &Cid::null(),
        &Cid::null(),
        &[],
        &inputs,
        &mut site.signer.clone(),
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

#[test]
fn a_lock_without_a_prover_rejects_the_proof_run() {
    let mut site = Site::new();
    let committed = site.committed.clone();
    // one appended entry over the standing root: its authorization proof
    // rides the primary key the state publishes, so the direct verifier
    // run checks the proof at the committed state key and passes
    let bindings = standing_bindings(&site);
    let appended = append_site_entry(
        &mut site,
        &[value_op("/notes/once", Value::Str(String::from("once")))],
        bindings,
        Vec::new(),
    );
    // the verifier-only container is a valid lock
    let lock = custom_verifier(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/primary"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(5),
            LockInstruction::CheckDetachedSignature,
        ],
    );
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let mut stack = Stack::new();
    let checked = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        &appended,
        &lock,
        &provider,
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    // the check passes at its first check, and the pass rides the
    // detail of the check: read the count over the full pass
    let checked = checked.expect("the verifier-only lock verifies");
    let EvalOutcome::Verified(pass) = checked else {
        panic!("the verifier-only lock verifies: {checked:?}");
    };
    assert_eq!(
        pass.map(|item| item.count),
        Some(CheckCount::new(0)),
        "the verifier-only lock is a valid checking container",
    );
    // the proof run of the same container rejects: the container carries
    // no prover transcript, and the named error reports it
    let mut stack = Stack::new();
    let failed = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        &appended,
        &lock,
        &provider,
        TranscriptRole::Prover,
        Some(public_bytes(site.signer.key())),
    )
    .and_then(|mut context| context.evaluate());
    assert!(
        matches!(failed, Err(EvalError::MissingProver)),
        "the empty prover transcript rejects the proof run: {failed:?}",
    );
    // and the build over the same container rejects at its authorization
    // run, before the seal
    let site_governing = vec![site.root_binding.clone()];
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: lock,
        authorization_signer: site.signer.public(),
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    drop(provider);
    site.signer.absorb();
    let staging_signer = Signer::new(site.signer.key().clone());
    let rejected = provenance_log::entry::Builder::new()
        .with_vlad(&site.vlad)
        .with_prev(&Cid::null())
        .with_lipmaa(&Cid::null())
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&[])
        .try_build(
            &committed,
            &committed,
            &staging_signer.provider(Purpose::EventAuthorization),
            &inputs,
        );
    // the staging provider holds the site key, whose handle the caller
    // carries into the run: the rejection stays the prover shape
    drop(staging_signer);
    assert!(
        matches!(&rejected, Err(Error::Eval(EvalError::MissingProver))),
        "the build over the prover-less lock rejects: {rejected:?}",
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
/// default build: the one plain check passes, and the pass the grant
/// check rides carries no detail, so the run rejects with the grant
/// detail the check misses
#[cfg(not(feature = "fips"))]
#[test]
fn the_sha3_sigil_lock_names_the_grant_detail() {
    let site = Site::new();
    let genesis = &site.log.entries[&site.log.foot];
    // the interpreter builds its transcript state from public value 0,
    // and the SHA3-512 sigil starts one multi-sponge run of the default
    // build, so the check-answer provider carries the pass through
    let lock = sha3_sigil_lock();
    let committed = site.committed.clone();
    let mut stack = Stack::new();
    let checked = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        genesis,
        &lock,
        &passing::PassProvider,
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    let Err(error) = checked else {
        panic!("the SHA3-512 sigil runs: the grant check names no detail");
    };
    assert!(
        matches!(&error, EvalError::GrantDetailMissing { tag } if *tag == 14),
        "the SHA3-512 sigil run names the grant detail: {error:?}",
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
    let genesis = &site.log.entries[&site.log.foot];
    let lock = sha3_sigil_lock();
    let committed = site.committed.clone();
    let mut stack = Stack::new();
    let rejected = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        genesis,
        &lock,
        &NullProvider,
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    assert!(
        matches!(&rejected, Err(EvalError::UnsupportedHash { code }) if *code == 0x14),
        "the SHA3-512 sigil rejects in the fips build: {rejected:?}",
    );
}

/// a prover run with no `signer` binding fails with
/// `EvalError::UnresolvedReference`, naming `signer`
///
/// The public build order always binds the relative name `signer`, so
/// the test drives the entry context directly: with the signer name left
/// unbound, the prover run of a lock whose transcript pushes the
/// `signer` reference rejects at the push.
#[test]
fn a_prover_run_without_a_signer_binding_rejects() {
    let site = Site::new();
    let genesis = &site.log.entries[&site.log.foot];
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
        genesis,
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

/// the verifier container whose table carries one `MPCitH` check
/// rejects at the wire decode with the set tag of the check: the lock
/// set keeps the `MPCitH` pair of the table outside, and every wire of
/// a lock over them fails closed at its decode
#[test]
fn an_mpcith_check_rejects_the_wire_decode() {
    let lock = custom_verifier(
        Purpose::EventAuthorization,
        vec![
            bytes_value(b"one"),
            bytes_value(b"two"),
            bytes_value(b"three"),
            bytes_value(b"four"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            push(4),
            LockInstruction::CheckMpcith,
        ],
    );
    let wire = lock.encode();
    let rejected = Multiproof::try_from(wire.as_slice());
    assert!(
        matches!(
            &rejected,
            Err(multi_proof::Error::Transcript(
                multi_transcript::Error::InstructionNotInSet { tag: 18 },
            ))
        ),
        "the MPCitH check rejects the wire decode outside the feature: {rejected:?}",
    );
}

// the evaluation clusters
//
// The clusters below take the test list of the evaluation stage: the
// root-to-leaf collection, the binding-list checks, the forged, stale,
// and missing `entry` proofs, the possession cluster of the key
// publications, the binding changes under governance, the proof-name
// forms, and the self-approval denial.

/// the build inputs over one custom binding list and per-run signer
/// table
///
/// The authorization lock stays the lock of the governing root binding,
/// because the authorization run of the entry reads the governing list.
#[must_use]
#[allow(clippy::too_many_arguments)]
fn custom_inputs(
    signer: &Signer,
    bindings: Vec<LockBinding>,
    governing: Vec<LockBinding>,
    op_signers: Vec<Option<Vec<u8>>>,
    change_signers: BTreeMap<usize, Vec<u8>>,
) -> BuildInputs {
    let authorization_lock = governing
        .iter()
        .find(|binding| *binding.path() == Key::default())
        .map_or_else(
            || (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
            |binding| binding.lock().clone(),
        );
    BuildInputs {
        vlad_commit: None,
        authorization_lock,
        authorization_signer: signer.public(),
        bindings,
        governing,
        op_signers,
        change_signers,
        entry_proof: None,
        genesis: false,
    }
}

/// the proof names of the per-target runs of the last entry of one
/// verification pass
#[must_use]
fn last_reported_runs(log: &Log) -> Vec<String> {
    log.verify()
        .map(|item| item.expect("the log verifies"))
        .last()
        .map_or_default(|item| {
            item.runs
                .iter()
                .map(|run| String::from(run.name.as_str()))
                .collect()
        })
}

#[test]
fn a_binding_at_a_folder_governs_its_subtree_only() {
    let mut site = Site::new();
    let secondary = ml_dsa_key_of(41);
    let secondary_public = public_bytes(&secondary);
    let sub_lock = folder_lock(&secondary_public);
    let sub_path = Key::try_from("/keys-sub/").expect("the path parses");
    let sub_binding = LockBinding::new(sub_path, sub_lock).expect("the binding builds");
    // the first entry installs the folder binding beside the standing
    // bindings, whose root binding the standing authorization covers
    let standing = standing_bindings(&site);
    let install_inputs = custom_inputs(
        &site.signer,
        Vec::from([
            standing[0].clone(),
            standing[1].clone(),
            sub_binding.clone(),
        ]),
        standing.clone(),
        Vec::new(),
        BTreeMap::new(),
    );
    let _installed = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &install_inputs,
        &mut site.signer,
    );
    site.signer.add_key(secondary);
    // entry a: the two ops under the folder carry the runs the folder's
    // own binding and itself run over the targets, and the list stays
    // the one the install landed, whose folder seat rides position two
    let governing = Vec::from([standing[0].clone(), standing[1].clone(), sub_binding]);
    let _entry_a = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[
            value_op("/keys-sub/primary", Value::Str(String::from("alpha"))),
            value_op("/keys-sub/recovery", Value::Str(String::from("beta"))),
        ],
        &custom_inputs(
            &site.signer,
            governing.clone(),
            governing.clone(),
            Vec::new(),
            BTreeMap::from([(2, secondary_public.clone())]),
        ),
        &mut site.signer,
    );
    assert_eq!(
        last_reported_runs(&site.log),
        Vec::from([String::from("op/0/lock/2"), String::from("op/1/lock/2")]),
        "the folder binding covers its subtree",
    );
    // entry b: one op outside the folder rides no run of the folder
    // binding, and still appends
    let _entry_b = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[value_op("/notes/only", Value::Str(String::from("only")))],
        &custom_inputs(
            &site.signer,
            governing.clone(),
            governing.clone(),
            Vec::new(),
            BTreeMap::from([(2, secondary_public)]),
        ),
        &mut site.signer,
    );
    assert_eq!(
        last_reported_runs(&site.log),
        Vec::<String>::new(),
        "the folder binding covers no outside target",
    );
    // entry c: the run of the folder binding rejects a signer the folder
    // key pairs not, and the append rejects
    let before = site.log.entries.len();
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op(
            "/keys-sub/primary",
            Value::Str(String::from("gamma")),
        )],
        &custom_inputs(
            &site.signer,
            governing.clone(),
            governing,
            Vec::new(),
            BTreeMap::from([(2, site.signer.public())]),
        ),
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the foreign signer of the folder run rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

#[test]
fn a_binding_list_without_the_root_binding_rejects_the_append() {
    let mut site = Site::new();
    // the list carries one folder binding alone, and no binding at `/`
    let public = public_bytes(site.signer.key_of(0));
    let path = Key::try_from("/keys-sub/").expect("the path parses");
    let only_folder = LockBinding::new(path, folder_lock(&public)).expect("the binding builds");
    let governing = standing_bindings(&site);
    let inputs = custom_inputs(
        &site.signer,
        Vec::from([only_folder]),
        governing,
        Vec::new(),
        // the removal of the standing /keys seat proves the possession
        // of the key the seat holds
        BTreeMap::from([(1, public_bytes(site.signer.key_of(0)))]),
    );
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(
            &rejected,
            Err(Error::Proposal(ProposalError::MissingRootBinding))
        ),
        "the list without the root binding rejects at the gate: {rejected:?}",
    );
}

#[test]
fn the_removal_of_the_root_binding_rejects_the_append() {
    let mut site = Site::new();
    // the log installs the folder binding, whose seat the removal entry
    // keeps while it drops the binding at `/`
    let secondary = ml_dsa_key_of(41);
    let secondary_public = public_bytes(&secondary);
    let sub_path = Key::try_from("/keys-sub/").expect("the path parses");
    let sub_binding =
        LockBinding::new(sub_path, folder_lock(&secondary_public)).expect("the binding builds");
    let root = site.root_binding.clone();
    let keys = site.keys_binding.clone();
    let install_inputs = custom_inputs(
        &site.signer,
        Vec::from([root, sub_binding.clone(), keys.clone()]),
        Vec::from([site.root_binding.clone(), keys]),
        Vec::new(),
        BTreeMap::new(),
    );
    let _installed = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &install_inputs,
        &mut site.signer,
    );
    site.signer.add_key(secondary);
    // the removal entry keeps the folder binding and drops the root, and
    // the replay of it passes before the gate decides
    let governing = Vec::from([
        site.root_binding.clone(),
        site.keys_binding.clone(),
        sub_binding.clone(),
    ]);
    let inputs = custom_inputs(
        &site.signer,
        Vec::from([sub_binding]),
        governing,
        Vec::new(),
        // the entry drops the seat at /keys with it, whose removal proves
        // the possession of the key the seat holds; the seat at /keys
        // rides position one of the canonical governing list
        BTreeMap::from([(1, public_bytes(site.signer.key_of(0)))]),
    );
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(
            &rejected,
            Err(Error::Proposal(ProposalError::MissingRootBinding))
        ),
        "the removal of the root binding rejects at the gate: {rejected:?}",
    );
}

#[test]
fn a_root_binding_outside_the_event_authorization_purpose_rejects_the_append() {
    let mut site = Site::new();
    // the replacement root binding rides the key publication purpose,
    // whose lock the replay runs not, and the gate decides
    let public = public_bytes(site.signer.key_of(0));
    let wrong_purpose = custom_lock(
        Purpose::KeyPublication,
        vec![
            reference("/ctx/entry/body"),
            bytes_value(b"sub-run"),
            bytes_value(b"sub-challenge"),
            bytes_value(&public),
            reference("proof"),
            reference("signer"),
        ],
        vec![
            push(5),
            push(2),
            push(1),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(4),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(2),
            push(1),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    );
    let binding = LockBinding::new(Key::default(), wrong_purpose).expect("the binding builds");
    // the list keeps the standing seat at /keys, whose unchanged binding
    // the replay proves nothing for
    let inputs = custom_inputs(
        &site.signer,
        Vec::from([binding, site.keys_binding.clone()]),
        standing_bindings(&site),
        Vec::new(),
        BTreeMap::new(),
    );
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(
            &rejected,
            Err(Error::Proposal(
                ProposalError::RootBindingNotEventAuthorization
            ))
        ),
        "the root binding of another purpose rejects at the gate: {rejected:?}",
    );
}

#[test]
fn a_root_binding_without_a_grant_rejects_the_append() {
    let mut site = Site::new();
    // the verifier of the lock carries no grant-tag check form: its
    // equality check is a check the grant set names not, so the lock is
    // no grant, and the binding list check rejects it
    let public = public_bytes(site.signer.key_of(0));
    let no_grant = custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/ctx/entry/body"),
            bytes_value(b"sub-run"),
            bytes_value(b"sub-challenge"),
            bytes_value(&public),
            reference("proof"),
            reference("signer"),
        ],
        vec![push(2), push(1), LockInstruction::CheckEqVerify],
        vec![
            push(2),
            push(1),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    );
    let binding = LockBinding::new(Key::default(), no_grant).expect("the binding builds");
    // the list keeps the standing seat at /keys, whose unchanged binding
    // the replay proves nothing for
    let inputs = custom_inputs(
        &site.signer,
        Vec::from([binding, site.keys_binding.clone()]),
        standing_bindings(&site),
        Vec::new(),
        BTreeMap::new(),
    );
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(
            &rejected,
            Err(Error::Proposal(ProposalError::RootBindingNotGrant))
        ),
        "the root binding without a grant rejects at the gate: {rejected:?}",
    );
}

#[test]
fn a_forged_entry_proof_rejects_the_append() {
    let mut site = Site::new();
    let site_governing = vec![site.root_binding.clone()];
    let entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &standing_inputs(&site.signer, site_governing.clone(), site_governing),
        &mut site.signer,
    );
    // the forged wire carries the genuine body with one junk
    // authorization proof, whose check the entry-authorization run fails
    let junk = Vec::from([0x07u8, 0x11, 0x41]);
    let mut wire = entry.encode_body();
    wire.extend(u64::try_from(1usize).expect("the count fits").encode_into());
    wire.extend(
        u64::try_from(ProofName::entry().as_str().len())
            .expect("the name length fits")
            .encode_into(),
    );
    wire.extend_from_slice(ProofName::entry().as_str().as_bytes());
    wire.extend(
        u64::try_from(junk.len())
            .expect("the proof length fits")
            .encode_into(),
    );
    wire.extend_from_slice(&junk);
    let forged = Entry::try_from(wire.as_slice()).expect("the forged wire decodes");
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&forged);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the forged authorization rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

#[test]
fn a_stale_entry_proof_rejects_the_append() {
    let mut site = Site::new();
    let site_governing = vec![site.root_binding.clone()];
    // the sibling entry rides the same shape over another op, whose
    // authorization proof covers the sibling body alone: both entries
    // stage over the log, whose replay the caller decides
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &standing_inputs(&site.signer, site_governing.clone(), site_governing.clone()),
        &mut site.signer,
    );
    let sibling = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/notes/other", Value::Str(String::from("other")))],
        &standing_inputs(&site.signer, site_governing.clone(), site_governing),
        &mut site.signer,
    );
    assert_ne!(staged, sibling, "the sibling entry differs");
    // the wire of the entry carries the sibling authorization proof,
    // whose bytes the entry-authorization run checks against this body
    let stale_proof = sibling
        .proof(&ProofName::entry())
        .expect("the sibling carries its proof");
    let mut wire = staged.encode_body();
    wire.extend(u64::try_from(1usize).expect("the count fits").encode_into());
    wire.extend(
        u64::try_from(ProofName::entry().as_str().len())
            .expect("the name length fits")
            .encode_into(),
    );
    wire.extend_from_slice(ProofName::entry().as_str().as_bytes());
    wire.extend(
        u64::try_from(stale_proof.len())
            .expect("the proof length fits")
            .encode_into(),
    );
    wire.extend_from_slice(stale_proof);
    let stale = Entry::try_from(wire.as_slice()).expect("the stale wire decodes");
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&stale);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the stale authorization rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

#[test]
fn a_key_publication_accepts_a_possession_proof_of_its_published_key() {
    let mut site = Site::new();
    let fresh = ml_dsa_key_of(33);
    let fresh_public = public_bytes(&fresh);
    // the key publication carries the possession proof of the published
    // key, and the replay checks the proof over the challenge the entry
    // body and the op index derive
    site.signer.add_key(fresh);
    let root = site.root_binding.clone();
    let _published = append_site_entry(
        &mut site,
        &[data_op("/keys/relay", &fresh_public)],
        vec![root],
        Vec::from([Some(fresh_public)]),
    );
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1)],
        "the publication verifies against the standing root",
    );
}

#[test]
fn a_possession_proof_of_a_foreign_key_rejects_the_append() {
    let mut site = Site::new();
    let fresh = ml_dsa_key_of(35);
    let fresh_public = public_bytes(&fresh);
    let foreign = ml_dsa_key_of(17);
    let foreign_public = public_bytes(&foreign);
    // the publication rides one possession proof the foreign key signs,
    // and the replay checks the proof against the published key alone
    site.signer.add_key(foreign);
    let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = custom_inputs(
        &site.signer,
        bindings.clone(),
        bindings,
        Vec::from([Some(foreign_public)]),
        BTreeMap::new(),
    );
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[data_op("/keys/relay", &fresh_public)],
        &inputs,
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the foreign possession rejects at replay: {rejected:?}",
    );
}

#[test]
fn the_possession_proof_a_key_publication_misses_rejects_the_append() {
    let mut site = Site::new();
    let fresh = ml_dsa_key_of(37);
    let fresh_public = public_bytes(&fresh);
    let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
    // the build itself rejects the key publication that names no signer,
    // whose possession run resolves the `signer` reference alone
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let mut proposed = site.committed.clone();
    proposed
        .apply_op(&Op::Update(
            "/keys/relay".try_into().expect("the path parses"),
            Value::Data(fresh_public.clone()),
        ))
        .expect("the op applies");
    let inputs = custom_inputs(
        &site.signer,
        bindings.clone(),
        bindings.clone(),
        Vec::from([Option::<Vec<u8>>::None]),
        BTreeMap::new(),
    );
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&site.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_op(&Op::Update(
            "/keys/relay".try_into().expect("the path parses"),
            Value::Data(fresh_public.clone()),
        ))
        .try_build(&site.committed, &proposed, &provider, &inputs);
    drop(provider);
    site.signer.absorb();
    assert!(
        matches!(
            &built,
            Err(Error::Eval(EvalError::UnresolvedReference { name })) if name == "signer",
        ),
        "the publication without a signer handle rejects at the build: {built:?}",
    );
    // the genuine publication carries its possession proof, and the
    // erasure of the proof from the wire rejects at replay: the
    // exact-proofs rule requires it
    site.signer.add_key(fresh);
    let genuine = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[data_op("/keys/relay", &fresh_public)],
        &custom_inputs(
            &site.signer,
            bindings.clone(),
            bindings,
            Vec::from([Some(fresh_public)]),
            BTreeMap::new(),
        ),
        &mut site.signer,
    );
    assert!(
        genuine.proof(&ProofName::op_lock(0, 1)).is_some(),
        "the genuine publication carries its possession proof",
    );
    let erased_wire = genuine.encode_without_proof(Some(&ProofName::op_lock(0, 1)));
    let erased = Entry::try_from(erased_wire.as_slice()).expect("the erased wire decodes");
    assert!(
        erased.proof(&ProofName::op_lock(0, 1)).is_none(),
        "the possession proof erased",
    );
    let rejected = site.log.try_append(&erased);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the publication without its possession proof rejects at replay: {rejected:?}",
    );
}

#[test]
fn a_kem_publication_rejects_a_signature_possession_proof() {
    let mut site = Site::new();
    let kem = multi_key::Builder::new_from_random_bytes(Codec::Mlkem768Priv, &mut rand_010::rng())
        .expect("the key builder stages")
        .try_build()
        .expect("the key mints");
    let kem_public = public_bytes(&kem);
    let foreign = ml_dsa_key_of(17);
    let foreign_public = public_bytes(&foreign);
    // the publication of the KEM key rides one signature possession
    // proof of the foreign key, whose signature form no build
    // substitutes for the possession of the KEM key: the keys rule
    // rejects the publication at the entry build, before the
    // possession machinery of the run reads the key
    site.signer.add_key(kem);
    site.signer.add_key(foreign);
    let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = custom_inputs(
        &site.signer,
        bindings.clone(),
        bindings,
        Vec::from([Some(foreign_public)]),
        BTreeMap::new(),
    );
    let ops = [data_op("/keys/kem", &kem_public)];
    let before = site.log.entries.len();
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let mut proposed = site.committed.clone();
    for op in &ops {
        proposed.apply_op(op).expect("the op applies");
    }
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&site.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&site.committed, &proposed, &provider, &inputs);
    drop(provider);
    site.signer.absorb();
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::KeysPathNotSigningKey { path, codec }))
                if path == "/keys/kem" && *codec == Codec::Mlkem768Pub
        ),
        "the KEM publication rejects at the keys rule: {built:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

#[test]
fn a_kem_key_publication_fails_closed_in_every_build() {
    let mut site = Site::new();
    let kem = multi_key::Builder::new_from_random_bytes(Codec::Mlkem768Priv, &mut rand_010::rng())
        .expect("the key builder stages")
        .try_build()
        .expect("the key mints");
    let kem_public = public_bytes(&kem);
    site.signer.add_key(kem);
    let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = custom_inputs(
        &site.signer,
        bindings.clone(),
        bindings,
        Vec::from([Some(kem_public.clone())]),
        BTreeMap::new(),
    );
    let ops = [data_op("/keys/kem", &kem_public)];
    let before = site.log.entries.len();
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let mut proposed = site.committed.clone();
    for op in &ops {
        proposed.apply_op(op).expect("the op applies");
    }
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&site.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&site.committed, &proposed, &provider, &inputs);
    drop(provider);
    site.signer.absorb();
    // the publication of one KEM key fails closed in every build: the
    // keys rule rejects the publication at the entry build in every
    // profile, because the build carries no possession proof for the
    // KEM key
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::KeysPathNotSigningKey { path, codec }))
                if path == "/keys/kem" && *codec == Codec::Mlkem768Pub
        ),
        "the KEM publication rejects at the keys rule: {built:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

/// the keys rule holds every published key to one signing key, and the
/// publication of an X25519 key rejects at the entry build in every
/// profile: the X25519 codec pairs with no signing suite, whose
/// possession the publication run proves
#[test]
fn an_x25519_publication_rejects_the_keys_rule() {
    let site = Site::new();
    let x25519 = multi_key::Builder::new(Codec::X25519Pub)
        .with_key_bytes(&[0x21u8; 32])
        .try_build()
        .expect("the X25519 multikey builds");
    let x25519_public = Vec::<u8>::from(&x25519);
    let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
    let ops = [data_op("/keys/x25519", &x25519_public)];
    let before = site.log.entries.len();
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let mut proposed = site.committed.clone();
    for op in &ops {
        proposed.apply_op(op).expect("the op applies");
    }
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&site.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&site.committed, &proposed, &provider, &inputs);
    drop(provider);
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::KeysPathNotSigningKey { path, codec }))
                if path == "/keys/x25519" && *codec == Codec::X25519Pub
        ),
        "the X25519 publication rejects at the keys rule: {built:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

/// the keys rule holds every published key to one signing key, and the
/// publications of the KEM keys and of the X25519 hybrid keys reject at
/// the entry build in every build, the `pqc` profile included: no KEM
/// or hybrid codec pairs with a signing suite
#[test]
fn a_kem_publication_rejects_the_keys_rule_in_every_build() {
    let site = Site::new();
    for (path, secret, published) in [
        ("/keys/mlkem768", Codec::Mlkem768Priv, Codec::Mlkem768Pub),
        (
            "/keys/frodo",
            Codec::FrodoKem640AesPriv,
            Codec::FrodoKem640AesPub,
        ),
        ("/keys/sntrup", Codec::Sntrup761Priv, Codec::Sntrup761Pub),
    ] {
        let kem = multi_key::Builder::new_from_random_bytes(secret, &mut rand_010::rng())
            .expect("the key builder stages")
            .try_build()
            .expect("the KEM key mints");
        let kem_public = public_bytes(&kem);
        let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
        let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
        let ops = [data_op(path, &kem_public)];
        let seqno = next_seqno(&site.log);
        let (prev, lipmaa) = links_of(&site.log, seqno);
        let mut proposed = site.committed.clone();
        for op in &ops {
            proposed.apply_op(op).expect("the op applies");
        }
        let provider = site.signer.provider(Purpose::EventAuthorization);
        let built = entry::Builder::new()
            .with_vlad_cid(&rule_vlad_cid(&site.vlad))
            .with_prev(&prev)
            .with_lipmaa(&lipmaa)
            .with_seqno(&seqno)
            .with_ops(&ops)
            .try_build(&site.committed, &proposed, &provider, &inputs);
        drop(provider);
        assert!(
            matches!(
                &built,
                Err(Error::Proposal(ProposalError::KeysPathNotSigningKey {
                    path: rejected,
                    codec
                })) if rejected == path && *codec == published
            ),
            "the publication of {path} rejects at the keys rule: {built:?}",
        );
    }
    // the X25519 hybrid keys carry one classical key share, whose key
    // material the `pqc` profile leaves out of every build, so the
    // hybrid publication rides the builds without the `pqc` profile
    #[cfg(not(feature = "pqc"))]
    {
        let hybrid = multi_key::Builder::new_from_random_bytes(
            Codec::X25519Mlkem768Priv,
            &mut rand_010::rng(),
        )
        .expect("the key builder stages")
        .try_build()
        .expect("the hybrid key mints");
        let hybrid_public = public_bytes(&hybrid);
        let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
        let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
        let ops = [data_op("/keys/hybrid", &hybrid_public)];
        let seqno = next_seqno(&site.log);
        let (prev, lipmaa) = links_of(&site.log, seqno);
        let mut proposed = site.committed.clone();
        for op in &ops {
            proposed.apply_op(op).expect("the op applies");
        }
        let provider = site.signer.provider(Purpose::EventAuthorization);
        let built = entry::Builder::new()
            .with_vlad_cid(&rule_vlad_cid(&site.vlad))
            .with_prev(&prev)
            .with_lipmaa(&lipmaa)
            .with_seqno(&seqno)
            .with_ops(&ops)
            .try_build(&site.committed, &proposed, &provider, &inputs);
        drop(provider);
        assert!(
            matches!(
                &built,
                Err(Error::Proposal(ProposalError::KeysPathNotSigningKey { path, codec }))
                    if path == "/keys/hybrid" && *codec == Codec::X25519Mlkem768Pub
            ),
            "the hybrid publication rejects at the keys rule: {built:?}",
        );
    }
}

/// the KEM rule admits a KEM public key under /kem/: the publication
/// builds over the standing bindings with no possession signer, the
/// append replays and verifies it, the committed state carries the key,
/// and the wire of the entry decodes through the typed ingest
#[test]
fn a_kem_publication_under_the_kem_tree_appends_and_verifies() {
    let mut site = Site::new();
    for (path, secret) in [
        ("/kem/mlkem768", Codec::Mlkem768Priv),
        ("/kem/frodo", Codec::FrodoKem640AesPriv),
        ("/kem/sntrup", Codec::Sntrup761Priv),
    ] {
        let kem = multi_key::Builder::new_from_random_bytes(secret, &mut rand_010::rng())
            .expect("the key builder stages")
            .try_build()
            .expect("the KEM key mints");
        let kem_public = public_bytes(&kem);
        let bindings = standing_bindings(&site);
        let entry = append_site_entry(
            &mut site,
            &[data_op(path, &kem_public)],
            bindings,
            Vec::new(),
        );
        // the publication rides the entry authorization alone: no op run
        // covers the /kem/ tree in the standing list
        assert_eq!(
            entry.proof_names().count(),
            1,
            "the entry carries the entry proof alone"
        );
        let wire = entry.encode_into();
        let decoded = Entry::try_from(wire.as_slice()).expect("the KEM publication wire decodes");
        assert_eq!(decoded, entry, "the wire round-trips the publication");
        assert_eq!(
            site.committed
                .get_value(&path.try_into().expect("the path parses")),
            Some(&Value::Data(kem_public)),
            "the committed state carries the KEM key at {path}",
        );
    }
    for item in site.log.verify() {
        item.expect("the log with the KEM publications verifies");
    }
}

/// a delete under /kem/ rides the rule: the log retires an encryption
/// key, the append replays and verifies the delete, and the committed
/// state drops the key
#[test]
fn a_delete_under_the_kem_tree_appends_and_verifies() {
    let mut site = Site::new();
    let kem = multi_key::Builder::new_from_random_bytes(Codec::Mlkem768Priv, &mut rand_010::rng())
        .expect("the key builder stages")
        .try_build()
        .expect("the KEM key mints");
    let kem_public = public_bytes(&kem);
    let path: Key = "/kem/encryption".try_into().expect("the path parses");
    let bindings = standing_bindings(&site);
    let _published = append_site_entry(
        &mut site,
        &[data_op("/kem/encryption", &kem_public)],
        bindings,
        Vec::new(),
    );
    assert_eq!(
        site.committed.get_value(&path),
        Some(&Value::Data(kem_public))
    );
    let bindings = standing_bindings(&site);
    let retired = append_site_entry(
        &mut site,
        &[delete_op("/kem/encryption")],
        bindings,
        Vec::new(),
    );
    assert_eq!(
        retired.proof_names().count(),
        1,
        "the delete rides the entry proof alone"
    );
    assert_eq!(
        site.committed.get_value(&path),
        None,
        "the committed state drops the key"
    );
    for item in site.log.verify() {
        item.expect("the log with the retired KEM key verifies");
    }
}

/// one fresh KEM public key of `codec`, as the /kem/ tree publishes it
fn kem_public_of(codec: Codec) -> Vec<u8> {
    let kem = multi_key::Builder::new_from_random_bytes(codec, &mut rand_010::rng())
        .expect("the key builder stages")
        .try_build()
        .expect("the KEM key mints");
    public_bytes(&kem)
}

/// the entry whose op republishes `bytes` at `path` under /kem/, over the
/// standing bindings with no possession signer, staged and not appended
fn returned_kem_entry(site: &mut Site, bytes: &[u8], path: &str) -> Entry {
    let bindings = standing_bindings(site);
    let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
    stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[data_op(path, bytes)],
        &inputs,
        &mut site.signer,
    )
}

/// the KEM key a later publication replaced rejects its return under
/// /kem/: the key-return rule holds the retired bytes out of both key
/// trees, at the path the key retired from and at any other, so a leaked
/// old encryption key is never reinstated, and a fresh key still appends
#[test]
fn a_kem_key_the_rotation_replaced_rejects_its_return_under_the_kem_tree() {
    let mut site = Site::new();
    let old_public = kem_public_of(Codec::Mlkem768Priv);
    let fresh_public = kem_public_of(Codec::Mlkem768Priv);
    let bindings = standing_bindings(&site);
    let _published = append_site_entry(
        &mut site,
        &[data_op("/kem/encryption", &old_public)],
        bindings,
        Vec::new(),
    );
    let bindings = standing_bindings(&site);
    let _rotated = append_site_entry(
        &mut site,
        &[data_op("/kem/encryption", &fresh_public)],
        bindings,
        Vec::new(),
    );
    let before = site.log.entries.len();
    for path in ["/kem/encryption", "/kem/backup"] {
        let returned = returned_kem_entry(&mut site, &old_public, path);
        let rejected = site.log.try_append(&returned);
        assert!(
            matches!(
                &rejected,
                Err(Error::Log(LogError::KeyReturned { path: at, .. })) if at == path
            ),
            "the replaced KEM key rejects its return at {path}: {rejected:?}",
        );
        assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    }
    // a fresh key at the retired path still appends: the rule holds the
    // retired bytes out, not the path
    let bindings = standing_bindings(&site);
    let _fresh = append_site_entry(
        &mut site,
        &[data_op("/kem/backup", &kem_public_of(Codec::Sntrup761Priv))],
        bindings,
        Vec::new(),
    );
    for item in site.log.verify() {
        item.expect("the log with the rotated KEM key verifies");
    }
}

/// the KEM key the rotation replaced rejects its return under another
/// comment: the retired set keys on the key material, so the changed
/// comment, whose wire differs, names the same retired key
#[test]
fn a_kem_key_the_rotation_replaced_rejects_its_return_under_another_comment() {
    let mut site = Site::new();
    let old_public = kem_public_of(Codec::Mlkem768Priv);
    let fresh_public = kem_public_of(Codec::Mlkem768Priv);
    let bindings = standing_bindings(&site);
    let _published = append_site_entry(
        &mut site,
        &[data_op("/kem/encryption", &old_public)],
        bindings,
        Vec::new(),
    );
    let bindings = standing_bindings(&site);
    let _rotated = append_site_entry(
        &mut site,
        &[data_op("/kem/encryption", &fresh_public)],
        bindings,
        Vec::new(),
    );
    let mut renamed =
        multi_key::Multikey::try_from(old_public.as_slice()).expect("the retired KEM key decodes");
    renamed.comment = String::from("renamed");
    let renamed_public = Vec::<u8>::from(&renamed);
    assert_ne!(renamed_public, old_public, "the comment changes the wire");
    let before = site.log.entries.len();
    for path in ["/kem/encryption", "/kem/backup"] {
        let returned = returned_kem_entry(&mut site, &renamed_public, path);
        let rejected = site.log.try_append(&returned);
        assert!(
            matches!(
                &rejected,
                Err(Error::Log(LogError::KeyReturned { path: at, .. })) if at == path
            ),
            "the renamed retired KEM key rejects its return at {path}: {rejected:?}",
        );
        assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    }
    for item in site.log.verify() {
        item.expect("the log with the rotated KEM key verifies");
    }
}

/// the KEM key a delete under /kem/ retired rejects its return: the
/// delete retires the bytes it removes, and the republish of them at the
/// same path rejects, while the unchanged republish of a standing KEM
/// key is no return
#[test]
fn a_deleted_kem_key_rejects_its_return_under_the_kem_tree() {
    let mut site = Site::new();
    let old_public = kem_public_of(Codec::Mlkem768Priv);
    let bindings = standing_bindings(&site);
    let _published = append_site_entry(
        &mut site,
        &[data_op("/kem/encryption", &old_public)],
        bindings,
        Vec::new(),
    );
    // the unchanged republish of the standing key is no return
    let bindings = standing_bindings(&site);
    let _same = append_site_entry(
        &mut site,
        &[data_op("/kem/encryption", &old_public)],
        bindings,
        Vec::new(),
    );
    let bindings = standing_bindings(&site);
    let _deleted = append_site_entry(
        &mut site,
        &[delete_op("/kem/encryption")],
        bindings,
        Vec::new(),
    );
    let before = site.log.entries.len();
    let returned = returned_kem_entry(&mut site, &old_public, "/kem/encryption");
    let rejected = site.log.try_append(&returned);
    assert!(
        matches!(
            &rejected,
            Err(Error::Log(LogError::KeyReturned { path, .. })) if path == "/kem/encryption"
        ),
        "the deleted KEM key rejects its return: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    for item in site.log.verify() {
        item.expect("the log with the deleted KEM key verifies");
    }
}

/// a signature lock bound at the branch /kem/ governs the tree like any
/// folder binding: the KEM publication and the delete under /kem/ each
/// run the binding, a foreign signer of the run rejects at replay, and
/// the standing key-publication duty of /keys stays out of the tree
#[test]
fn a_signature_lock_bound_at_the_kem_tree_governs_its_updates_and_deletes() {
    let mut site = Site::new();
    let secondary = ml_dsa_key_of(43);
    let secondary_public = public_bytes(&secondary);
    let kem = multi_key::Builder::new_from_random_bytes(Codec::Mlkem768Priv, &mut rand_010::rng())
        .expect("the key builder stages")
        .try_build()
        .expect("the KEM key mints");
    let kem_public = public_bytes(&kem);
    let kem_path = Key::try_from("/kem/").expect("the path parses");
    let kem_binding =
        LockBinding::new(kem_path, folder_lock(&secondary_public)).expect("the binding builds");
    // the install entry binds the signature lock at /kem/ beside the
    // standing bindings
    let standing = standing_bindings(&site);
    let _installed = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &custom_inputs(
            &site.signer,
            Vec::from([
                standing[0].clone(),
                standing[1].clone(),
                kem_binding.clone(),
            ]),
            standing.clone(),
            Vec::new(),
            BTreeMap::new(),
        ),
        &mut site.signer,
    );
    site.signer.add_key(secondary);
    // the governing list is the canonical order the install landed: the
    // /kem/ branch sorts ahead of /keys/, so its seat is position one
    let governing = LockBinding::canonical(Vec::from([
        standing[0].clone(),
        standing[1].clone(),
        kem_binding,
    ]))
    .expect("the governing list canonicalizes");
    let kem_at = governing
        .iter()
        .position(|binding| binding.path().as_str() == "/kem/")
        .expect("the /kem/ binding sits in the list");
    let kem_run = format!("op/0/lock/{kem_at}");
    // the KEM publication under /kem/ runs the binding at its seat, and
    // no run of the standing /keys binding
    let _published = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[data_op("/kem/encryption", &kem_public)],
        &seat_inputs(&site.signer, &governing, kem_at, secondary_public.clone()),
        &mut site.signer,
    );
    assert_eq!(
        last_reported_runs(&site.log),
        Vec::from([kem_run.clone()]),
        "the /kem/ binding covers the publication",
    );
    // the delete under /kem/ runs the binding the same way
    let _retired = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[delete_op("/kem/encryption")],
        &seat_inputs(&site.signer, &governing, kem_at, secondary_public),
        &mut site.signer,
    );
    assert_eq!(
        last_reported_runs(&site.log),
        Vec::from([kem_run]),
        "the /kem/ binding covers the delete",
    );
    // a foreign signer of the /kem/ run rejects at replay; the op
    // publishes a fresh key, because the deleted one is retired and
    // would reject on the key-return rule before the run
    let before = site.log.entries.len();
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[data_op(
            "/kem/encryption",
            &kem_public_of(Codec::Mlkem768Priv),
        )],
        &seat_inputs(&site.signer, &governing, kem_at, site.signer.public()),
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the foreign signer of the /kem/ run rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

/// the build inputs of one entry over one standing governing list, whose
/// binding at `seat` signs with `signer`
fn seat_inputs(
    site_signer: &Signer,
    governing: &[LockBinding],
    seat: usize,
    signer: Vec<u8>,
) -> BuildInputs {
    custom_inputs(
        site_signer,
        governing.to_vec(),
        governing.to_vec(),
        Vec::new(),
        BTreeMap::from([(seat, signer)]),
    )
}

/// the KEM rule follows the KEM list of the active profile: the X25519
/// hybrid keys append under /kem/ in the builds without the `pqc`
/// profile, and reject at the entry build under the profile
#[test]
fn a_kem_hybrid_publication_under_the_kem_tree_follows_the_profile() {
    #[cfg(not(feature = "pqc"))]
    {
        let mut site = Site::new();
        let hybrid = multi_key::Builder::new_from_random_bytes(
            Codec::X25519Mlkem768Priv,
            &mut rand_010::rng(),
        )
        .expect("the key builder stages")
        .try_build()
        .expect("the hybrid key mints");
        let hybrid_public = public_bytes(&hybrid);
        let bindings = standing_bindings(&site);
        let _entry = append_site_entry(
            &mut site,
            &[data_op("/kem/hybrid", &hybrid_public)],
            bindings,
            Vec::new(),
        );
        for item in site.log.verify() {
            item.expect("the log with the hybrid publication verifies");
        }
    }
    #[cfg(feature = "pqc")]
    {
        let site = Site::new();
        let hybrid = multi_key::Builder::new(Codec::X25519Mlkem768Pub)
            .with_key_bytes(&[0x21u8; 32])
            .try_build()
            .expect("the hybrid multikey builds");
        let hybrid_public = Vec::<u8>::from(&hybrid);
        let bindings = standing_bindings(&site);
        let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
        let before = site.log.entries.len();
        let built = try_build_over(&site, &[data_op("/kem/hybrid", &hybrid_public)], &inputs);
        assert!(
            matches!(
                &built,
                Err(Error::Proposal(ProposalError::KemPathNotKemKey { path, codec }))
                    if path == "/kem/hybrid" && *codec == Codec::X25519Mlkem768Pub
            ),
            "the hybrid publication rejects under the pqc profile: {built:?}",
        );
        assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    }
}

/// the KEM rule holds the /kem/ tree to public KEM keys: a signing key,
/// a private KEM key, and a plain X25519 key under /kem/ reject at the
/// entry build in every build, and a KEM key outside both trees rejects
/// as before
#[test]
fn a_foreign_key_under_the_kem_tree_rejects_the_keys_rule() {
    let site = Site::new();
    let kem = multi_key::Builder::new_from_random_bytes(Codec::Mlkem768Priv, &mut rand_010::rng())
        .expect("the key builder stages")
        .try_build()
        .expect("the KEM key mints");
    let x25519 = multi_key::Builder::new(Codec::X25519Pub)
        .with_key_bytes(&[0x21u8; 32])
        .try_build()
        .expect("the X25519 multikey builds");
    let bindings = standing_bindings(&site);
    let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
    let before = site.log.entries.len();
    // one public signing key under /kem/ rejects
    let built = try_build_over(
        &site,
        &[data_op("/kem/signing", &public_bytes(&ml_dsa_key_of(0x31)))],
        &inputs,
    );
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::KemPathNotKemKey { path, codec }))
                if path == "/kem/signing" && *codec == Codec::MlDsa65Pub
        ),
        "the signing key under /kem/ rejects: {built:?}",
    );
    // one private KEM key under /kem/ rejects
    let built = try_build_over(
        &site,
        &[data_op("/kem/private", &Vec::<u8>::from(&kem))],
        &inputs,
    );
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::KemPathPrivateKey { path }))
                if path == "/kem/private"
        ),
        "the private KEM key under /kem/ rejects: {built:?}",
    );
    // one plain X25519 key under /kem/ rejects: no KEM list carries it
    let built = try_build_over(
        &site,
        &[data_op("/kem/x25519", &Vec::<u8>::from(&x25519))],
        &inputs,
    );
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::KemPathNotKemKey { path, codec }))
                if path == "/kem/x25519" && *codec == Codec::X25519Pub
        ),
        "the X25519 key under /kem/ rejects: {built:?}",
    );
    // one KEM public key outside both trees rejects
    let built = try_build_over(
        &site,
        &[data_op("/notes/kem", &public_bytes(&kem))],
        &inputs,
    );
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::MultikeyOutsideKeysPath { path }))
                if path == "/notes/kem"
        ),
        "the KEM key outside the trees rejects: {built:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

/// runs the entry build of one op list over one site, and reports the
/// build result without committing it
fn try_build_over(site: &Site, ops: &[Op], inputs: &BuildInputs) -> Result<Entry, Error> {
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let mut proposed = site.committed.clone();
    for op in ops {
        proposed.apply_op(op).expect("the op applies");
    }
    let provider = site.signer.provider(Purpose::EventAuthorization);
    entry::Builder::new()
        .with_vlad(&site.vlad)
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(ops)
        .try_build(&site.committed, &proposed, &provider, inputs)
}

/// the keys rule binds publications alone: a delete under /keys/
/// rejects at the entry build in every build, and a delete outside the
/// prefix builds as before
#[test]
fn a_delete_under_the_keys_prefix_rejects_the_keys_rule() {
    let site = Site::new();
    let bindings = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
    let before = site.log.entries.len();
    // the delete under /keys/ carries no publication whose possession
    // the run proves, so the keys rule rejects it at the entry build
    // before any read of the state
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let ops = [delete_op("/keys/old")];
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&site.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&site.committed, &site.committed, &provider, &inputs);
    drop(provider);
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::KeysPathDelete { path }))
                if path == "/keys/old"
        ),
        "the delete under /keys/ rejects at the keys rule: {built:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    // the delete of one leaf outside the prefix carries no rule of the
    // key store, so the entry builds over the put and the delete
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let ops = [
        value_op("/notes/gone", Value::Str(String::from("gone"))),
        delete_op("/notes/gone"),
    ];
    let mut proposed = site.committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the op of {} applies: {why}", op.path().as_str()));
    }
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&site.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&site.committed, &proposed, &provider, &inputs);
    drop(provider);
    built.expect("the delete outside /keys/ builds");
}

#[test]
fn a_binding_change_under_governance_replaces_and_removes() {
    let mut site = Site::new();
    // the log installs two folder bindings, whose seats the change entry
    // replaces and removes under the standing authorization
    let secondary = ml_dsa_key_of(41);
    let replacement = ml_dsa_key_of(42);
    let tertiary = ml_dsa_key_of(43);
    let sub_old = LockBinding::new(
        Key::try_from("/keys-sub/").expect("the path parses"),
        folder_lock(&public_bytes(&secondary)),
    )
    .expect("the binding builds");
    let sub_alternate = LockBinding::new(
        Key::try_from("/keys-alt/").expect("the path parses"),
        folder_lock(&public_bytes(&tertiary)),
    )
    .expect("the binding builds");
    let root = site.root_binding.clone();
    let keys = site.keys_binding.clone();
    let install_inputs = custom_inputs(
        &site.signer,
        Vec::from([
            root.clone(),
            sub_alternate.clone(),
            sub_old.clone(),
            keys.clone(),
        ]),
        Vec::from([root.clone(), keys.clone()]),
        Vec::new(),
        BTreeMap::new(),
    );
    let _installed = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &install_inputs,
        &mut site.signer,
    );
    site.signer.add_key(secondary.clone());
    site.signer.add_key(tertiary.clone());
    // the change entry replaces the first folder binding and removes the
    // second, whose seats the governing bindings themselves authorize:
    // the list rides its canonical path order, so the seats ride root,
    // `/keys/`, `/keys-alt/`, `/keys-sub/` in that order
    let governing = Vec::from([root, keys, sub_alternate, sub_old]);
    let sub_new = LockBinding::new(
        Key::try_from("/keys-sub/").expect("the path parses"),
        folder_lock(&public_bytes(&replacement)),
    )
    .expect("the binding builds");
    let _changed = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[value_op(
            "/keys-sub/primary",
            Value::Str(String::from("alpha")),
        )],
        &custom_inputs(
            &site.signer,
            Vec::from([governing[0].clone(), governing[1].clone(), sub_new]),
            governing.clone(),
            Vec::new(),
            BTreeMap::from([(2, public_bytes(&tertiary)), (3, public_bytes(&secondary))]),
        ),
        &mut site.signer,
    );
    assert_eq!(
        last_reported_runs(&site.log),
        Vec::from([
            String::from("bind/2/lock/3"),
            String::from("op/0/lock/3"),
            String::from("unbind/2/lock/2"),
        ]),
        "the replaced and removed seats ride their governing runs",
    );
    let last = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies"))
        .last()
        .expect("the change entry verifies");
    assert_eq!(
        last.entry.locks().len(),
        3,
        "the list carries the root seat, the new seat, and the seat at /keys"
    );
    assert_eq!(
        last.state
            .get_value(&"/keys-sub/primary".try_into().expect("the path parses")),
        Some(&Value::Str(String::from("alpha"))),
        "the op of the change lands in the state",
    );
}

#[test]
fn every_proof_name_form_parses_and_the_malformed_forms_reject() {
    // the four forms of the set each parse, and ride the name back
    for form in ["entry", "op/0/lock/1", "bind/1/lock/0", "unbind/1/lock/0"] {
        let parsed = ProofName::parse(form).expect("the form parses");
        assert_eq!(parsed.as_str(), form, "the form parses over itself: {form}");
    }
    assert_eq!(
        ProofName::parse("bind/1/lock/0")
            .expect("the form parses")
            .bind_index(),
        Some(1),
        "the added index of the bind form",
    );
    // the retired possession form of the version 7 update rejects
    assert!(matches!(
        ProofName::parse("op/2/possession"),
        Err(UnknownForm(_))
    ));
    // the empty form, the unknown forms, and one leading zero on every
    // index of every form each reject
    assert!(matches!(ProofName::parse(""), Err(Empty)));
    for form in [
        "entry/",
        "proof",
        "op/1/locks/1",
        "op/1/possession/x",
        "bind/0",
    ] {
        assert!(
            matches!(ProofName::parse(form), Err(UnknownForm(_))),
            "the unknown form rejects: {form}",
        );
    }
    for form in [
        "op/01/lock/1",
        "op/1/lock/01",
        "op/0/lock/001",
        "op//lock/1",
        "op/1/lock/",
        "bind/01/lock/0",
        "bind/1/lock/01",
        "unbind/1/lock/001",
        "unbind/01/lock/1",
    ] {
        assert!(
            matches!(ProofName::parse(form), Err(InvalidIndex(_, _))),
            "the leading zero index rejects: {form}",
        );
    }
}

#[test]
fn a_proof_name_out_of_the_entry_range_rejects_the_append() {
    let mut site = Site::new();
    let site_governing = vec![site.root_binding.clone()];
    let entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &standing_inputs(&site.signer, site_governing.clone(), site_governing),
        &mut site.signer,
    );
    // the proof name whose op index is out of the range of the entry
    // rejects at the decode alone
    let out_of_range = ProofName::parse("op/9/lock/9").expect("the out-of-range name parses");
    let real_proof = entry
        .proof(&ProofName::entry())
        .expect("the proof carries")
        .to_vec();
    let extra_bytes = Vec::from([0x01u8]);
    let mut wire = entry.encode_body();
    wire.extend(u64::try_from(2usize).expect("the count fits").encode_into());
    for (name, bytes) in [
        (ProofName::entry(), real_proof.as_slice()),
        (out_of_range, extra_bytes.as_slice()),
    ] {
        wire.extend(
            u64::try_from(name.as_str().len())
                .expect("the name length fits")
                .encode_into(),
        );
        wire.extend_from_slice(name.as_str().as_bytes());
        wire.extend(
            u64::try_from(bytes.len())
                .expect("the proof length fits")
                .encode_into(),
        );
        wire.extend_from_slice(bytes);
    }
    let decoded = Entry::try_from(wire.as_slice());
    assert!(
        matches!(
            &decoded,
            Err(Error::Entry(EntryError::ProofIndexOutOfRange { name })) if name == "op/9/lock/9"
        ),
        "the out-of-range name rejects at the decode: {decoded:?}",
    );
    // the wire of one in-range extra name carries both proofs and the
    // decode accepts it, so the exact-proofs rule of the replay and the
    // gate rule stay the only checks over the extra name
    let extra = ProofName::parse("op/0/lock/0").expect("the extra name parses");
    let mut wire = entry.encode_body();
    wire.extend(u64::try_from(2usize).expect("the count fits").encode_into());
    for (name, bytes) in [
        (ProofName::entry(), real_proof.as_slice()),
        (extra, extra_bytes.as_slice()),
    ] {
        wire.extend(
            u64::try_from(name.as_str().len())
                .expect("the name length fits")
                .encode_into(),
        );
        wire.extend_from_slice(name.as_str().as_bytes());
        wire.extend(
            u64::try_from(bytes.len())
                .expect("the proof length fits")
                .encode_into(),
        );
        wire.extend_from_slice(bytes);
    }
    let bloated = Entry::try_from(wire.as_slice()).expect("the bloated wire decodes");
    assert_eq!(
        bloated.proof_names().count(),
        2,
        "the decode carries both names"
    );
    // the extra name rides the entry authorization with the original
    // proof bytes, whose challenge the extra name shifts: the
    // entry-authorization run of the replay rejects the append
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&bloated);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the extra name rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

#[test]
fn a_new_binding_cannot_approve_its_own_installation() {
    let mut site = Site::new();
    // the first attempt installs the attacker binding over a fresh log,
    // whose entry authorization the attacker signs: the binding at `/`
    // of the governing list alone authorizes the install, and its run
    // rejects the attacker signature
    let mut attacker = Signer::new(ml_dsa_key_of(53));
    let attacker_public = attacker.public();
    let attacker_binding = LockBinding::new(
        Key::try_from("/keys-sub/").expect("the path parses"),
        folder_lock(&attacker_public),
    )
    .expect("the binding builds");
    let governing = standing_bindings(&site);
    let keys = governing[1].clone();
    let inputs = custom_inputs(
        &attacker,
        Vec::from([
            site.root_binding.clone(),
            attacker_binding.clone(),
            keys.clone(),
        ]),
        governing,
        Vec::new(),
        BTreeMap::new(),
    );
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut attacker,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the self-authorized install rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    // the second attempt takes the seat of the standing folder binding,
    // whose governing run the attacker signs with its own key: the
    // governing binding of the seat alone decides, and rejects
    let secondary = ml_dsa_key_of(41);
    let secondary_public = public_bytes(&secondary);
    let sub_old = LockBinding::new(
        Key::try_from("/keys-sub/").expect("the path parses"),
        folder_lock(&secondary_public),
    )
    .expect("the binding builds");
    let root = site.root_binding.clone();
    let install_inputs = custom_inputs(
        &site.signer,
        Vec::from([root.clone(), sub_old.clone(), keys]),
        Vec::from([root, site.keys_binding.clone()]),
        Vec::new(),
        BTreeMap::new(),
    );
    let _installed = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &install_inputs,
        &mut site.signer,
    );
    site.signer.add_key(secondary);
    let governing = Vec::from([
        site.root_binding.clone(),
        site.keys_binding.clone(),
        sub_old,
    ]);
    let takeover_inputs = custom_inputs(
        &attacker,
        Vec::from([
            site.root_binding.clone(),
            site.keys_binding.clone(),
            attacker_binding,
        ]),
        governing,
        Vec::new(),
        BTreeMap::from([(2, attacker_public)]),
    );
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &takeover_inputs,
        &mut attacker,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the seat takeover rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

/// the chained branch bindings the run-order tests install
///
/// `depth` branches chain one path segment over the next at the paths
/// `/n01/`, `/n01/n02/`, and each branch fixes the public key of its
/// own fresh key, whose secret joins the site ring. The branch names
/// sort after the `/keys/` seat, so the branch of step `step` sits at
/// the governing position `step + 1`.
#[must_use]
fn chain_branches(site: &mut Site, depth: usize, seed: u8) -> Vec<LockBinding> {
    let mut path = String::new();
    let mut branches = Vec::new();
    for (step, ordinal) in (1..=depth).zip((seed + 1)..=u8::MAX) {
        let key = ml_dsa_key_of(ordinal);
        let public = public_bytes(&key);
        path = format!("{path}n{step:02}/");
        let branch = LockBinding::new(
            Key::try_from(format!("/{path}")).expect("the branch path parses"),
            folder_lock(&public),
        )
        .expect("the branch binding builds");
        branches.push(branch);
        site.signer.add_key(key);
    }
    branches
}

/// the two-branch list the subfolder order tests install
///
/// The list carries the root at the position zero, the branch at `/a/`
/// at one, the branch at `/a/b/` at two, and the `/keys/` seat at
/// three, whose locks fix the public keys the callers stage.
#[must_use]
fn subfolder_list(site: &Site, parent_public: &[u8], leaf_public: &[u8]) -> Vec<LockBinding> {
    Vec::from([
        site.root_binding.clone(),
        LockBinding::new(
            Key::try_from("/a/").expect("the branch path parses"),
            folder_lock(parent_public),
        )
        .expect("the parent binding builds"),
        LockBinding::new(
            Key::try_from("/a/b/").expect("the branch path parses"),
            folder_lock(leaf_public),
        )
        .expect("the leaf binding builds"),
        site.keys_binding.clone(),
    ])
}

#[test]
fn eleven_bindings_on_one_target_run_root_first() {
    let mut site = Site::new();
    let branches = chain_branches(&mut site, 11, 40);
    let mut list = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    list.extend(branches);
    // the install lands the branch list under the standing
    // authorization: no governing binding covers a fresh branch, so the
    // install runs the entry-authorization alone
    let installed = append_site_entry(&mut site, &[], list.clone(), Vec::new());
    assert_eq!(
        installed.locks().len(),
        13,
        "the install lands the root, the seat, and the branches",
    );
    // the op target sits under every branch, so the schedule runs one
    // run per branch over the target: the covers sort root first, so
    // the branch at /n01/ runs first and the branch at /n01/.../n11/
    // runs last
    let target = "/n01/n02/n03/n04/n05/n06/n07/n08/n09/n10/n11/leaf";
    // every branch run signs with the site handle, whose key pairs with
    // no branch lock: the entry builds, and the replay stops the
    // schedule at its first run
    let change_signers = (2..=12usize)
        .map(|position| (position, site.signer.public()))
        .collect::<BTreeMap<usize, Vec<u8>>>();
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op(target, Value::Str(String::from("deep")))],
        &BuildInputs {
            vlad_commit: None,
            authorization_lock: site.root_lock.clone(),
            authorization_signer: site.signer.public(),
            bindings: list.clone(),
            governing: list,
            op_signers: Vec::new(),
            change_signers,
            entry_proof: None,
            genesis: false,
        },
        &mut site.signer,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&staged);
    let Err(Error::Log(LogError::VerifyFailed { msg, .. })) = &rejected else {
        panic!("the root-most branch run rejects the append: {rejected:?}");
    };
    assert!(
        msg.starts_with("the binding run op/0/lock/2"),
        "the root-most branch run fails first: {msg}",
    );
    assert!(
        !msg.contains("op/0/lock/12"),
        "the leaf branch run never ran under the root-first schedule: {msg}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

#[test]
fn a_subfolder_binding_runs_after_its_parent_binding() {
    let mut site = Site::new();
    let parent = ml_dsa_key_of(71);
    let parent_public = public_bytes(&parent);
    let leaf = ml_dsa_key_of(72);
    let leaf_public = public_bytes(&leaf);
    site.signer.add_key(parent);
    site.signer.add_key(leaf);
    let list = subfolder_list(&site, &parent_public, &leaf_public);
    let installed = append_site_entry(&mut site, &[], list.clone(), Vec::new());
    assert_eq!(
        installed.locks().len(),
        4,
        "the install lands the root, both branches, and the seat",
    );
    // probe one: both branch runs sign with the site handle, whose key
    // pairs with neither branch lock: the parent run fails first, and
    // a leaf-first schedule would name the leaf run instead
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/a/b/x", Value::Str(String::from("deep")))],
        &BuildInputs {
            vlad_commit: None,
            authorization_lock: site.root_lock.clone(),
            authorization_signer: site.signer.public(),
            bindings: list.clone(),
            governing: list.clone(),
            op_signers: Vec::new(),
            change_signers: BTreeMap::from([
                (1usize, site.signer.public()),
                (2usize, site.signer.public()),
            ]),
            entry_proof: None,
            genesis: false,
        },
        &mut site.signer,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&staged);
    let Err(Error::Log(LogError::VerifyFailed { msg, .. })) = &rejected else {
        panic!("the parent branch run rejects the append: {rejected:?}");
    };
    assert!(
        msg.starts_with("the binding run op/0/lock/1"),
        "the parent branch run of /a/ fails first: {msg}",
    );
    assert!(
        !msg.contains("op/0/lock/2"),
        "the branch run of /a/b/ never ran before its parent: {msg}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    // probe two: the parent run signs with the parent key and passes,
    // and the leaf run carries the site handle: the leaf run fails
    // after the parent run passed, which the schedule order fixes
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/a/b/x", Value::Str(String::from("deep")))],
        &BuildInputs {
            vlad_commit: None,
            authorization_lock: site.root_lock.clone(),
            authorization_signer: site.signer.public(),
            bindings: list.clone(),
            governing: list,
            op_signers: Vec::new(),
            change_signers: BTreeMap::from([
                (1usize, parent_public),
                (2usize, site.signer.public()),
            ]),
            entry_proof: None,
            genesis: false,
        },
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    let Err(Error::Log(LogError::VerifyFailed { msg, .. })) = &rejected else {
        panic!("the leaf branch run rejects the append: {rejected:?}");
    };
    assert!(
        msg.starts_with("the binding run op/0/lock/2"),
        "the branch run of /a/b/ fails after its parent passed: {msg}",
    );
}

#[test]
fn a_failed_root_binding_stops_the_entry_before_the_leaf_binding() {
    let mut site = Site::new();
    let parent = ml_dsa_key_of(71);
    let parent_public = public_bytes(&parent);
    let leaf = ml_dsa_key_of(72);
    let leaf_public = public_bytes(&leaf);
    site.signer.add_key(parent);
    site.signer.add_key(leaf);
    // the same two-branch list the order tests install
    let list = subfolder_list(&site, &parent_public, &leaf_public);
    let installed = append_site_entry(&mut site, &[], list.clone(), Vec::new());
    assert_eq!(
        installed.locks().len(),
        4,
        "the install lands the root, both branches, and the seat",
    );
    // the authorization rides the parent key, whose proof the root lock
    // of the governing list rejects at replay, and every binding run
    // carries its own key's handle: the schedule runs the
    // entry-authorization first, so the binding runs never consult
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/a/b/x", Value::Str(String::from("deep")))],
        &BuildInputs {
            vlad_commit: None,
            authorization_lock: site.root_lock.clone(),
            authorization_signer: parent_public.clone(),
            bindings: list.clone(),
            governing: list,
            op_signers: Vec::new(),
            change_signers: BTreeMap::from([(1usize, parent_public), (2usize, leaf_public)]),
            entry_proof: None,
            genesis: false,
        },
        &mut site.signer,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&staged);
    let Err(Error::Log(LogError::VerifyFailed { msg, .. })) = &rejected else {
        panic!("the foreign authorization rejects the append: {rejected:?}");
    };
    assert!(
        msg.starts_with("the entry-authorization run"),
        "the authorization run fails before the schedule: {msg}",
    );
    assert!(
        !msg.contains("op/0/lock/"),
        "the binding runs of the entry never ran: {msg}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

/// the payload byte the failed-verify pin flips: the flip rides the
/// leaf block's content, with the framing and the leaf index intact
const TAMPERED_BYTE: usize = 11;

/// a failed verify records no leaf of the record
///
/// The stateful check of the seeded provider runs its verify before it
/// records the leaf it names: a tampered wire whose leaf the record
/// already holds rejects as the failed check of its own verify, and
/// the record carries none of the positions the failed verify named,
/// while the genuine wire of the same leaf stays rejected on the
/// seeded position alone.
///
/// The suite needs the stateful check to face the seeded record
/// directly, outside any log replay: [`PlogProvider`]'s check surface
/// of the trait does.
#[test]
fn a_failed_verify_records_no_leaf_of_the_record() {
    // the stateful ladder key of the build's suite, whose leaf zero
    // one signature consumes
    let key = stateful_key();
    let public = public_bytes(&key);
    let signer = PlogProvider::new(Purpose::EventAuthorization, Vec::from([key]))
        .persist_with(|_successor| {});
    let handle = public.clone();
    let challenge = b"the failed verify records no leaf";
    let wire = signer
        .sign(&[], challenge, &handle)
        .expect("the stateful sign produces the leaf-zero wire");

    // the record the run holds: the seed carries the leaf the wire names
    let mut record = OneTimePairs::new();
    record.insert(&public, 0);
    let checker = PlogProvider::new(Purpose::EventAuthorization, Vec::new())
        .with_seed(Arc::new(record.clone()));

    // the tampered wire: one payload byte of the leaf block flips,
    // with the framing and the leaf index intact
    let mut tampered = wire.clone();
    tampered[TAMPERED_BYTE] ^= 0x01;
    let failed = checker.check_detached_signature(&[], &tampered, challenge, &public);
    assert!(
        matches!(&failed, Ok(fail) if fail.failed()),
        "the tampered wire rejects as the failed check of its own verify: {failed:?}",
    );
    assert_eq!(
        checker.consumed_snapshot(),
        record,
        "the failed verify records no leaf of the record",
    );

    // the genuine wire of the same leaf stays rejected on the seeded
    // position, and the seed's position stays the record's only one
    let reused = checker.check_detached_signature(&[], &wire, challenge, &public);
    assert!(
        matches!(&reused, Err(ProviderError::StatefulGuardViolation)),
        "the genuine re-sign of the seeded leaf rejects on the seed: {reused:?}",
    );
    assert_eq!(
        checker.consumed_snapshot(),
        record,
        "the seeded position stays the record's only position",
    );
}

// ---------------------------------------------------------------------------
// PL-13: the key the rotation replaced cannot return
// ---------------------------------------------------------------------------

/// the entry whose op republishes the rotated-away primary bytes, whose
/// possession and authorization ride the keys the site keeps
///
/// # Panics
///
/// Panics when a well formed step rejects: the suite treats the fixture
/// construction as sound.
#[must_use]
fn returned_key_entry(
    site: &Site,
    return_signer: &mut Signer,
    old_public: &[u8],
    path: &str,
) -> Entry {
    let bindings = standing_bindings(site);
    let mut inputs = standing_inputs(return_signer, bindings.clone(), bindings);
    inputs.op_signers = Vec::from([Some(Vec::from(old_public))]);
    stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[data_op(path, old_public)],
        &inputs,
        return_signer,
    )
}

/// the key the rotation replaced rejects its return at the path it
/// replaced
///
/// The key return rule holds the key the rotation replaced out of every
/// `/keys/` path of the walk: the rotation whose publication replaced
/// the standing primary retired its bytes, and the entry whose op
/// republishes them at `/keys/primary` returns a key the past entry
/// replaced. The entry's possession proof rides the replaced secret the
/// site keeps, so the runs the entry carries answer, and the return is
/// the state rule the replay holds the entry to.
#[test]
fn pl13_the_key_the_rotation_replaced_rejects_the_return_at_its_path() {
    let mut site = Site::new();
    let old_key = site.signer.key_of(0).clone();
    let old_public = public_bytes(&old_key);
    let fresh = ml_dsa_key_of(52);
    let fresh_public = public_bytes(&fresh);
    // the signer admits the key it publishes, so the rotation's
    // possession proof rides the build
    site.signer.add_key(fresh.clone());
    let bindings = standing_bindings(&site);
    let _rotation = append_site_entry(
        &mut site,
        &[data_op("/keys/primary", &fresh_public.clone())],
        bindings,
        Vec::from([Some(fresh_public)]),
    );
    let return_signer = Signer::with_keys(vec![fresh, old_key]);
    let mut return_signer = return_signer;
    let return_entry = returned_key_entry(&site, &mut return_signer, &old_public, "/keys/primary");
    let rejected = site.log.try_append(&return_entry);
    assert!(
        rejected.is_err(),
        "the rotated-away key rejects its return at its path: {rejected:?}"
    );
}

/// the key the rotation replaced rejects its return at another key path
///
/// The rule names every `/keys/` path: a key the rotation replaced
/// returns at none, so the entry whose op publishes the replaced bytes
/// at a path the site never published rejects like the entry that
/// publishes them back at the path the rotation replaced.
#[test]
fn pl13_the_key_the_rotation_replaced_rejects_the_return_at_another_path() {
    let mut site = Site::new();
    let old_key = site.signer.key_of(0).clone();
    let old_public = public_bytes(&old_key);
    let fresh = ml_dsa_key_of(53);
    let fresh_public = public_bytes(&fresh);
    site.signer.add_key(fresh.clone());
    let bindings = standing_bindings(&site);
    let _rotation = append_site_entry(
        &mut site,
        &[data_op("/keys/primary", &fresh_public.clone())],
        bindings,
        Vec::from([Some(fresh_public)]),
    );
    let return_signer = Signer::with_keys(vec![fresh, old_key]);
    let mut return_signer = return_signer;
    let return_entry = returned_key_entry(&site, &mut return_signer, &old_public, "/keys/roster");
    let rejected = site.log.try_append(&return_entry);
    assert!(
        rejected.is_err(),
        "the rotated-away key rejects its return at another path: {rejected:?}"
    );
}

/// the key the rotation replaced rejects its return under another comment
///
/// The retired set keys on the key material, the codec and the key-data
/// attribute, so the rotated-away primary republished with a changed
/// comment, whose wire differs, is the same retired key and rejects at
/// its path and at another `/keys/` path, while a fresh key appends
#[test]
fn pl13_the_key_the_rotation_replaced_rejects_the_return_under_another_comment() {
    let mut site = Site::new();
    let old_key = site.signer.key_of(0).clone();
    let old_public = public_bytes(&old_key);
    let fresh = ml_dsa_key_of(54);
    let fresh_public = public_bytes(&fresh);
    site.signer.add_key(fresh.clone());
    let bindings = standing_bindings(&site);
    let _rotation = append_site_entry(
        &mut site,
        &[data_op("/keys/primary", &fresh_public.clone())],
        bindings,
        Vec::from([Some(fresh_public)]),
    );
    // the same key under another comment: a different wire, one key
    let mut renamed = old_key;
    renamed.comment = String::from("renamed");
    let renamed_public = public_bytes(&renamed);
    assert_ne!(renamed_public, old_public, "the comment changes the wire");
    let before = site.log.entries.len();
    for path in ["/keys/primary", "/keys/roster"] {
        let mut return_signer = Signer::with_keys(vec![fresh.clone(), renamed.clone()]);
        let return_entry = returned_key_entry(&site, &mut return_signer, &renamed_public, path);
        let rejected = site.log.try_append(&return_entry);
        assert!(
            matches!(
                &rejected,
                Err(Error::Log(LogError::KeyReturned { path: at, .. })) if at == path
            ),
            "the renamed retired key rejects its return at {path}: {rejected:?}"
        );
        assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    }
    // a genuinely different key still appends at the other path, under
    // the rotated primary's authorization
    let other = ml_dsa_key_of(55);
    let other_public = public_bytes(&other);
    let mut signer = Signer::with_keys(vec![fresh, other]);
    let bindings = standing_bindings(&site);
    let mut inputs = standing_inputs(&signer, bindings.clone(), bindings);
    inputs.op_signers = Vec::from([Some(other_public.clone())]);
    let _other = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[data_op("/keys/roster", &other_public)],
        &inputs,
        &mut signer,
    );
    for item in site.log.verify() {
        item.expect("the log with the fresh roster key verifies");
    }
}

/// the unchanged republish of one rotation is no return
///
/// The key return rule reads the entries whose ops replace a key at a
/// `/keys/` path, and a key that stays unchanged at its path is no
/// return: the entry whose op republishes the value the state carries
/// at `/keys/recovery` beside its fresh primary publication rides the
/// rotation the plan's fixtures carry, and the replay accepts it.
#[test]
fn pl13_the_unchanged_republish_of_the_rotation_is_no_return() {
    let mut site = Site::new();
    let fresh = ml_dsa_key_of(54);
    let fresh_public = public_bytes(&fresh);
    // the signer admits the keys the entry publishes: the fresh
    // primary, and the recovery whose unchanged republish rides the
    // rotation
    site.signer.add_key(fresh);
    site.signer.add_key(site.recovery.clone());
    let recovery_public = site.recovery_public.clone();
    let bindings = standing_bindings(&site);
    let _rotation = append_site_entry(
        &mut site,
        &[
            data_op("/keys/primary", &fresh_public.clone()),
            data_op("/keys/recovery", &recovery_public.clone()),
        ],
        bindings,
        Vec::from([Some(fresh_public), Some(recovery_public)]),
    );
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|report| report.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(1)],
        "the rotation with the unchanged republish verifies",
    );
}
