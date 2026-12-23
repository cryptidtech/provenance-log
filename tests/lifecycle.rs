// SPDX-License-Identifier: Apache-2.0

//! The lifecycle suites of the verified-only genesis model
//!
//! The suites run the model's lifecycle end to end. The ceremony adopts
//! its genesis log, the primary tier appends an entry that rotates its
//! own published key through the standing key-publication lock, and the
//! recovery tier appends an entry the guardian shares authorize that
//! rotates both standing keys. The tamper forms of the genesis identity
//! reject at the resolve of the genesis entry, ahead of any lock run:
//! a container that carries a prover transcript, a VLAD another key
//! signed, a container that is not the canonical build, and a slot key
//! whose codec the build's genesis gate refuses.
//!
//! The two-leaf preflight of the identity key rides the ceremony's own
//! unit tests (`src/genesis.rs`), where the preflight rejects a key
//! with a spent leaf and a key with more than the two required leaves.

mod common;

use common::{
    ChallengeRecorder, PRIMARY_PATH, RECOVERY_PATH, bytes_value, custom_verifier, data_op,
    flip_sign_message_byte, genesis_prover_twin, links_of, merkle_lamport_vlad_key, next_seqno,
    public_bytes, push,
};
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey};
use multi_proof::PublicValue;
use multi_trait::EncodeInto as _;
use multi_vlad::Builder as VladBuilder;
use provenance_log::engine::LockInstruction;
use provenance_log::entry::{BuildInputs, Builder as EntryBuilder};
use provenance_log::error::{EntryError, Error as PlogError, ProposalError};
use provenance_log::genesis::Genesis;
use provenance_log::lock::LockBinding;
use provenance_log::log::Builder as LogBuilder;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::provider::PlogProvider;
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, genesis_lock};
use provenance_log::types::SeqNo;
use provenance_log::value::Value;
use provenance_log::wire::vlad_message_bytes;
use provenance_log::{Entry, Key, Log};
use std::collections::BTreeMap;

/// the genesis ceremony of one suite, over the standing two-of-three
/// tier
///
/// # Panics
///
/// Panics when a well formed ceremony rejects: the suite treats the
/// ceremony as sound.
#[must_use]
fn ceremony() -> Genesis {
    provenance_log::genesis::run(2, 3, &mut rand_010::rng())
        .unwrap_or_else(|why| panic!("the ceremony runs: {why}"))
}

/// replays the ops of the genesis entry into the state they leave
///
/// # Panics
///
/// Panics when a genesis op fails its application: the suite treats
/// the genesis entry as sound.
#[must_use]
fn committed_state(entry: &Entry) -> Kvp {
    let mut committed = Kvp::new();
    for op in entry.ops() {
        committed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the genesis op applies: {why}"));
    }
    committed
}

/// the published byte string of the standing key at one path
///
/// # Panics
///
/// Panics when the path holds no byte-string value: the genesis entry
/// publishes both standing keys.
#[must_use]
fn published_bytes(committed: &Kvp, path: &str) -> Vec<u8> {
    let key = Key::try_from(path)
        .unwrap_or_else(|why| panic!("the path {path} parses as a key path: {why}"));
    match committed.get_value(&key).cloned() {
        Some(Value::Data(bytes)) => bytes,
        other => panic!("the published key {path} reads as data: {other:?}"),
    }
}

/// the sequence number and check count of every report of one verify
/// pass
///
/// The pass runs to the end: the callers pin the reports of the clean
/// logs, whose every entry resolves.
///
/// # Panics
///
/// Panics when any entry rejects.
fn pass_counts(log: &Log) -> Vec<(u64, u32)> {
    log.verify()
        .map(|report| {
            let report = report.unwrap_or_else(|why| panic!("the pass verifies: {why}"));
            (report.entry.seqno().as_u64(), report.count.as_u32())
        })
        .collect()
}

/// assembles one genesis log whose VLAD commits the caller's container
///
/// The VLAD rides the combined build over the commit key, whose leaf
/// state drops with the build scope; the genesis proof rides the twin
/// of the authorization signer; the entry carries one plain value op,
/// whose runs the replay never reaches on a tampered form.
///
/// # Panics
///
/// Panics when a well formed tamper build rejects: the suites treat
/// the build side as permissive, so a rejection here is a fixture
/// defect, not the tamper's rejection.
#[must_use]
fn tampered_log(
    container: &Multiproof,
    commit_key: &Multikey,
    authorization_signer: &Multikey,
    ring: Vec<Multikey>,
) -> Log {
    tampered_log_with_bindings(
        container,
        commit_key,
        authorization_signer,
        ring,
        Vec::new(),
    )
}

/// the tampered-genesis build over a caller's binding list
///
/// The binding list the genesis entry stages, whose break of the
/// binding-list rules the binding rule suites pin: the container and
/// the VLAD signature ride their canonical forms, so the resolve passes
/// and the rejection the replay reports is the binding rule's alone.
///
/// # Panics
///
/// Panics when a well formed tamper build rejects: the suites treat
/// the build side as permissive, so a rejection here is a fixture
/// defect, not the tamper's rejection.
#[must_use]
fn tampered_log_with_bindings(
    container: &Multiproof,
    commit_key: &Multikey,
    authorization_signer: &Multikey,
    ring: Vec<Multikey>,
    bindings: Vec<LockBinding>,
) -> Log {
    let (vlad, _leaf) = VladBuilder::default()
        .with_signing_key(commit_key)
        .with_message(&vlad_message_bytes(container))
        .try_build_advance()
        .expect("the tamper VLAD builds");
    let ops = vec![data_op(
        "/notes/genesis",
        b"the tampered genesis carries one plain op",
    )];
    let proposed = {
        let mut state = Kvp::new();
        for op in &ops {
            state.apply_op(op).expect("the plain op applies");
        }
        state
    };
    let builder = PlogProvider::new(Purpose::EventAuthorization, ring)
        .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        bindings,
        governing: Vec::new(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        authorization_lock: genesis_prover_twin(&public_bytes(authorization_signer)),
        authorization_signer: public_bytes(authorization_signer),
        entry_proof: None,
        genesis: true,
    };
    let entry = EntryBuilder::new()
        .with_vlad(&vlad)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &builder, &inputs)
        .expect("the tamper genesis entry builds");
    LogBuilder::new()
        .with_vlad(&vlad)
        .append_entry(&entry)
        .try_build()
        .expect("the tamper log builds")
}

/// the first rejection of one verify pass over the log
fn first_rejection(log: &Log) -> Option<PlogError> {
    log.verify().find_map(Result::err)
}

/// assembles the primary-tier entry of one ceremony: one seqno-one
/// entry whose op rotates the standing primary key through its
/// possession proof
///
/// # Panics
///
/// Panics when a well formed step rejects: the suite treats the
/// primary flow as sound.
#[must_use]
fn primary_rotation_entry(genesis: &Genesis) -> Entry {
    let committed = committed_state(&genesis.genesis_entry);
    let fresh_primary = merkle_lamport_vlad_key();
    let fresh_primary_public = public_bytes(&fresh_primary);
    let ops = vec![data_op(PRIMARY_PATH, &fresh_primary_public)];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the fresh primary op applies: {why}"));
    }
    let bindings = genesis.genesis_entry.locks().to_vec();
    let seqno = next_seqno(&genesis.log);
    let (prev, lipmaa) = links_of(&genesis.log, seqno);
    let builder = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![genesis.primary_key.clone(), fresh_primary],
    )
    .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: vec![Some(fresh_primary_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: public_bytes(&genesis.primary_key),
        entry_proof: None,
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad(&genesis.vlad)
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&committed, &proposed, &builder, &inputs)
        .expect("the primary entry builds")
}

#[test]
fn the_primary_tier_appends_and_the_pass_reports_the_counts() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let entry = primary_rotation_entry(&genesis);
    log.try_append(&entry)
        .unwrap_or_else(|why| panic!("the primary tier's entry appends: {why}"));
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32), (1, 1)]),
        "the genesis run reports count zero and the primary run count one",
    );
}

#[test]
fn the_recovery_tier_appends_and_rotates_both_keys() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let committed = committed_state(&genesis.genesis_entry);
    let recovery_public = published_bytes(&committed, RECOVERY_PATH);
    // the fresh standing keys the entry publishes through the
    // key-publication binding
    let fresh_primary = merkle_lamport_vlad_key();
    let fresh_recovery = merkle_lamport_vlad_key();
    let fresh_primary_public = public_bytes(&fresh_primary);
    let fresh_recovery_public = public_bytes(&fresh_recovery);
    let ops = vec![
        data_op(PRIMARY_PATH, &fresh_primary_public),
        data_op(RECOVERY_PATH, &fresh_recovery_public),
    ];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the rotation op applies: {why}"));
    }
    let bindings = genesis.genesis_entry.locks().to_vec();
    let governing = bindings.clone();
    let seqno = next_seqno(&genesis.log);
    let (prev, lipmaa) = links_of(&genesis.log, seqno);

    // the first pass runs the whole prover order over a throwaway
    // authorization signer, whose sign call the recorder files with the
    // challenge the authorization run squeezed
    let throwaway = merkle_lamport_vlad_key();
    let throwaway_public = public_bytes(&throwaway);
    let recorder = ChallengeRecorder::new(
        PlogProvider::new(
            Purpose::EventAuthorization,
            vec![throwaway, fresh_primary.clone(), fresh_recovery.clone()],
        )
        .persist_with(|_successor: &Multikey| {}),
    );
    let inputs = BuildInputs {
        bindings: bindings.clone(),
        governing: governing.clone(),
        op_signers: vec![
            Some(fresh_primary_public.clone()),
            Some(fresh_recovery_public.clone()),
        ],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: throwaway_public.clone(),
        entry_proof: None,
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad(&genesis.vlad)
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&committed, &proposed, &recorder, &inputs)
        .expect("the first pass builds");
    let challenge = {
        let map = recorder.challenges.lock().expect("the challenge map locks");
        assert_eq!(map.len(), 1, "the first pass serves one sign call: {map:?}");
        map.get(&throwaway_public)
            .cloned()
            .expect("the throwaway handle keys the challenge")
    };

    // the guardians sign the threshold shares over the challenge and
    // the combine joins the set into the leaf-one recovery signature
    let combined =
        common::guardian_combined_shares(&genesis.recovery_shares, 2, &recovery_public, &challenge);

    // the second pass stages the combined bytes as the entry proof,
    // whose possession runs sign byte-identical proofs over the fresh
    // keys' unspent states
    let pass_two_provider = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![fresh_primary, fresh_recovery],
    )
    .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        bindings,
        governing,
        op_signers: vec![Some(fresh_primary_public), Some(fresh_recovery_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: throwaway_public,
        entry_proof: Some(Vec::from(&combined)),
        genesis: false,
    };
    let entry = EntryBuilder::new()
        .with_vlad(&genesis.vlad)
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&committed, &proposed, &pass_two_provider, &inputs)
        .expect("the second pass builds");
    log.try_append(&entry)
        .unwrap_or_else(|why| panic!("the recovery entry appends: {why}"));
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32), (1, 0)]),
        "the recovery run reports count zero",
    );
}

#[test]
fn the_vlad_message_carries_no_prover() {
    let genesis = ceremony();
    let container = Multiproof::try_from(genesis.vlad.message())
        .expect("the VLAD message decodes as a container");
    assert!(
        container.prover_transcript().is_none(),
        "the published container carries no prover transcript",
    );
    // the published container is the canonical build over its own slot,
    // whose value index one the resolve of the genesis branch reads
    let slot = match container.public_values().get(1) {
        Some(PublicValue::Bytes(bytes)) => bytes.clone(),
        other => panic!("the ephemeral slot reads as bytes: {other:?}"),
    };
    let rebuilt = genesis_lock(&slot).expect("the canonical container rebuilds");
    assert_eq!(
        container, rebuilt,
        "the published container is the canonical build over its slot",
    );
}

#[test]
fn a_genesis_vlad_over_a_prover_carrying_container_rejects() {
    // the twin carries the prover transcript the published log can
    // never carry, so the resolve rejects the container ahead of the
    // slot read and the VLAD signature
    let identity = merkle_lamport_vlad_key();
    let twin = genesis_prover_twin(&public_bytes(&identity));
    let log = tampered_log(&twin, &identity, &identity, vec![identity.clone()]);
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::GenesisLockCarriesProver))
        ),
        "the prover-carrying container rejects at its transcript gate: {rejection:?}",
    );
}

#[test]
fn a_vlad_signed_by_another_key_rejects() {
    // the container is canonical over the identity key, but the VLAD's
    // combined signature rides another key, so the slot key does not
    // verify the commitment
    let identity = merkle_lamport_vlad_key();
    let other = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let log = tampered_log(
        &container,
        &other,
        &identity,
        vec![identity.clone(), other.clone()],
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(
                ProposalError::VladSignatureInvalid { .. }
            ))
        ),
        "the VLAD the other key signed rejects at its commitment gate: {rejection:?}",
    );
}

#[test]
fn a_non_canonical_container_rejects() {
    // the flipped byte keeps the container decodable and its slot
    // intact, but the rebuild over the slot differs, so the resolve
    // rejects the form ahead of the VLAD signature
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let mutated = flip_sign_message_byte(&container);
    let log = tampered_log(&mutated, &identity, &identity, vec![identity.clone()]);
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::GenesisLockNotCanonical))
        ),
        "the mutated container rejects at its canonicality gate: {rejection:?}",
    );
}

#[test]
fn a_version_seven_entry_rejects() {
    // the entry wire version rode seven before the verified-only VLAD
    // break, so a genesis entry patched to the retired version decodes
    // not
    let genesis = ceremony();
    let wire = genesis.genesis_entry.encode_canonical();
    let mut patched = wire;
    let encoded = 7_u64.encode_into();
    patched[2] = encoded[0];
    let rejection = Entry::try_from(patched.as_slice());
    assert!(
        matches!(
            rejection,
            Err(PlogError::Entry(EntryError::InvalidVersion(7)))
        ),
        "the version-seven wire rejects at its decode: {rejection:?}",
    );
}

#[test]
fn a_foreign_slot_codec_rejects() {
    // the slot pins one decode-only foreign-codec key, so the slot
    // decodes and the genesis gate refuses the codec ahead of the
    // rebuild and the VLAD signature
    let foreign = MultikeyBuilder::new(Codec::Ed25519Pub)
        .with_key_bytes(&[0u8; 32])
        .try_build()
        .expect("the foreign slot key builds");
    let container = genesis_lock(&Vec::from(&foreign)).expect("the foreign-slot container builds");
    let commit = merkle_lamport_vlad_key();
    let log = tampered_log(&container, &commit, &commit, vec![commit.clone()]);
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(
                ProposalError::GenesisEphemeralKeyUnsupported
            ))
        ),
        "the foreign slot codec rejects at its key gate: {rejection:?}",
    );
}

#[test]
fn a_genesis_root_binding_off_the_standing_lock_rejects() {
    // the container and the VLAD signature ride their canonical forms,
    // so the resolve passes, and the root binding the entry stages
    // carries the event-authorization purpose and a grant while it is
    // not the standing entry-authorization lock, whose content address
    // a genesis root alone carries: the binding rule rejects the root
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let twin = genesis_prover_twin(&public_bytes(&identity));
    let root = LockBinding::new(Key::default(), twin).expect("the twin root binds");
    let log = tampered_log_with_bindings(
        &container,
        &identity,
        &identity,
        vec![identity.clone()],
        vec![root],
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(
                ProposalError::RootNotEntryAuthorizationLock
            ))
        ),
        "the root off the standing lock rejects at the binding rule: {rejection:?}",
    );
}

#[test]
fn a_genesis_without_a_root_binding_rejects() {
    // the entry stages no binding at the root, while the container and
    // the VLAD signature stay in their canonical forms, so the resolve
    // passes and the binding list rule rejects the list whose root
    // binding is missing
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let log = tampered_log_with_bindings(
        &container,
        &identity,
        &identity,
        vec![identity.clone()],
        Vec::new(),
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::MissingRootBinding))
        ),
        "the rootless binding list rejects at the binding rule: {rejection:?}",
    );
}

#[test]
fn a_genesis_root_binding_without_a_grant_rejects() {
    // the root binding carries the event-authorization purpose, but the
    // verifier transcript carries no signature, threshold, or possession
    // check, so the grant rule of the binding list rejects the root
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let plain = custom_verifier(
        Purpose::EventAuthorization,
        vec![bytes_value(b"one"), bytes_value(b"two")],
        vec![push(1), push(2), push(1), LockInstruction::CheckEqVerify],
    );
    let root = LockBinding::new(Key::default(), plain).expect("the plain root binds");
    let log = tampered_log_with_bindings(
        &container,
        &identity,
        &identity,
        vec![identity.clone()],
        vec![root],
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::RootBindingNotGrant))
        ),
        "the root without a grant rejects at the grant rule: {rejection:?}",
    );
}

#[test]
fn the_genesis_entry_appends_to_an_empty_log() {
    // the empty log carries no governing list, and the gate of the
    // append reads the binding list the genesis entry stages as the
    // governing list of its own checks, so the standing grant at the
    // root serves the collections of the entry and the append commits
    let genesis = ceremony();
    let mut log = LogBuilder::new()
        .with_vlad(&genesis.vlad)
        .try_build()
        .expect("the empty log builds");
    // the empty record of the site: the canonical zero-count export,
    // which the append imports as the seed of the entry's runs
    log.consumed_one_time = OneTimePairs::new().export();
    log.try_append(&genesis.genesis_entry)
        .unwrap_or_else(|why| panic!("the genesis entry appends to the empty log: {why}"));
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32)]),
        "the genesis run reports count zero",
    );
}
