// SPDX-License-Identifier: Apache-2.0

//! Custom crypto provider suites for the `ProviderFactory`
//!
//! The suites run the standing log flow over [`FixtureProviders`], the
//! factory of the delegating test provider, instead of the default
//! provider factory: a log whose entries build over [`FixtureProvider`],
//! verify over its factory, and append through [`Log::try_append_with`].
//! Three tamper modes reject with the structured errors of the log:
//!
//! - a build whose sign flips one byte of the entry signature, whose
//!   append the replay rejects with its verify failure
//! - a VLAD whose message carries a non-canonical genesis container,
//!   whose log build rejects with `GenesisLockNotCanonical`
//! - a VLAD whose slot pins another suite key than the signer, whose
//!   log build rejects with `VladSignatureInvalid`
//!
//! The genesis entry publishes both standing keys through the standing
//! key-publication binding at `/keys`, whose run proves the possession
//! of the published keys, and its entry-authorization proof rides the
//! prover twin of the canonical genesis lock, whose leaf one the
//! ephemeral key signs. The provider factory serves the whole replay:
//! the genesis rejections of the last two modes fire ahead of any
//! provider call, in the multi-key verification of the VLAD commitment
//! the genesis resolve runs, and the append rejections ride the
//! provider checks the factory answers.

mod common;

use common::fixture_provider::{
    FixtureProvider, FixtureProviders, PINS_PRIMARY_SEED, PINS_RECOVERY_SEED,
};
use common::{
    PRIMARY_PATH, RECOVERY_PATH, data_op, flip_sign_message_byte, genesis_prover_twin, links_of,
    merkle_lamport_vlad_key, ml_dsa_key_of, next_seqno, public_bytes, value_op,
};
use multi_key::Multikey;
use multi_vlad::{Builder as VladBuilder, Vlad};
use provenance_log::Entry;
use provenance_log::entry::{BuildInputs, Builder as EntryBuilder};
use provenance_log::error::{Error as PlogError, LogError, ProposalError};
use provenance_log::lock::LockBinding;
use provenance_log::log::Builder as LogBuilder;
use provenance_log::op::Op;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::Multiproof;
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::value::Value;
use provenance_log::{Key, Log, wire};
use std::collections::BTreeMap;

/// the standing key ring of the suites: the primary and recovery keys
/// of the pinned seeds
#[must_use]
fn standing_ring() -> Vec<Multikey> {
    Vec::from([
        ml_dsa_key_of(PINS_PRIMARY_SEED),
        ml_dsa_key_of(PINS_RECOVERY_SEED),
    ])
}

/// the standing binding pair of the fixture: the standing
/// entry-authorization lock at the root, and the standing
/// key-publication lock at `/keys`
///
/// # Panics
///
/// Panics when a well formed binding rejects: the suite treats the
/// binding pair as sound.
#[must_use]
fn standing_bindings() -> Vec<LockBinding> {
    LockBinding::canonical(vec![
        LockBinding::new(Key::default(), (*ENTRY_AUTHORIZATION_LOCK).clone())
            .expect("the root binds"),
        LockBinding::new(
            Key::try_from("/keys/").expect("the keys path parses"),
            (*KEY_PUBLICATION_LOCK).clone(),
        )
        .expect("the keys binding binds"),
    ])
    .expect("the binding pair canonicalizes")
}

/// the genesis state and entry of one fixture log over one container
/// form
///
/// The identity key rides the commit of the VLAD over the container
/// the caller carries, and its leaf one signs the genesis proof the
/// prover twin of the signer key runs, so the entry rides the standing
/// bindings and publishes both standing keys of the pinned seeds.
///
/// # Panics
///
/// Panics when a fixture the suite treats as well formed rejects.
fn genesis_attempt(
    ring: &[Multikey],
    ephemeral: &Multikey,
    container: &Multiproof,
) -> Result<Log, PlogError> {
    let ephemeral_public = public_bytes(ephemeral);
    let (minted, leaf_one) = VladBuilder::default()
        .with_signing_key(ephemeral)
        .with_message(&wire::vlad_message_bytes(container))
        .try_build_advance()
        .expect("the fixture VLAD builds");
    let vlad = minted.vlad;
    let primary_public = public_bytes(&ring[0]);
    let recovery_public = public_bytes(&ring[1]);
    let ops = vec![
        data_op(PRIMARY_PATH, &primary_public),
        data_op(RECOVERY_PATH, &recovery_public),
    ];
    let bindings = standing_bindings();
    let mut proposed = Kvp::new();
    for op in &ops {
        proposed
            .apply_op(op)
            .expect("the fixture genesis op applies");
    }
    let build_provider = FixtureProvider::new({
        let mut ring = ring.to_vec();
        ring.push(leaf_one);
        ring
    });
    let input = BuildInputs {
        vlad_commit: Some(Vec::from(&minted.commit)),
        bindings,
        governing: Vec::new(),
        op_signers: vec![Some(primary_public), Some(recovery_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: genesis_prover_twin(&ephemeral_public),
        authorization_signer: ephemeral_public,
        entry_proof: None,
        genesis: true,
    };
    let genesis_entry = EntryBuilder::new()
        .with_vlad(&vlad)
        .with_seqno(&provenance_log::types::SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &build_provider, &input)
        .expect("the fixture genesis entry builds");
    drop(build_provider);
    LogBuilder::new()
        .with_vlad(&vlad)
        .append_entry(&genesis_entry)
        .try_build()
}

/// builds the clean fixture site: the canonical container, the
/// assembled log the factory verifies, and the state the genesis ops
/// leave
///
/// # Panics
///
/// Panics when a fixture the suite treats as well formed rejects.
#[must_use]
fn genesis_site() -> (FixtureProviders, Vlad, Log, Kvp, Vec<LockBinding>) {
    let ring = standing_ring();
    let factory = FixtureProviders::new(ring.clone());
    let ephemeral = merkle_lamport_vlad_key();
    let container = provenance_log::transcripts::genesis_lock(&public_bytes(&ephemeral))
        .expect("the canonical genesis lock builds");
    let log = genesis_attempt(&ring, &ephemeral, &container).expect("the fixture log builds");
    let mut committed = Kvp::new();
    for op in log.entries[&log.foot].ops() {
        committed.apply_op(op).expect("the genesis op replays");
    }
    // the VLAD the log carries, the identifier every appended entry
    // rides
    let vlad = log.vlad.clone();
    (factory, vlad, log, committed, standing_bindings())
}

/// builds one appended entry over the caller's provider, one plain
/// value op authorized by the standing entry-authorization lock
///
/// # Panics
///
/// Panics when an op application or the build rejects.
#[allow(clippy::too_many_arguments)]
fn appended_entry(
    log: &Log,
    vlad: &Vlad,
    committed: &Kvp,
    bindings: &[LockBinding],
    primary_public: &[u8],
    provider: &FixtureProvider,
    ops: &[Op],
) -> Entry {
    let seqno = next_seqno(log);
    let (prev, lipmaa) = links_of(log, seqno);
    let mut proposed = committed.clone();
    for op in ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the fixture op applies: {why}"));
    }
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.to_vec(),
        governing: bindings.to_vec(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: primary_public.to_vec(),
        entry_proof: None,
        genesis: false,
    };
    let slot = common::rule_vlad_cid(vlad);
    EntryBuilder::new()
        .with_vlad_cid(&slot)
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(ops)
        .try_build(committed, &proposed, provider, &inputs)
        .expect("the appended entry builds")
}

/// walks one log and assigns its opening one-time record, like the
/// site construction does over the factory
///
/// # Panics
///
/// Panics when a clean fixture log fails the walk.
fn seed_log(log: &mut Log, factory: &FixtureProviders) {
    let mut consumed = OneTimePairs::new();
    for record in log.verify_with(factory) {
        let report = record.expect("the clean fixture log verifies");
        consumed.merge(&report.consumed);
    }
    log.consumed_one_time = consumed.export().expect("the consumed record exports");
}

/// the first rejection of one verify walk over the fixture factory
fn first_error(log: &Log, factory: &FixtureProviders) -> Option<PlogError> {
    log.verify_with(factory).find_map(Result::err)
}

/// asserts one verify failure of the replay, the structured error the
/// run of the locked entry stops with
///
/// # Panics
///
/// Panics when the rejection is absent, or names another error family.
fn expect_verify_reject(step: &str, rejection: Option<PlogError>) {
    let Some(why) = rejection else {
        panic!("the {step} rejects, but the walk or the append reports ok");
    };
    assert!(
        matches!(why, PlogError::Log(LogError::VerifyFailed { .. })),
        "the {step} names the verify failure of the replay: {why:?}"
    );
}

/// a failed verify records no leaf of the run
///
/// Two entries whose stateful checks speak for the same leaf state of
/// the standing ride one replay: the first check verifies and consumes
/// the leaf, and the second re-signs the leaf with a tampered wire.
/// The check of the tampered sibling verifies first, and its verify
/// failure ends the run without a success, so the failed verify leaves
/// no consumption behind: the record of the run carries only the
/// leaves a verified signature consumed.
#[test]
fn a_failed_verify_records_no_leaf_of_the_run() {
    let (factory, vlad, log, committed, bindings) = genesis_site();
    let primary_public = public_bytes(&standing_ring()[0]);
    let ops = vec![value_op("/notes/hello", Value::Str(String::from("hello")))];
    // the sound sibling: its entry-authorization check consumes the
    // leaf state the standing ring holds, inside the run itself
    let sound = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &primary_public,
        &FixtureProvider::new(standing_ring()),
        &ops,
    );
    // the staged log carries the sound sibling without the record
    // commitment, so the pair rides one replay whose seed is empty
    let foot = log.entries[&log.foot].clone();
    let staged = LogBuilder::new()
        .with_vlad(&vlad)
        .with_head(sound.address())
        .append_entry(&foot)
        .append_entry(&sound)
        .try_build()
        .expect("the staged log builds");
    // the state after the sound sibling: the committed keys plus its op
    let after_sound = committed;
    // the tampered sibling: the same ring leaf state re-signed with a
    // flipped entry signature byte
    let tampered = appended_entry(
        &staged,
        &vlad,
        &after_sound,
        &bindings,
        &primary_public,
        &FixtureProvider::tampered_sign(standing_ring()),
        &ops,
    );
    let staged = LogBuilder::new()
        .with_vlad(&vlad)
        .with_head(tampered.address())
        .append_entry(&foot)
        .append_entry(&sound)
        .append_entry(&tampered)
        .try_build()
        .expect("the staged pair builds");

    let why = first_error(&staged, &factory).expect("the tampered sibling rejects");
    let PlogError::Log(LogError::VerifyFailed { msg, seqno, .. }) = &why else {
        panic!("the tampered sibling names the verify failure of the replay: {why:?}");
    };
    assert_eq!(
        msg.as_str(),
        "the entry-authorization run ended without a success",
        "the failed verify of the shared leaf ends the run: {why:?}",
    );
    assert_eq!(
        *seqno,
        Some(tampered.seqno().as_u64()),
        "the rejection names the tampered sibling",
    );
}

/// the fork competition and the replace call ride the caller's
/// factory: the candidate runs the factory's provider answers
#[test]
fn the_fork_paths_ride_the_fixture_factory() {
    let (factory, vlad, mut log, committed, bindings) = genesis_site();
    let primary_public = public_bytes(&standing_ring()[0]);
    let ops = vec![value_op("/notes/hello", Value::Str(String::from("hello")))];
    let clean = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &primary_public,
        &FixtureProvider::new(standing_ring()),
        &ops,
    );
    let tampered = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &primary_public,
        &FixtureProvider::tampered_sign(standing_ring()),
        &ops,
    );
    seed_log(&mut log, &factory);
    // the tampered competition rejects over the factory: the
    // candidate's runs ride the factory's provider, whose check the
    // tampered entry signature fails
    let rejected = log.resolve_fork_with(std::slice::from_ref(&tampered), &factory);
    assert!(
        matches!(
            &rejected,
            Err(PlogError::Log(LogError::ForkUnresolvable { .. }))
        ),
        "the tampered candidate rejects over the factory: {rejected:?}",
    );
    // the clean competition names the sole candidate over the factory
    let winner = log.resolve_fork_with(std::slice::from_ref(&clean), &factory);
    assert_eq!(
        winner.expect("the clean candidate resolves over the factory"),
        0,
    );
    // the clean candidate appends over the factory, and the replace
    // call over the factory rejects the tampered competitor
    log.try_append_with(&clean, &factory)
        .expect("the clean candidate rides the factory");
    let head = log.head.clone();
    let entries_before = log.entries.len();
    let replaced = log.try_replace_with(&tampered, &factory);
    assert!(
        matches!(&replaced, Ok(false)),
        "the tampered competitor loses: {replaced:?}"
    );
    assert_eq!(log.head, head, "the head of the log stays");
    assert_eq!(
        log.entries.len(),
        entries_before,
        "the entries of the log stay",
    );
}

#[test]
fn builds_verifies_and_appends_over_the_fixture() {
    let (factory, vlad, mut log, committed, bindings) = genesis_site();
    let primary_public = public_bytes(&standing_ring()[0]);
    assert!(
        first_error(&log, &factory).is_none(),
        "the genesis entry verifies over the fixture factory"
    );
    let ops = vec![value_op("/notes/hello", Value::Str(String::from("hello")))];
    let entry = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &primary_public,
        &FixtureProvider::new(standing_ring()),
        &ops,
    );
    seed_log(&mut log, &factory);
    log.try_append_with(&entry, &factory)
        .expect("the appended entry rides the fixture factory");
    assert!(
        first_error(&log, &factory).is_none(),
        "the two-entry log verifies over the fixture factory"
    );
}

#[test]
fn rejects_a_flipped_signature_byte() {
    let (factory, vlad, mut log, committed, bindings) = genesis_site();
    let primary_public = public_bytes(&standing_ring()[0]);
    let ops = vec![value_op("/notes/hello", Value::Str(String::from("hello")))];
    let entry = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &primary_public,
        &FixtureProvider::tampered_sign(standing_ring()),
        &ops,
    );
    seed_log(&mut log, &factory);
    let rejection = log.try_append_with(&entry, &factory).err();
    expect_verify_reject("the flipped signature byte", rejection);
}

#[test]
fn rejects_a_mutated_genesis_container() {
    let ring = standing_ring();
    let factory = FixtureProviders::new(ring.clone());
    let ephemeral = merkle_lamport_vlad_key();
    let container = provenance_log::transcripts::genesis_lock(&public_bytes(&ephemeral))
        .expect("the canonical genesis lock builds");
    let log = genesis_attempt(&ring, &ephemeral, &flip_sign_message_byte(&container))
        .expect("the build accepts a wire-valid container");
    let rejected = first_error(&log, &factory);
    assert!(
        matches!(
            rejected,
            Some(PlogError::Proposal(ProposalError::GenesisLockNotCanonical))
        ),
        "the mutated container rejects with its canonicality gate: {rejected:?}",
    );
}

#[test]
fn rejects_a_foreign_slot_key() {
    let ring = standing_ring();
    let factory = FixtureProviders::new(ring.clone());
    // the identity key rides the commitment, but the container's slot
    // pins another depth-one suite key, so the commitment does not
    // verify under the slot key the lock names
    let ephemeral = merkle_lamport_vlad_key();
    let foreign = merkle_lamport_vlad_key();
    let container = provenance_log::transcripts::genesis_lock(&public_bytes(&foreign))
        .expect("the foreign slot container builds");
    let log = genesis_attempt(&ring, &ephemeral, &container)
        .expect("the build accepts the foreign slot container");
    let rejected = first_error(&log, &factory);
    assert!(
        matches!(
            rejected,
            Some(PlogError::Proposal(
                ProposalError::VladSignatureInvalid { .. }
            ))
        ),
        "the foreign slot key rejects with the commitment gate: {rejected:?}",
    );
}
