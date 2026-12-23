// SPDX-License-Identifier: Apache-2.0

//! Custom crypto provider suites for the `ProviderFactory`
//!
//! The suites run the standing log flow over [`FixtureProviders`], the
//! factory of the pinned test provider, instead of the default provider
//! factory: a log whose entries build over [`FixtureProvider`], verify
//! over its factory, and append through [`Log::try_append_with`]. Four
//! tamper vectors reject with the structured errors of the replay:
//!
//! - a build whose sign flips one byte of the pinned entry signature
//! - a lock whose expected hash bytes flip, so the equality check aborts
//! - a lock that carries a foreign key, so the signature check fails
//! - an appended entry whose content differs, so the run squeezes a
//!   message outside the pinned ones and the pinned signature over it
//!   fails the signature check
//!
//! The genesis entry publishes the pinned primary key through the
//! standing key-publication binding at `/keys`, whose run proves the
//! possession of the published key, so the pinned possession pair rides
//! the same log the signature pairs ride.
//!
//! The pinned golden pairs bind the standard and `fips` squeezes, whose
//! message bytes a `pqc` build derives differently, so the pin-replayed
//! tests run only outside the `pqc` build.
//!
//! The rejections name the verify failure of the locked run, the same
//! structured errors the default provider produces.

mod common;

use common::fixture_provider::{FixtureProvider, FixtureProviders, PINS_PRIMARY_SEED, Pins};
use common::{
    PRIMARY_PATH, bytes_value, custom_lock, data_op, ml_dsa_key_of, public_bytes, push, reference,
};
#[cfg(not(feature = "pqc"))]
use common::{links_of, next_seqno, value_op};
use multi_vlad::{Builder as VladBuilder, Vlad};
#[cfg(not(feature = "pqc"))]
use provenance_log::Entry;
use provenance_log::engine::LockInstruction;
use provenance_log::entry::{BuildInputs, Builder as EntryBuilder};
use provenance_log::error::{Error as PlogError, LogError};
use provenance_log::lock::LockBinding;
use provenance_log::log::Builder as LogBuilder;
#[cfg(not(feature = "pqc"))]
use provenance_log::op::Op;
use provenance_log::pairs::Kvp;
#[cfg(not(feature = "pqc"))]
use provenance_log::pairs::OneTimePairs;
use provenance_log::proof::{Multiproof, Purpose};
#[cfg(not(feature = "pqc"))]
use provenance_log::value::Value;
use provenance_log::{Key, Log, wire};
use std::collections::BTreeMap;

/// the root lock of the fixture log: the standing entry-authorization
/// shape with one hash question and one equality check before the
/// signature check
fn root_lock(pins: &Pins, expected: &[u8], public: &[u8]) -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            reference("/entry"),
            bytes_value(b"entry"),
            bytes_value(b"sign-message"),
            bytes_value(&pins.question),
            bytes_value(&pins.codec),
            bytes_value(expected),
            bytes_value(public),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(5),
            push(6),
            LockInstruction::Hash,
            push(7),
            LockInstruction::CheckEqVerify,
            push(8),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(5),
            push(6),
            LockInstruction::Hash,
            LockInstruction::Pop,
            push(9),
            LockInstruction::Sign,
        ],
    )
}

/// builds the genesis site over one root lock: the VLAD over the lock's
/// message, the genesis entry that publishes the pinned primary key with
/// its possession proof through the standing key-publication binding at
/// `/keys`, and the assembled log
///
/// # Panics
///
/// Panics when a fixture the suite treats as well formed rejects.
fn genesis_site(lock: &Multiproof, pins: &Pins) -> (Vlad, Log, Kvp, Vec<LockBinding>) {
    let primary = ml_dsa_key_of(PINS_PRIMARY_SEED);
    assert_eq!(
        public_bytes(&primary),
        pins.primary_public,
        "the pinned primary key mints from the pinned seed"
    );
    // the `pqc` build's VLAD gate admits only the one-time merkle rows,
    // whose sign the builder advances, so the fixture rides the pinned
    // primary key everywhere else and mints the ceremony row over `pqc`
    #[cfg(not(feature = "pqc"))]
    let vlad: Vlad = VladBuilder::default()
        .with_signing_key(&primary)
        .with_message(&wire::vlad_message_bytes(lock))
        .try_build()
        .expect("the fixture VLAD builds");
    #[cfg(feature = "pqc")]
    let (vlad, _advanced) = VladBuilder::default()
        .with_signing_key(&common::merkle_lamport_vlad_key())
        .with_message(&wire::vlad_message_bytes(lock))
        .try_build_advance()
        .expect("the fixture VLAD builds");
    let ops = vec![data_op(PRIMARY_PATH, &pins.primary_public)];
    let bindings = LockBinding::canonical(vec![
        LockBinding::new(Key::default(), lock.clone()).expect("the root binds"),
        LockBinding::new(
            Key::try_from("/keys/").expect("the keys path parses"),
            (*provenance_log::transcripts::KEY_PUBLICATION_LOCK).clone(),
        )
        .expect("the keys binding binds"),
    ])
    .expect("the binding pair canonicalizes");
    let mut proposed = Kvp::new();
    for op in &ops {
        proposed
            .apply_op(op)
            .expect("the fixture genesis op applies");
    }
    let input = BuildInputs {
        bindings: bindings.clone(),
        governing: Vec::new(),
        op_signers: vec![Some(pins.primary_public.clone())],
        change_signers: BTreeMap::new(),
        authorization_lock: lock.clone(),
        authorization_signer: pins.primary_public.clone(),
        entry_proof: None,
        genesis: true,
    };
    let genesis_entry = EntryBuilder::new()
        .with_vlad(&vlad)
        .with_seqno(&provenance_log::types::SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &FixtureProvider::new(), &input)
        .expect("the fixture genesis entry builds");
    let log = LogBuilder::new()
        .with_vlad(&vlad)
        .append_entry(&genesis_entry)
        .try_build()
        .expect("the fixture log builds");
    (vlad, log, proposed, bindings)
}

/// builds one appended entry over the caller's provider, one plain value
/// op authorized by the root binding
///
/// # Panics
///
/// Panics when an op application or the build rejects.
#[cfg(not(feature = "pqc"))]
#[allow(clippy::too_many_arguments)]
fn appended_entry(
    log: &Log,
    vlad: &Vlad,
    committed: &Kvp,
    bindings: &[LockBinding],
    lock: &Multiproof,
    pins: &Pins,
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
        bindings: bindings.to_vec(),
        governing: bindings.to_vec(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        authorization_lock: lock.clone(),
        authorization_signer: pins.primary_public.clone(),
        entry_proof: None,
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad(vlad)
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(ops)
        .try_build(committed, &proposed, provider, &inputs)
        .expect("the appended entry builds")
}

/// walks one log and assigns its opening one-time record, like the site
/// construction does over the factory
///
/// # Panics
///
/// Panics when a clean fixture log fails the walk.
#[cfg(not(feature = "pqc"))]
fn seed_log(log: &mut Log, factory: &FixtureProviders) {
    let mut consumed = OneTimePairs::new();
    for record in log.verify_with(factory) {
        let report = record.expect("the clean fixture log verifies");
        consumed.merge(&report.consumed);
    }
    log.consumed_one_time = consumed.export();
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

#[cfg(not(feature = "pqc"))]
#[test]
fn builds_verifies_and_appends_over_the_fixture() {
    let fixture = FixtureProviders::new();
    let pins = fixture.pins().clone();
    let lock = root_lock(&pins, &pins.digest, &pins.primary_public);
    let (vlad, mut log, committed, bindings) = genesis_site(&lock, &pins);
    assert!(
        first_error(&log, &fixture).is_none(),
        "the genesis entry verifies over the fixture factory"
    );
    let ops = vec![value_op("/notes/hello", Value::Str(String::from("hello")))];
    let entry = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &lock,
        &pins,
        &FixtureProvider::new(),
        &ops,
    );
    seed_log(&mut log, &fixture);
    log.try_append_with(&entry, &fixture)
        .expect("the appended entry rides the fixture factory");
    assert!(
        first_error(&log, &fixture).is_none(),
        "the two-entry log verifies over the fixture factory"
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn rejects_a_flipped_signature_byte() {
    let fixture = FixtureProviders::new();
    let pins = fixture.pins().clone();
    let lock = root_lock(&pins, &pins.digest, &pins.primary_public);
    let (vlad, mut log, committed, bindings) = genesis_site(&lock, &pins);
    let ops = vec![value_op("/notes/hello", Value::Str(String::from("hello")))];
    let entry = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &lock,
        &pins,
        &FixtureProvider::tampered_sign(),
        &ops,
    );
    seed_log(&mut log, &fixture);
    let rejection = log.try_append_with(&entry, &fixture).err();
    expect_verify_reject("the flipped signature byte", rejection);
}

#[test]
fn rejects_a_flipped_hash_byte() {
    let fixture = FixtureProviders::new();
    let pins = fixture.pins().clone();
    let mut flipped = pins.digest.clone();
    flipped[0] ^= 0x01;
    let lock = root_lock(&pins, &flipped, &pins.primary_public);
    let (_, log, _, _) = genesis_site(&lock, &pins);
    let rejection = first_error(&log, &fixture);
    expect_verify_reject("the flipped hash byte", rejection);
}

#[test]
fn rejects_a_foreign_key() {
    let fixture = FixtureProviders::new();
    let pins = fixture.pins().clone();
    let lock = root_lock(&pins, &pins.digest, &pins.foreign_public);
    let (_, log, _, _) = genesis_site(&lock, &pins);
    let rejection = first_error(&log, &fixture);
    expect_verify_reject("the foreign key", rejection);
}

#[cfg(not(feature = "pqc"))]
#[test]
fn rejects_the_pinned_signature_over_a_different_message() {
    // the appended entry carries ops the pinned entries do not, so its
    // entry-authorization run squeezes a message outside the pinned
    // ones, while its build answers the sign with the pinned signature:
    // the signature check binds the message, so the replay names the
    // verify failure
    let fixture = FixtureProviders::new();
    let pins = fixture.pins().clone();
    let lock = root_lock(&pins, &pins.digest, &pins.primary_public);
    let (vlad, mut log, committed, bindings) = genesis_site(&lock, &pins);
    let ops = vec![value_op(
        "/notes/hello",
        Value::Str(String::from("goodbye")),
    )];
    let entry = appended_entry(
        &log,
        &vlad,
        &committed,
        &bindings,
        &lock,
        &pins,
        &FixtureProvider::new(),
        &ops,
    );
    seed_log(&mut log, &fixture);
    let rejection = log.try_append_with(&entry, &fixture).err();
    expect_verify_reject("the pinned signature over a different message", rejection);
}
