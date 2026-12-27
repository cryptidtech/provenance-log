// SPDX-License-Identifier: Apache-2.0

//! Integration tests pinning the fork equivocation edges of the log
//!
//! The pins stand the RED behavior the fork rule of the plan fixes: a
//! full tie of distinct candidates at one sequence number drops every
//! candidate on either call order instead of keeping the first, a
//! tied competing entry rejects the replace call, and the contested
//! position accepts the recovery resubmission the rule lets through.
//!
//! The fixtures ride the recovery site: its standing set is a
//! depth-one primary and a depth-one recovery key whose share set the
//! guardians hold. The tied candidates are primary-authorized entries
//! over one shared primary state, each publishing its own fresh
//! primary key, so both entries consume the same one-time leaf and
//! every rung of the ladder ties, while the entries stay distinct.
//! The recovery resubmission of the contested position rides the
//! recovery tier the primary entries never touch, so the leaf the
//! combined share signature consumes stays free.

#[path = "common/mod.rs"]
mod common;

use common::{
    RecoverySite, Rotation, Signer, THRESHOLD, build_entry, data_op, links_of,
    merkle_lamport_vlad_key, next_seqno, recovery_authorized_entry, rotation_ops,
};
use multi_cid::Cid;
use multi_key::Multikey;
use provenance_log::entry::BuildInputs;
use provenance_log::ladder::{Candidate, select_winner};
use provenance_log::pairs::OneTimePairs;
use provenance_log::provider::registry::SchemeClass;
use provenance_log::types::{CheckCount, SeqNo};
use std::collections::BTreeMap;

/// builds one primary-authorized candidate at one open position
///
/// The candidate rides the standing canonical lock, whose primary
/// check the signer ring's first key speaks for, publishes the fresh
/// primary key the caller passes, and carries the data op whose payload
/// the caller passes, so two candidates over one payload pair stay
/// distinct entries while every signature consumes the same leaf state
/// the ring holds.
///
/// # Panics
///
/// Panics when a well formed fixture step rejects: the suite treats
/// the build as sound.
#[must_use]
fn primary_candidate(
    site: &RecoverySite,
    seqno: SeqNo,
    prev: &Cid,
    lipmaa: &Cid,
    payload: &[u8],
    fresh: Multikey,
    signer: &mut Signer,
) -> provenance_log::Entry {
    let (mut ops, op_signers, _) = rotation_ops(&Rotation::PrimaryOnly { primary: fresh });
    ops.push(data_op("/fork/pair", payload));
    let bindings = site.standing_pair();
    let inputs = BuildInputs {
        authorization_lock: site.canonical_root.lock().clone(),
        authorization_signer: site.primary_public.clone(),
        bindings: bindings.clone(),
        governing: bindings,
        op_signers,
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        prev,
        lipmaa,
        &ops,
        &inputs,
        signer,
    )
    .0
}

/// the primary incumbent and the tied twin of one contested position
///
/// The incumbent appends first, and the twin rebuilds over the same
/// signer state and the same previous and lipmaa links the incumbent
/// started from, so both entries carry the signature of the same
/// consumed leaf and every rung of the ladder ties.
struct TiedPosition {
    /// the site whose log carries the incumbent
    site: RecoverySite,
    /// the tied twin the log does not carry
    twin: provenance_log::Entry,
}

/// stands one site whose first appended entry a twin ties
///
/// # Panics
///
/// Panics when a well formed fixture step rejects: the suite treats
/// the site construction and the incumbent append as sound.
#[must_use]
fn tied_position() -> TiedPosition {
    let mut site = RecoverySite::new(THRESHOLD, 5);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);

    let fresh_incumbent_key = merkle_lamport_vlad_key();
    let mut incumbent_signer = Signer::with_keys(Vec::from([
        site.signer.key_of(0).clone(),
        fresh_incumbent_key.clone(),
    ]));
    let incumbent = primary_candidate(
        &site,
        seqno,
        &prev,
        &lipmaa,
        b"incumbent",
        fresh_incumbent_key,
        &mut incumbent_signer,
    );
    site.log
        .try_append(&incumbent)
        .expect("the incumbent entry appends");

    let fresh_twin_key = merkle_lamport_vlad_key();
    let mut twin_signer = Signer::with_keys(Vec::from([
        site.signer.key_of(0).clone(),
        fresh_twin_key.clone(),
    ]));
    let twin = primary_candidate(
        &site,
        seqno,
        &prev,
        &lipmaa,
        b"twin",
        fresh_twin_key,
        &mut twin_signer,
    );
    TiedPosition { site, twin }
}

#[test]
fn the_ladder_drops_a_full_tie_in_both_call_orders() {
    let record = OneTimePairs::new();
    // two candidates whose every rung matches: the tie of distinct
    // entries drops on either call order
    let first = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0x11_u8, 0x42, 0x08]),
        state_position: None,
    };
    let second = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0x11_u8, 0x42, 0x08]),
        state_position: None,
    };
    let dropped = select_winner(&[first.clone(), second.clone()], &record);
    assert!(
        dropped.is_err(),
        "the full tie of distinct candidates drops: {dropped:?}",
    );
    let dropped = select_winner(&[second, first], &record);
    assert!(
        dropped.is_err(),
        "the reversal of the full tie drops too: {dropped:?}",
    );
}

#[test]
fn the_fork_of_two_tied_candidates_drops_both_in_both_call_orders() {
    let site = RecoverySite::new(THRESHOLD, 5);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    // each candidate publishes its own fresh primary key and signs the
    // entry proof over the same state the site signer holds, so both
    // candidates tie on every rung and stay distinct entries
    let fresh_first = merkle_lamport_vlad_key();
    let mut one = Signer::with_keys(Vec::from([
        site.signer.key_of(0).clone(),
        fresh_first.clone(),
    ]));
    let first = primary_candidate(
        &site,
        seqno,
        &prev,
        &lipmaa,
        b"first",
        fresh_first,
        &mut one,
    );
    let fresh_second = merkle_lamport_vlad_key();
    let mut two = Signer::with_keys(Vec::from([
        site.signer.key_of(0).clone(),
        fresh_second.clone(),
    ]));
    let second = primary_candidate(
        &site,
        seqno,
        &prev,
        &lipmaa,
        b"second",
        fresh_second,
        &mut two,
    );
    let rejected = site.log.resolve_fork(&[first.clone(), second.clone()]);
    assert!(
        rejected.is_err(),
        "the full tie of distinct candidates drops both: {rejected:?}",
    );
    let rejected = site.log.resolve_fork(&[second, first]);
    assert!(
        rejected.is_err(),
        "the reversal drops both candidates as well: {rejected:?}",
    );
}

#[test]
fn a_tied_competitor_rejects_the_replace_call() {
    let TiedPosition { mut site, twin } = tied_position();
    let entries_before = site.log.entries.len();
    let replaced = site.log.try_replace(&twin);
    assert!(
        replaced.is_err(),
        "the tied competitor rejects the replace call: {replaced:?}",
    );
    assert_eq!(
        site.log.entries.len(),
        entries_before,
        "the rejecting call leaves the entry set unchanged",
    );
}

#[test]
fn a_recovery_entry_appends_at_the_contested_position() {
    let TiedPosition { site, twin } = tied_position();
    // the contested log: the map carries the incumbent and the twin at
    // one sequence number
    let mut contested = site.log.clone();
    contested.entries.insert(twin.address().clone(), twin);
    // the recovery resubmission at the contested position: its
    // previous link names the genesis entry before the position, and
    // the entry rotates both standing keys fresh
    let seqno = next_seqno(&site.log);
    let (_, lipmaa) = links_of(&site.log, seqno);
    let recovery_entry = recovery_authorized_entry(
        &site,
        seqno,
        &contested.foot,
        &lipmaa,
        &Rotation::Both {
            primary: merkle_lamport_vlad_key(),
            recovery: merkle_lamport_vlad_key(),
        },
    );
    let appended = contested.try_append(&recovery_entry);
    assert!(
        appended.is_ok(),
        "the recovery resubmission appends at the contest: {appended:?}",
    );
}
