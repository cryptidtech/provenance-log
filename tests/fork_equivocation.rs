// SPDX-License-Identifier: Apache-2.0

//! Integration tests pinning the fork equivocation edges of the log
//!
//! The pins stand the fork rule of the plan: a full tie of distinct
//! candidates at one sequence number drops every candidate on either
//! call order, a competition whose candidates consumed one one-time
//! leaf alike contests the position in `resolve_fork` and
//! `try_replace`, the contested position ends the `verify` pass at its
//! report while the frozen incumbent stands, and the recovery
//! resubmission the freeze lets through replaces the position and
//! truncates the frozen history.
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
use provenance_log::error::{Error as PlogError, LogError};
use provenance_log::ladder::{Candidate, LadderError, select_winner};
use provenance_log::pairs::OneTimePairs;
use provenance_log::provider::registry::SchemeClass;
use provenance_log::types::{CheckCount, SeqNo};
use std::collections::{BTreeMap, BTreeSet};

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

/// the new pairs one appended entry grew the log's record by, against
/// the record the log carried before the append
fn appended_leaves(before: &OneTimePairs, after: &OneTimePairs) -> Vec<(Vec<u8>, u64)> {
    let old: BTreeMap<&[u8], &BTreeSet<u64>> = before
        .iter()
        .map(|(key, positions)| (key.as_slice(), positions))
        .collect();
    let mut growth = Vec::new();
    for (key, positions) in after.iter() {
        for position in positions {
            if !old
                .get(key.as_slice())
                .is_some_and(|had| had.contains(position))
            {
                growth.push((key.clone(), *position));
            }
        }
    }
    growth
}

/// the pairs two appended lists hold alike
fn pairs_in_both(one: &[(Vec<u8>, u64)], other: &[(Vec<u8>, u64)]) -> Vec<(Vec<u8>, u64)> {
    one.iter()
        .filter(|pair| other.contains(pair))
        .cloned()
        .collect()
}

/// the primary incumbent and the tied twin of one contested position
///
/// The incumbent appends first, and the twin rebuilds over the same
/// signer state and the same previous and lipmaa links the incumbent
/// started from, so both entries carry the signature of the same
/// consumed leaf and every rung of the ladder ties. The shared leaf
/// the two consumed alike, which the contest of the position names,
/// rides the same list.
struct TiedPosition {
    /// the site whose log carries the incumbent
    site: RecoverySite,
    /// the tied twin the log does not carry
    twin: provenance_log::Entry,
    /// the one-time `(key, position)` pair the incumbent and the twin
    /// consumed alike
    shared: Vec<(Vec<u8>, u64)>,
    /// the one-time `(key, position)` pairs the frozen history
    /// consumed: the incumbent's own, and the twin's own
    frozen: Vec<(Vec<u8>, u64)>,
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

    // the leaves the two consumed alike: the record growth of each
    // append, over the genesis log alone
    let before =
        OneTimePairs::parse(&site.log.consumed_one_time).expect("the genesis record parses");
    let incumbent_probe = {
        let mut probe = site.log.clone();
        probe
            .try_append(&incumbent)
            .expect("the incumbent probe appends");
        appended_leaves(
            &before,
            &OneTimePairs::parse(&probe.consumed_one_time).expect("the probed record parses"),
        )
    };
    let twin_probe = {
        let mut probe = site.log.clone();
        probe.try_append(&twin).expect("the twin probe appends");
        appended_leaves(
            &before,
            &OneTimePairs::parse(&probe.consumed_one_time).expect("the probed record parses"),
        )
    };
    let shared = pairs_in_both(&incumbent_probe, &twin_probe);
    assert!(
        !shared.is_empty(),
        "the tied candidates consumed one leaf alike: {incumbent_probe:?}/{twin_probe:?}",
    );

    site.log
        .try_append(&incumbent)
        .expect("the incumbent entry appends");
    // the leaves the frozen history consumed: the incumbent's own, and
    // the twin's own, which the resubmission's record keeps when the
    // freeze truncates the position
    let mut frozen = incumbent_probe;
    frozen.extend(twin_probe);
    TiedPosition {
        site,
        twin,
        shared,
        frozen,
    }
}

#[test]
fn the_ladder_drops_a_full_tie_in_both_call_orders() {
    let record = OneTimePairs::new();
    // two candidates whose every rung matches: the tie of distinct
    // entries drops on either call order, and the report carries no
    // position and no pair, for the bare call knows neither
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
        matches!(
            &dropped,
            Err(LadderError::Equivocation {
                position: None,
                pairs
            }) if pairs.is_empty()
        ),
        "the full tie of distinct candidates drops: {dropped:?}",
    );
    let dropped = select_winner(&[second, first], &record);
    assert!(
        matches!(
            &dropped,
            Err(LadderError::Equivocation {
                position: None,
                pairs
            }) if pairs.is_empty()
        ),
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

    // the one-time pair the two candidates consumed alike: the leaf
    // the shared primary state spent once per signature
    let before =
        OneTimePairs::parse(&site.log.consumed_one_time).expect("the genesis record parses");
    let first_probe = {
        let mut probe = site.log.clone();
        probe.try_append(&first).expect("the first probe appends");
        appended_leaves(
            &before,
            &OneTimePairs::parse(&probe.consumed_one_time).expect("the probed record parses"),
        )
    };
    let second_probe = {
        let mut probe = site.log.clone();
        probe.try_append(&second).expect("the second probe appends");
        appended_leaves(
            &before,
            &OneTimePairs::parse(&probe.consumed_one_time).expect("the probed record parses"),
        )
    };
    let shared = pairs_in_both(&first_probe, &second_probe);
    assert!(
        !shared.is_empty(),
        "the tied candidates consumed one leaf alike: {first_probe:?}/{second_probe:?}",
    );

    // the contested position the shared pair names: the resolution
    // reports the position and the pairs, on either call order
    let position = first.seqno().as_u64();
    let rejected = site.log.resolve_fork(&[first.clone(), second.clone()]);
    assert!(
        matches!(
            &rejected,
            Err(PlogError::Log(LogError::Contested { position: reported, pairs }))
                if *reported == position && pairs == &shared
        ),
        "the shared leaf contests the position: {rejected:?}",
    );
    let rejected = site.log.resolve_fork(&[second, first]);
    assert!(
        matches!(
            &rejected,
            Err(PlogError::Log(LogError::Contested { position: reported, pairs }))
                if *reported == position && pairs == &shared
        ),
        "the reversal contests the position too: {rejected:?}",
    );
}

#[test]
fn the_contest_holds_over_every_call_order() {
    let site = RecoverySite::new(THRESHOLD, 5);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);

    // three candidates over one payload set, whose rings carry the
    // same fresh site primary state: every pair of them consumed one
    // leaf alike, so the competition contests the position under
    // every order the call gives it
    let payloads: [&[u8]; 3] = [b"first", b"second", b"third"];
    let candidates: Vec<provenance_log::Entry> = payloads
        .iter()
        .map(|payload| {
            let fresh = merkle_lamport_vlad_key();
            let mut signer =
                Signer::with_keys(Vec::from([site.signer.key_of(0).clone(), fresh.clone()]));
            primary_candidate(&site, seqno, &prev, &lipmaa, payload, fresh, &mut signer)
        })
        .collect();

    // the one-time pair the ring spent over the site primary's state,
    // which every pair of the candidates consumed alike: the leaf the
    // fresh keys prove the publication with rides one distinct key per
    // candidate, so the intersection is the primary's leaf alone
    let before =
        OneTimePairs::parse(&site.log.consumed_one_time).expect("the genesis record parses");
    let probe = |candidate: &provenance_log::Entry| {
        let mut probe = site.log.clone();
        probe
            .try_append(candidate)
            .map_err(|why| why.to_string())
            .map(|()| {
                appended_leaves(
                    &before,
                    &OneTimePairs::parse(&probe.consumed_one_time)
                        .expect("the probed record parses"),
                )
            })
    };
    let first_growth = probe(&candidates[0]).expect("the first probe appends");
    let second_growth = probe(&candidates[1]).expect("the second probe appends");
    let shared = pairs_in_both(&first_growth, &second_growth);
    assert_eq!(
        shared.len(),
        1,
        "the candidates consumed one leaf alike: {first_growth:?}/{second_growth:?}",
    );
    let shared_leaf = (shared[0].0.clone(), shared[0].1);
    // every permutation of the three drops them all on the contested
    // position the shared pair names
    for order in [
        [0usize, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let offered: Vec<provenance_log::Entry> = order
            .iter()
            .map(|index| candidates[*index].clone())
            .collect();
        let rejected = site.log.resolve_fork(&offered);
        assert!(
            matches!(
                &rejected,
                Err(PlogError::Log(LogError::Contested { position: reported, pairs }))
                    if *reported == seqno.as_u64()
                        && pairs == &Vec::from([shared_leaf.clone()])
            ),
            "the order {order:?} keeps no winner: {rejected:?}",
        );
    }
}

#[test]
fn a_tied_competitor_rejects_the_replace_call() {
    let TiedPosition {
        mut site,
        twin,
        shared,
        ..
    } = tied_position();
    let entries_before = site.log.entries.len();
    let seqno = twin.seqno().as_u64();
    let replaced = site.log.try_replace(&twin);
    assert!(
        matches!(
            &replaced,
            Err(PlogError::Log(LogError::Contested { position, pairs }))
                if *position == seqno && pairs == &shared
        ),
        "the tied competitor rejects the replace call: {replaced:?}",
    );
    assert_eq!(
        site.log.entries.len(),
        entries_before,
        "the rejecting call leaves the entry set unchanged"
    );
    // the site's record keeps the contested position with the
    // equivocating pairs, whose leaves stay consumed
    let record = OneTimePairs::parse(&site.log.consumed_one_time).expect("the site record parses");
    let mut marks = record.contested();
    let (mark, pairs) = marks
        .next()
        .expect("the record keeps one contested position");
    assert!(
        marks.next().is_none(),
        "the record keeps one contested position"
    );
    assert_eq!(
        mark, seqno,
        "the record keeps the contested position the call reports"
    );
    let shared_set: BTreeSet<(Vec<u8>, u64)> = shared.iter().cloned().collect();
    assert_eq!(
        pairs, &shared_set,
        "the record keeps the equivocating pairs the contest shared"
    );
    // the frozen position holds until the resubmission re-opens it:
    // every verify pass ends at the contest's report, after the
    // entries below the position replay
    let frozen: Vec<_> = site.log.verify().collect();
    assert_eq!(
        frozen.len(),
        2,
        "the pass carried the genesis and the report"
    );
    assert!(
        matches!(
            &frozen[1],
            Err(PlogError::Log(LogError::Contested { position, pairs }))
                if *position == seqno && pairs == &shared
        ),
        "the verify pass ends at the frozen position's report: {frozen:?}",
    );
}

#[test]
fn a_recovery_entry_appends_at_the_contested_position() {
    let TiedPosition {
        site, twin, frozen, ..
    } = tied_position();
    // the contested log: the map carries the incumbent and the twin at
    // one sequence number
    let mut contested = site.log.clone();
    let twin_address = twin.address().clone();
    let seqno = twin.seqno();
    contested.entries.insert(twin_address.clone(), twin);
    // the recovery resubmission at the contested position: its
    // previous link names the entry before the position, and the
    // lipmaa link names it too, for the position follows the genesis
    let lipmaa = links_of(&site.log, seqno).1;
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
    // the frozen history left the map: the entry takes the position
    // and the head link advances to it
    assert_eq!(
        contested.head,
        recovery_entry.address().clone(),
        "the resubmission takes the position and the head advances to it",
    );
    assert_eq!(
        contested.entries.len(),
        2,
        "the resubmission truncated the frozen history to the genesis and itself",
    );
    assert!(
        !contested.entries.contains_key(&twin_address),
        "the frozen twin left the map with the frozen history",
    );
    // the healed pass: the resolved position replays past the frozen
    // history the record keeps, whose pairs verify reports no more
    let replay: Vec<Result<provenance_log::log::ReportedEntry, provenance_log::Error>> =
        contested.verify().collect();
    assert_eq!(
        replay.len(),
        contested.entries.len(),
        "the healed log replays in full: {replay:?}",
    );
    // the record keeps the leaves the frozen history consumed, which
    // the resubmission's runs may not re-use
    let record =
        OneTimePairs::parse(&contested.consumed_one_time).expect("the healed record parses");
    for (key, position) in &frozen {
        assert!(
            record
                .positions(key)
                .is_some_and(|held| held.contains(position)),
            "the healed record keeps the frozen leaf ({key:?}, {position})",
        );
    }
}
