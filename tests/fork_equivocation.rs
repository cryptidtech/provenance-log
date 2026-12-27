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
    RecoverySite, Rotation, Signer, THRESHOLD, appended_leaves, links_of, merkle_lamport_vlad_key,
    next_seqno, pairs_in_both, primary_candidate, published_entry, recovery_authorized_entry,
};
use provenance_log::error::{Error as PlogError, LogError};
use provenance_log::ladder::{Candidate, LadderError, select_winner};
use provenance_log::pairs::OneTimePairs;
use provenance_log::provider::registry::SchemeClass;
use provenance_log::types::CheckCount;
use std::collections::BTreeSet;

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
    // the trusted pre-position pass: the pass below the frozen position
    // replays clean and carries the trusted state the position's
    // predecessor leaves, which the recovery resubmission builds over
    let before: Vec<_> = site.log.verify_until(seqno).collect();
    assert_eq!(
        before.len(),
        1,
        "the pass below the frozen position carried the entries before it",
    );
    assert!(
        before[0].is_ok(),
        "the pre-position pass replays clean: {before:?}",
    );
    let stated = before[0].as_ref().expect("the pre-position item replays");
    // the pairs the replayed state carries equal the pairs the site's
    // committed state carries: the two paths group the undo batches
    // differently, so the comparison rides the pairs alone
    let same_pairs = stated.state.iter().eq(site.committed.iter());
    assert!(
        same_pairs,
        "the pre-position pass carries the trusted state before the position",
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

#[test]
fn a_primary_signer_rejects_at_the_contested_position() {
    let TiedPosition {
        mut site,
        twin,
        shared,
        ..
    } = tied_position();
    let seqno = twin.seqno().as_u64();
    // the freeze plants first: the replace of the twin contests the
    // position and the record keeps the marker
    let contested = site.log.try_replace(&twin);
    assert!(
        matches!(
            &contested,
            Err(PlogError::Log(LogError::Contested { position, pairs }))
                if *position == seqno && pairs == &shared
        ),
        "the tied twin contests the position: {contested:?}",
    );
    // the primary-signed resubmission of the position: the twin sits at
    // the contested position, whose freeze the recovery tier alone
    // re-opens. The frozen leaves the freeze keeps reject the twin's
    // runs before any pass forms: the twin's own signature consumes the
    // leaf state the frozen history already spent, whose replay the
    // seeded provider reports
    let appended = site.log.try_append(&twin);
    assert!(
        matches!(
            &appended,
            Err(PlogError::Log(LogError::VerifyFailed {
                seqno: Some(failed),
                ..
            })) if *failed == seqno
        ),
        "the primary resubmission rejects on the frozen leaf state: {appended:?}",
    );
    assert_eq!(
        site.log.entries.len(),
        2,
        "the rejecting append leaves the frozen history unchanged",
    );
}

#[test]
fn a_resubmission_without_the_standing_rotations_rejects() {
    let TiedPosition { site, twin, .. } = tied_position();
    // the contested map: the twin joins the incumbent at the position
    let mut contested = site.log.clone();
    contested
        .entries
        .insert(twin.address().clone(), twin.clone());
    // the resubmission the shares spend rides the recovery tier and
    // publishes neither standing key: the threshold recovery check
    // passes, and the recovery rotation rule rejects the entry
    let seqno = twin.seqno();
    let lipmaa = links_of(&site.log, seqno).1;
    let bare = recovery_authorized_entry(&site, seqno, &contested.foot, &lipmaa, &Rotation::None);
    let appended = contested.try_append(&bare);
    assert!(
        matches!(
            &appended,
            Err(PlogError::Log(LogError::RecoveryWithoutRotation { .. }))
        ),
        "the rotation-less resubmission rejects: {appended:?}",
    );
    // the rejected resubmission joins no map: the genesis, the
    // incumbent, and the twin the contest seeded stay, and the
    // rotation-less entry leaves with them
    assert_eq!(
        contested.entries.len(),
        3,
        "the rejected resubmission leaves the seeded map unchanged",
    );
    assert!(
        !contested.entries.contains_key(bare.address()),
        "the rejected resubmission stays out of the map",
    );
}

#[test]
fn a_frozen_recovery_incumbent_stays_contested() {
    // the frozen incumbent: a recovery-authorized entry whose threshold
    // check spent the guardian leaf and whose ops published the fresh
    // standing keys the recovery rule forced
    let mut site = RecoverySite::new(THRESHOLD, 5);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let fresh_primary = merkle_lamport_vlad_key();
    let rotations = Rotation::Both {
        primary: fresh_primary.clone(),
        recovery: merkle_lamport_vlad_key(),
    };
    let incumbent = recovery_authorized_entry(&site, seqno, &prev, &lipmaa, &rotations);
    site.log
        .try_append(&incumbent)
        .expect("the recovery incumbent appends");

    // the twin: the same tier spends the same guardian leaf on a
    // second entry at the position, whose fresh key set the twin
    // mints alone
    let twin = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::Both {
            primary: merkle_lamport_vlad_key(),
            recovery: merkle_lamport_vlad_key(),
        },
    );
    let contested = site.log.try_replace(&twin);
    assert!(
        matches!(
            &contested,
            Err(PlogError::Log(LogError::Contested { position, .. }))
                if *position == seqno.as_u64()
        ),
        "the recovery twin contests the position: {contested:?}",
    );

    // the frozen incumbent published the recovery key: the contest of
    // the record stays frozen no matter what the position publishes,
    // for the incumbent consumed the equivocating leaf the marker names
    let frozen: Vec<_> = site.log.verify().collect();
    assert!(
        matches!(
            &frozen.last(),
            Some(Err(PlogError::Log(LogError::Contested { position, .. })))
                if *position == seqno.as_u64()
        ),
        "the frozen recovery incumbent holds the contest: {frozen:?}",
    );

    // and the freeze holds the appends: a later entry, whose runs are
    // legal over the frozen history, rejects on the report the position
    // carries. The late candidate speaks for the primary the frozen
    // incumbent published: the rekeyed committed state carries the keys
    // the incumbent published, and the scratch build rides the
    // published key's leaf zero once, whose fold leaves the late ring
    // at the leaf state one past the possession spend the incumbent's
    // append recorded
    let late_seqno = next_seqno(&site.log);
    let (late_prev, late_lipmaa) = links_of(&site.log, late_seqno);
    let mut rekeyed = site.committed.clone();
    for op in incumbent.ops() {
        rekeyed.apply_op(op).expect("the published op applies");
    }
    // the scratch build rides the published key's leaf zero once, whose
    // build's fold leaves the waster ring at the leaf state one past
    // the possession spend the incumbent's append recorded
    let scratch_target = merkle_lamport_vlad_key();
    let mut waster = Signer::with_keys(Vec::from([fresh_primary, scratch_target.clone()]));
    let scratch = published_entry(
        &site,
        &rekeyed,
        late_seqno,
        &late_prev,
        &late_lipmaa,
        b"scratch",
        scratch_target,
        &mut waster,
    );
    drop(scratch);
    let late_target = merkle_lamport_vlad_key();
    let mut late_ring =
        Signer::with_keys(Vec::from([waster.key_of(0).clone(), late_target.clone()]));
    let late = published_entry(
        &site,
        &rekeyed,
        late_seqno,
        &late_prev,
        &late_lipmaa,
        b"late",
        late_target,
        &mut late_ring,
    );
    let attempt = site.log.try_append(&late);
    assert!(
        matches!(
            &attempt,
            Err(PlogError::Log(LogError::Contested { position, .. }))
                if *position == seqno.as_u64()
        ),
        "the frozen position rejects the late entry: {attempt:?}",
    );
}
