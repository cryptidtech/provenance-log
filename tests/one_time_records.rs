// SPDX-License-Identifier: Apache-2.0

//! Integration tests pinning the one-time record persistence of the log
//!
//! The record the site keeps carries the one-time leaf positions and
//! the contested positions its freezes hold, and the persistence the
//! log documents rides the leaves the log's own entries name alone.
//! The suite pins the three edges: a restored old record cannot
//! un-spend a leaf the log holds, the decode rebuilds the record from
//! the log's own entries and carries none of the contested markers the
//! persisting site kept, and the restore only adds.

#[path = "common/mod.rs"]
mod common;

use common::{
    RecoverySite, Signer, THRESHOLD, links_of, merkle_lamport_vlad_key, next_seqno,
    primary_candidate,
};
use multi_trait::{EncodeInto as _, TryDecodeFrom as _};
use provenance_log::Log;
use provenance_log::error::{Error as PlogError, LogError};
use provenance_log::pairs::OneTimePairs;

/// the candidate whose shared signer state one fresh primary publishes
///
/// The candidate rides the standing canonical lock, whose primary check
/// the site's primary key speaks for: a signer ring cloned from the
/// site's leaf-zero state signs exactly the same primary leaf position
/// the first candidate signed, whatever fresh primary the candidate's
/// rotation op publishes.
///
/// # Panics
///
/// Panics when a well formed fixture step rejects: the suite treats
/// the build as sound.
#[must_use]
fn candidate_at(site: &RecoverySite, log: &Log, payload: &[u8]) -> provenance_log::Entry {
    let seqno = next_seqno(log);
    let (prev, lipmaa) = links_of(log, seqno);
    let fresh = merkle_lamport_vlad_key();
    let mut signer = Signer::with_keys(Vec::from([site.signer.key_of(0).clone(), fresh.clone()]));
    primary_candidate(site, seqno, &prev, &lipmaa, payload, fresh, &mut signer)
}

#[test]
fn an_old_record_cannot_un_spend_a_leaf() {
    let site = RecoverySite::new(THRESHOLD, 5);
    // the record the site carried before the append
    let old = site.log.one_time_record().expect("the site record parses");

    let first = candidate_at(&site, &site.log, b"first");
    let mut log = site.log.clone();
    log.try_append(&first).expect("the first entry appends");
    let grown = log.one_time_record().expect("the grown record parses");

    // the restore of the old record only adds, and the merge of a
    // record the grown record already carries is the grown record
    // again
    log.restore_one_time_record(&old)
        .expect("the old record restores");
    let restored = log.one_time_record().expect("the restored record parses");
    assert_eq!(
        restored, grown,
        "the old record un-spends no leaf the log holds",
    );

    // a re-user re-signs the leaf the record keeps from the pre-state
    // clone of the site's primary: the append's replay rejects the run
    // the seed already holds, so the restore cannot open the leaf
    let reuser = candidate_at(&site, &log, b"reuser");
    let rejected = log.try_append(&reuser);
    let Err(PlogError::Log(LogError::VerifyFailed { msg, seqno, .. })) = &rejected else {
        panic!("the leaf the record holds rejects the re-user: {rejected:?}");
    };
    assert_eq!(
        msg.as_str(),
        "the entry-authorization run ended without a success",
        "the seeded leaf fails the re-user's authorization run",
    );
    assert_eq!(
        *seqno,
        Some(2),
        "the rejection names the re-user's entry, the position after the entry",
    );
}

#[test]
fn the_decode_rebuilds_the_record_from_the_own_entries() {
    let site = RecoverySite::new(THRESHOLD, 5);
    let first = candidate_at(&site, &site.log, b"first");
    let mut log = site.log.clone();
    log.try_append(&first).expect("the first entry appends");

    // the wire of the site log: the record the decode rebuilds is the
    // record the site carried, whose pairs the entries' own runs consumed
    let wire = log.encode_into();
    let (decoded, rest) = Log::try_decode_from(&wire[..]).expect("the site log decodes");
    assert!(rest.is_empty(), "the log wire carries no trailing octets");
    assert_eq!(
        decoded.consumed_one_time, log.consumed_one_time,
        "the decoded record rebuilds from the log's own entries",
    );

    // the rebuild carries none of the contested marker the persisting
    // site kept: the markers ride the record the caller restores
    let mut staged = log.one_time_record().expect("the site record parses");
    staged.insert_contested(9, Vec::from([(site.primary_public, 41)]));
    log.consumed_one_time = staged.export().expect("the staged record exports");
    let wire = log.encode_into();
    let (decoded, _) = Log::try_decode_from(&wire[..]).expect("the staged log decodes");
    let rebuilt = decoded
        .one_time_record()
        .expect("the rebuilt record parses");
    assert!(
        rebuilt.contested().next().is_none(),
        "the decoded record rebuilds from the entries and carries no marker",
    );
}

#[test]
fn the_restore_only_adds_and_never_removes() {
    let site = RecoverySite::new(THRESHOLD, 5);
    let mut log = site.log;

    // the foreign records the caller persists: one contested position
    // and its pair first, then a second position, then the bare form
    let mut foreign = OneTimePairs::new();
    foreign.insert_contested(1, Vec::from([(site.primary_public.clone(), 7)]));
    log.restore_one_time_record(&foreign)
        .expect("the first foreign record restores");

    let mut later = OneTimePairs::new();
    later.insert_contested(2, Vec::from([(site.recovery_public.clone(), 8)]));
    log.restore_one_time_record(&later)
        .expect("the second foreign record restores");
    log.restore_one_time_record(&OneTimePairs::new())
        .expect("the bare record restores");
    let merged = log.consumed_one_time.clone();
    let before = log.one_time_record().expect("the merged record parses");
    assert!(
        before.iter().next().is_some(),
        "the seed pairs the genesis carried survive the bare restore",
    );

    // the first marker the restore added stays, the second joins it,
    // and the bare record removes nothing
    let mut marks = before.contested();
    let (first_position, first_pairs) = marks.next().expect("the record keeps the first marker");
    assert_eq!(first_position, 1, "the first restored marker stays");
    assert!(
        first_pairs.contains(&(site.primary_public, 7)),
        "the first restored pairs stay: {first_pairs:?}",
    );
    let (second_position, _) = marks.next().expect("the record keeps the second marker");
    assert_eq!(second_position, 2, "the second restored marker joins");
    assert!(
        marks.next().is_none(),
        "the merged record carries two markers"
    );

    // and a repeated restore changes nothing
    log.restore_one_time_record(&later)
        .expect("the second foreign record restores again");
    log.restore_one_time_record(&foreign)
        .expect("the first foreign record restores again");
    assert_eq!(
        log.consumed_one_time, merged,
        "the merged form is the canonical form of the merged record",
    );
}
