// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the fork-resolution edges of the log
//!
//! The suite covers the rejection edges of `resolve_fork` and
//! `try_replace` over real fixtures: the empty competition, the
//! candidate disagreement, the unverifiable fork, the drop of a
//! leaf-reusing candidate, the stable winner over a second call, the
//! full tie that keeps the first candidate, the ladder rungs over the
//! public ladder API, the losing and winning replacements, the genesis
//! and open-position bans, the re-entry ban of a discarded leaf, and
//! the non-grant lock that binds no root.
//!
//! The leaf fixtures of the suite ride a stateful site key, so every
//! signature consumes the next one-time leaf of the key, the site
//! signer carries the state the last entry consumed, and the candidate
//! leaf rungs take their material from the signer states of the site.

#[path = "common/mod.rs"]
mod common;

use common::record_of;
#[cfg(not(feature = "pqc"))]
use common::{
    Signer, append_entry_over, data_op, genesis_prover_twin, merkle_lamport_vlad_key, ml_dsa_key,
    next_seqno, public_bytes,
};
#[cfg(not(feature = "pqc"))]
use multi_cid::Cid;
#[cfg(not(feature = "pqc"))]
use multi_codec::Codec;
#[cfg(not(feature = "pqc"))]
use multi_key::Multikey;
#[cfg(not(feature = "pqc"))]
use multi_trait::Null as _;
#[cfg(not(feature = "pqc"))]
use multi_vlad::{Builder as VladBuilder, Vlad};
#[cfg(not(feature = "pqc"))]
use provenance_log::Key;
#[cfg(not(feature = "pqc"))]
use provenance_log::engine::LockInstruction;
#[cfg(not(feature = "pqc"))]
use provenance_log::entry::BuildInputs;
#[cfg(not(feature = "pqc"))]
use provenance_log::error::{Error, LogError, ProposalError};
use provenance_log::ladder::{Candidate, LadderError, select_winner};
#[cfg(not(feature = "pqc"))]
use provenance_log::lock::LockBinding;
#[cfg(not(feature = "pqc"))]
use provenance_log::pairs::Kvp;
use provenance_log::pairs::OneTimePairs;
use provenance_log::provider::registry::SchemeClass;
#[cfg(not(feature = "pqc"))]
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::types::CheckCount;
#[cfg(not(feature = "pqc"))]
use provenance_log::types::SeqNo;
#[cfg(not(feature = "pqc"))]
use provenance_log::{Entry, Log, Op};
#[cfg(not(feature = "pqc"))]
use std::collections::BTreeMap;

/// the stateful leaf site: the identity key the VLAD commit carries in
/// its slot, the stateful primary key the entry publishes, and the
/// standing entry-authorization lock at the root
///
/// The genesis entry consumes the possession leaf of the primary, the
/// possession leaf of the recovery, and the identity key's leaf one,
/// which signs the genesis proof, and every appended entry signs the
/// standing lock with the next one-time leaf the site signer carries,
/// so the candidate states ride the one-time ledger of the site.
#[cfg(not(feature = "pqc"))]
struct LeafSite {
    /// the genesis VLAD the site minted
    vlad: Vlad,
    /// the assembled log
    log: Log,
    /// the state the genesis entry's ops leave
    committed: Kvp,
    /// the site signer over the primary key
    signer: Signer,
    /// the root binding the site binds
    root_binding: LockBinding,
    /// the standing key-publication binding at /keys
    keys_binding: LockBinding,
    /// the standing entry-authorization lock the site rides
    root_lock: provenance_log::proof::Multiproof,
}

/// the previous link of one competitor at `seqno`, the address of the
/// entry before the fork position
#[cfg(not(feature = "pqc"))]
fn prev_at(log: &Log, seqno: u64) -> Cid {
    log.entries
        .values()
        .find(|entry| entry.seqno().as_u64() + 1 == seqno)
        .map_or_else(Cid::null, |entry| entry.address().clone())
}

/// the lipmaa link of one competitor at `seqno`
#[cfg(not(feature = "pqc"))]
fn fork_lipmaa(log: &Log, seqno: SeqNo) -> Cid {
    if seqno.is_lipmaa() {
        let target = seqno.lipmaa().as_u64();
        log.entries
            .values()
            .find(|entry| entry.seqno().as_u64() == target)
            .map_or_else(Cid::null, |entry| entry.address().clone())
    } else {
        Cid::null()
    }
}

/// the signer whose keys carry the next unconsumed leaf of the site
#[cfg(not(feature = "pqc"))]
#[must_use]
fn next_signer(site: &LeafSite) -> Signer {
    let mut next = site.signer.clone();
    next.absorb();
    next
}

/// mints one depth-three merkle-Lamport key of the ceremony suite,
/// whose tree carries the leaves the suite's runs consume
///
/// The `pqc` profile's VLAD gate admits depth-one trees alone, so the
/// depth-three leaf ladder runs in the standard, `fips`, and `compat`
/// builds alone.
#[cfg(not(feature = "pqc"))]
#[must_use]
fn leaf_key() -> Multikey {
    multi_key::Builder::new_from_random_bytes_with_depth(
        Codec::LamportMerkleBlake3256Priv,
        3,
        &mut rand_010::rng(),
    )
    .expect("the leaf key builder stages")
    .try_build()
    .expect("the leaf key mints")
}

#[cfg(not(feature = "pqc"))]
#[must_use]
fn leaf_site() -> LeafSite {
    let identity = merkle_lamport_vlad_key();
    let primary = leaf_key();
    // the standing pair rides one signature class: both tiers' checks
    // pair with the site's entry-proof signature, so a failed first
    // check falls through to the primary check instead of stalling the
    // run on a codec the recovery key cannot check
    let recovery = leaf_key();
    let primary_public = public_bytes(&primary);
    let recovery_public = public_bytes(&recovery);
    let identity_public = public_bytes(&identity);
    // the verifier-only container: the bytes the VLAD commit carries,
    // exactly as the ceremony order fixes it; the identity's leaf zero
    // signs the commit and its leaf one signs the genesis proof
    let genesis_lock = provenance_log::transcripts::genesis_lock(&identity_public)
        .expect("the leaf site genesis lock builds");
    let (minted, leaf_one) = VladBuilder::default()
        .with_signing_key(&identity)
        .with_message(&provenance_log::wire::vlad_message_bytes(&genesis_lock))
        .try_build_advance()
        .expect("the leaf site VLAD builds");
    let commit = Vec::from(&minted.commit);
    let vlad = minted.vlad;
    let ops = vec![
        data_op("/keys/primary", &primary_public),
        data_op("/keys/recovery", &recovery_public),
    ];
    let root_binding = LockBinding::new(Key::default(), (*ENTRY_AUTHORIZATION_LOCK).clone())
        .expect("the root binds");
    let keys_binding = LockBinding::new(
        Key::try_from("/keys/").expect("the keys path parses"),
        (*KEY_PUBLICATION_LOCK).clone(),
    )
    .expect("the keys binding binds");
    let bindings = LockBinding::canonical(Vec::from([root_binding.clone(), keys_binding.clone()]))
        .expect("the binding pair canonicalizes");
    let mut proposed = Kvp::new();
    for op in &ops {
        proposed
            .apply_op(op)
            .expect("the leaf site genesis state applies");
    }
    let mut signer = Signer::with_keys(vec![primary, recovery, leaf_one]);
    let provider = signer.provider(provenance_log::proof::Purpose::EventAuthorization);
    let input = BuildInputs {
        // the genesis identity commit rides the build
        vlad_commit: Some(commit),
        bindings,
        governing: Vec::new(),
        op_signers: vec![Some(primary_public), Some(recovery_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: genesis_prover_twin(&identity_public),
        authorization_signer: identity_public.clone(),
        entry_proof: None,
        genesis: true,
    };
    let genesis_entry = provenance_log::entry::Builder::new()
        .with_vlad(&vlad)
        .with_seqno(&provenance_log::types::SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &provider, &input)
        .expect("the leaf site genesis entry builds");
    drop(provider);
    signer.absorb();
    let mut log = provenance_log::log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&genesis_entry)
        .try_build()
        .expect("the leaf site log builds");
    let mut consumed = OneTimePairs::new();
    for item in log.verify() {
        consumed.merge(&item.expect("the leaf site log replays").consumed);
    }
    log.consumed_one_time = consumed.export().expect("the consumed record exports");
    let root_lock = (*ENTRY_AUTHORIZATION_LOCK).clone();
    LeafSite {
        vlad,
        log,
        committed: proposed,
        signer,
        root_binding,
        keys_binding,
        root_lock,
    }
}

/// the standing build inputs of the leaf site
#[cfg(not(feature = "pqc"))]
#[must_use]
fn leaf_inputs(site: &LeafSite, bindings: Vec<LockBinding>) -> BuildInputs {
    BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: site.signer.public(),
        bindings,
        governing: Vec::from([site.root_binding.clone(), site.keys_binding.clone()]),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    }
}

/// commits one leaf entry that re-declares the standing root binding,
/// and the site signer carries the state the entry consumed
#[cfg(not(feature = "pqc"))]
#[must_use]
fn append_leaf(site: &mut LeafSite, ops: &[Op]) -> Entry {
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let inputs = leaf_inputs(site, bindings);
    let mut signer = next_signer(site);
    let entry = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        ops,
        &inputs,
        &mut signer,
    );
    site.signer = signer;
    entry
}

/// stages one leaf candidate at the open position over one signer
#[cfg(not(feature = "pqc"))]
#[must_use]
fn stage_leaf(site: &LeafSite, ops: &[Op], signer: &mut Signer) -> Entry {
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let inputs = leaf_inputs(site, bindings);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = common::links_of(&site.log, seqno);
    let (entry, _proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        ops,
        &inputs,
        signer,
    );
    entry
}

#[cfg(not(feature = "pqc"))]
#[test]
fn an_empty_competition_reports_no_competitor() {
    let site = leaf_site();
    let rejected = site.log.resolve_fork(&[]);
    assert!(
        matches!(rejected, Err(Error::Ladder(LadderError::NoCompetitor))),
        "the empty candidate list rejects with no competitor: {rejected:?}",
    );
    let record = OneTimePairs::new();
    let rejected = select_winner(&[], &record);
    assert!(
        matches!(rejected, Err(LadderError::NoCompetitor)),
        "the empty ladder rejects with no competitor: {rejected:?}",
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn disagreeing_candidates_reject_the_call() {
    let mut site = leaf_site();
    let _first = append_leaf(&mut site, &[data_op("/fork/branch", b"first")]);
    let _second = append_leaf(&mut site, &[data_op("/fork/branch", b"second")]);
    let seqno = next_seqno(&site.log);
    let (_prev, lipmaa) = common::links_of(&site.log, seqno);
    // the valid candidate at the open position, and a candidate whose
    // previous link names the genesis entry
    let mut first = site.signer.clone();
    let valid = stage_leaf(&site, &[data_op("/fork/branch", b"valid")], &mut first);
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let inputs = leaf_inputs(&site, bindings);
    let (disagreeing, _proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &site.log.foot,
        &lipmaa,
        &[],
        &inputs,
        &mut site.signer.clone(),
    );
    let rejected = site.log.resolve_fork(&[valid, disagreeing]);
    assert!(
        matches!(
            rejected,
            Err(Error::Log(LogError::ForkCandidatesDisagree { .. }))
        ),
        "the disagreeing candidates reject the call: {rejected:?}",
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_fork_of_unverifiable_candidates_rejects_unresolvable() {
    let mut site = leaf_site();
    let _first = append_leaf(&mut site, &[]);
    // both candidates sign over the wrong key: the build consults its
    // own signer ring, and the committed lock checks the site key, so
    // both candidates leave the verification and the fork rejects
    let outsider = ml_dsa_key();
    let outsider_public = public_bytes(&outsider);
    let mut ring = Signer::with_keys(Vec::from([outsider]));
    let mut first = ring.clone();
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: outsider_public,
        bindings,
        governing: vec![site.root_binding.clone()],
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = common::links_of(&site.log, seqno);
    let (wrong_one, _first_proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[data_op("/fork/leaf", b"one")],
        &inputs,
        &mut first,
    );
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = common::links_of(&site.log, seqno);
    let (wrong_two, _second_proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[data_op("/fork/leaf", b"two")],
        &inputs,
        &mut ring,
    );
    let rejected = site.log.resolve_fork(&[wrong_one, wrong_two]);
    assert!(
        matches!(rejected, Err(Error::Log(LogError::ForkUnresolvable { .. }))),
        "the unverifiable candidates reject unresolvable: {rejected:?}",
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_leaf_reuse_drops_one_candidate_and_the_call_continues() {
    let mut site = leaf_site();
    // the signer state before the append is the state the appended
    // entry consumes, so a clone of it reuses one recorded position and
    // the ledger of the fork position rejects the candidate at the check
    let mut reusing = site.signer.clone();
    let _first = append_leaf(&mut site, &[]);
    let reusing_entry = stage_leaf(&site, &[data_op("/fork/leaf", b"reusing")], &mut reusing);
    // the signer state after the append carries the next leaf, which
    // stays fresh over the fork's seed
    let mut fresh = next_signer(&site);
    let fresh_entry = stage_leaf(&site, &[data_op("/fork/leaf", b"valid")], &mut fresh);
    let winner = site.log.resolve_fork(&[reusing_entry, fresh_entry]);
    assert_eq!(winner.expect("the fresh candidate wins"), 1);
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_second_resolve_call_reports_the_same_winner() {
    let mut site = leaf_site();
    let _first = append_leaf(&mut site, &[]);
    let mut fresh = next_signer(&site);
    let candidate = stage_leaf(&site, &[data_op("/fork/leaf", b"candidate")], &mut fresh);
    let once = site.log.resolve_fork(std::slice::from_ref(&candidate));
    let again = site.log.resolve_fork(&[candidate]);
    assert_eq!(once.expect("the first call resolves"), 0);
    assert_eq!(again.expect("the second call resolves"), 0);
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_full_fork_tie_drops_both_candidates() {
    let mut site = leaf_site();
    let _first = append_leaf(&mut site, &[]);
    // both candidates sign the same next leaf: the clones share the
    // signer state the site carries, and the rungs find no difference,
    // so the fork drops every candidate on either call order
    let base = next_signer(&site);
    let mut one = base.clone();
    let first = stage_leaf(&site, &[data_op("/fork/leaf", b"first")], &mut one);
    let mut two = base;
    let second = stage_leaf(&site, &[data_op("/fork/leaf", b"second")], &mut two);
    let rejected = site.log.resolve_fork(&[first.clone(), second.clone()]);
    assert!(
        rejected.is_err(),
        "the full tie of distinct entries drops both candidates: {rejected:?}",
    );
    let rejected = site.log.resolve_fork(&[second, first]);
    assert!(
        rejected.is_err(),
        "the reversal drops both candidates as well: {rejected:?}",
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_tied_competitor_contests_the_replace_call() {
    let mut site = leaf_site();
    // the state before the append is the state the appended entry
    // consumes, so a clone of it carries the same leaf as the log's own
    // entry: every candidate of the position drops, the call keeps the
    // log, and the freeze records the contest the tie holds
    let mut tied = site.signer.clone();
    let first = append_leaf(&mut site, &[data_op("/fork/leaf", b"one")]);
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let inputs = leaf_inputs(&site, bindings);
    let seqno = SeqNo::new(1);
    let prev = prev_at(&site.log, 1);
    let lipmaa = fork_lipmaa(&site.log, seqno);
    let (competitor, _proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[data_op("/fork/leaf", b"tied")],
        &inputs,
        &mut tied,
    );
    let before = site.log.clone();
    let record_before = site.log.consumed_one_time.clone();
    let replaced = site.log.try_replace(&competitor);
    assert!(
        matches!(
            &replaced,
            Err(Error::Log(LogError::Contested { position, pairs }))
                if *position == 1 && !pairs.is_empty()
        ),
        "the shared leaf of the tie contests the position: {replaced:?}",
    );
    assert_eq!(site.log.head, before.head, "the head of the log stays");
    assert_eq!(
        site.log.entries.len(),
        before.entries.len(),
        "the entries of the log stay",
    );
    assert_ne!(
        site.log.consumed_one_time, record_before,
        "the committed record grows by the contest",
    );
    // the record keeps the contested position with the pairs the two
    // entries consumed alike, and the frozen pass ends at its report
    let record =
        OneTimePairs::parse(&site.log.consumed_one_time).expect("the frozen record parses");
    let contested: Vec<_> = record.contested().collect();
    assert_eq!(
        contested.len(),
        1,
        "the record keeps one contested position"
    );
    assert_eq!(
        contested[0].0, 1,
        "the record keeps the contested position the call reports",
    );
    assert!(
        matches!(
            &replaced,
            Err(Error::Log(LogError::Contested { position, pairs }))
                if pairs == &contested[0].1.iter().cloned().collect::<Vec<_>>()
        ),
        "the call reports the pairs the record keeps",
    );
    let frozen: Vec<_> = site.log.verify().collect();
    assert_eq!(
        frozen.len(),
        2,
        "the pass carried the genesis and the report"
    );
    assert!(
        matches!(
            &frozen[1],
            Err(Error::Log(LogError::Contested { position, .. })) if *position == 1
        ),
        "the frozen pass ends at the contested position's report: {frozen:?}",
    );
    assert_eq!(
        first.seqno().as_u64(),
        1,
        "the fixture rides the first position after the genesis entry",
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_winning_replacement_discards_the_later_entries() {
    let mut site = leaf_site();
    let _first = append_leaf(&mut site, &[data_op("/fork/leaf", b"one")]);
    let _second = append_leaf(&mut site, &[data_op("/fork/leaf", b"two")]);
    // the competitor at seqno one carries a later leaf: the absorbed
    // signer state rides the leaves of the two appended entries and one
    // more, so its leaf outranks the leaf of the own entry at the fork
    let mut fresh = next_signer(&site);
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let inputs = leaf_inputs(&site, bindings);
    let seqno = SeqNo::new(1);
    let prev = prev_at(&site.log, 1);
    let lipmaa = fork_lipmaa(&site.log, seqno);
    let (competitor, _proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[data_op("/fork/leaf", b"winner")],
        &inputs,
        &mut fresh,
    );
    let replaced = site
        .log
        .try_replace(&competitor)
        .expect("the replace call of the later leaf succeeds");
    assert!(replaced, "the later leaf wins the leaf rung");
    let mut seqnos: Vec<u64> = site
        .log
        .entries
        .values()
        .map(|entry| entry.seqno().as_u64())
        .collect();
    seqnos.sort_unstable();
    assert_eq!(
        seqnos,
        vec![0, 1],
        "the log keeps the genesis entry and the winner",
    );
    assert_eq!(
        site.log.head,
        competitor.address().clone(),
        "the head links the winner",
    );
    // the leaf of every discarded entry stays in the record, so one
    // more entry over the discarded leaf position does not re-enter
    let mut stale = site.signer.clone();
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let inputs = leaf_inputs(&site, bindings);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = common::links_of(&site.log, seqno);
    let (reentry, _proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[data_op("/fork/leaf", b"reentry")],
        &inputs,
        &mut stale,
    );
    let rejected = site.log.try_append(&reentry);
    assert!(
        rejected.is_err(),
        "the discarded leaf position does not re-enter: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), 2);
    assert_eq!(site.log.head, competitor.address().clone());
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_genesis_replacement_rejects() {
    let mut site = leaf_site();
    let genesis = site.log.entries[&site.log.foot].clone();
    let rejected = site.log.try_replace(&genesis);
    assert!(
        matches!(rejected, Err(Error::Log(LogError::GenesisReplacement))),
        "the genesis position does not trade away: {rejected:?}",
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_replace_at_an_open_position_rejects() {
    let mut site = leaf_site();
    let _first = append_leaf(&mut site, &[]);
    let mut fresh = next_signer(&site);
    let open = stage_leaf(&site, &[data_op("/fork/leaf", b"open")], &mut fresh);
    let rejected = site.log.try_replace(&open);
    assert!(
        matches!(rejected, Err(Error::Log(LogError::InvalidSeqno))),
        "the position no entry of the log carries rejects: {rejected:?}",
    );
}

#[cfg(not(feature = "pqc"))]
#[test]
fn a_non_grant_lock_rejects_the_root_binding() {
    let mut site = leaf_site();
    // the binding whose lock authorizes by no signature, threshold, or
    // possession check: the pure stack check carries no grant, so the
    // acceptance gate of the entry rejects the rebinding
    let stack_lock = common::custom_lock(
        provenance_log::proof::Purpose::EventAuthorization,
        Vec::from([common::bytes_value(b"same"), common::bytes_value(b"same")]),
        Vec::from([
            common::push(1),
            common::push(2),
            LockInstruction::CheckEqVerify,
        ]),
        Vec::new(),
    );
    let binding = LockBinding::new(Key::default(), stack_lock).expect("the root binds");
    let mut stale = site.signer.clone();
    let inputs = leaf_inputs(&site, Vec::from([binding, site.keys_binding.clone()]));
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = common::links_of(&site.log, seqno);
    let (change, _proposed) = common::build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[],
        &inputs,
        &mut stale,
    );
    let rejected = site.log.try_append(&change);
    assert!(
        matches!(
            &rejected,
            Err(Error::Proposal(
                ProposalError::RootBindingNotGrant
                    | ProposalError::RootBindingNotEventAuthorization,
            ))
        ),
        "the lock with no grant check binds no root: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), 1, "the rebinding left the log");
}

#[test]
fn a_recovery_class_outranks_the_single_signer_at_the_same_count() {
    let record = OneTimePairs::new();
    let single = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0xAA_u8, 0xEE, 0x04]),
        state_position: None,
    };
    let threshold = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::Threshold,
        declared_key: Vec::from([0x11_u8, 0x42, 0x08]),
        state_position: None,
    };
    let later = select_winner(&[single.clone(), threshold.clone()], &record);
    assert_eq!(later.expect("the threshold class wins"), 1);
    let earlier = select_winner(&[threshold, single], &record);
    assert_eq!(earlier.expect("the threshold class wins as first"), 0);
}

#[test]
fn a_lower_declared_key_outranks_at_the_key_rung() {
    let record = OneTimePairs::new();
    let high = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0xF0_u8, 0x0D, 0x00]),
        state_position: None,
    };
    let low = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0x0F_u8, 0x0D, 0x00]),
        state_position: None,
    };
    let later = select_winner(&[high.clone(), low.clone()], &record);
    assert_eq!(later.expect("the lower declared key wins at index one"), 1);
    let earlier = select_winner(&[low, high], &record);
    assert_eq!(earlier.expect("the lower declared key wins as first"), 0);
}

#[test]
fn a_later_leaf_outranks_at_the_leaf_rung() {
    let record = OneTimePairs::new();
    let earlier_leaf = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0xBE_u8, 0xEF, 0x05]),
        state_position: Some(1),
    };
    let later_leaf = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0xBE_u8, 0xEF, 0x05]),
        state_position: Some(2),
    };
    let later = select_winner(&[earlier_leaf.clone(), later_leaf.clone()], &record);
    assert_eq!(later.expect("the later leaf wins at index one"), 1);
    let earlier = select_winner(&[later_leaf, earlier_leaf], &record);
    assert_eq!(earlier.expect("the later leaf wins as first"), 0);
}

#[test]
fn a_lowest_check_count_outranks_at_the_count_rung() {
    let record = OneTimePairs::new();
    let low = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0x01_u8, 0x02, 0x03]),
        state_position: None,
    };
    let high = Candidate {
        check_count: CheckCount::new(3),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: Vec::from([0x01_u8, 0x02, 0x03]),
        state_position: None,
    };
    let later = select_winner(&[high.clone(), low.clone()], &record);
    assert_eq!(later.expect("the lower check count wins at index one"), 1);
    let earlier = select_winner(&[low, high], &record);
    assert_eq!(earlier.expect("the lower check count wins as first"), 0);
}

#[test]
fn a_leaf_position_the_record_holds_rejects_the_ladder() {
    let key = Vec::from(b"one-time-key");
    let record = record_of(&key, 5);
    let reuse = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: key.clone(),
        state_position: Some(5),
    };
    let fresh = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: key,
        state_position: Some(6),
    };
    let rejected = select_winner(&[fresh.clone(), reuse.clone()], &record);
    assert!(
        matches!(
            rejected,
            Err(LadderError::LeafReuse { index, position })
                if index == 1 && position == 5,
        ),
        "the reused position rejects the call: {rejected:?}",
    );
    // a second call with the reused candidate first reports the same
    // index: the rejection names the call order
    let rejected = select_winner(&[reuse, fresh], &record);
    assert!(
        matches!(
            rejected,
            Err(LadderError::LeafReuse { index, position })
                if index == 0 && position == 5,
        ),
        "the reused position rejects the call at its index: {rejected:?}",
    );
}
