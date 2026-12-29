// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the delegation flows of the log
//!
//! The delegation model of the log rides the root binding: one entry
//! publishes a delegate key at a state path and rebinds the root to a
//! verifier that checks against the key the path stores, and the next
//! entries authorize under the published key alone. The suite covers
//! the binding change, the authorized follow-up entries, the rotation
//! to a second delegate, the rejections when the binding names no
//! published key or a foreign proof rides it, and the contract tests of
//! the key publication, whose possession ride rejects a build without
//! the `/keys` seat, a foreign key's proof, and a ride of another op
//! index.

mod common;

use common::{
    Signer, Site, append_entry_over, append_site_entry, data_op, ea_lock_over, links_of,
    ml_dsa_key, ml_dsa_key_of, next_seqno, public_bytes, standing_inputs, value_op,
};
use provenance_log::error::{Error, LogError, ProposalError};
use provenance_log::key::Key;
use provenance_log::lock::LockBinding;
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::types::CheckCount;
use provenance_log::value::Value;
use provenance_log::{BuildInputs, Entry, Log};

/// the delegation binding of one published key path: the lock whose
/// verifier runs both detached checks over the resolved key at the
/// path, and whose prover signs the same challenge with the key the
/// relative name `signer` names
#[must_use]
fn verifier(path: &str) -> Multiproof {
    ea_lock_over(path)
}

/// the root binding of one delegation verifier
#[must_use]
fn delegation_binding(path: &str) -> LockBinding {
    LockBinding::new(Key::default(), verifier(path)).expect("the root binds")
}

/// the counts of one whole verification pass
fn counts(log: &Log) -> Vec<CheckCount> {
    log.verify()
        .map(|item| item.expect("the log verifies").count)
        .collect()
}

/// commits one delegation stage: the publication of the delegate key
/// and the root binding change, under the standing authorization
///
/// The site signer proves the possession of the published key through
/// its ring, so the caller admits the delegate key before the stage.
#[must_use]
fn delegate_entry(site: &mut Site, path: &str, delegate: &multi_key::Multikey) -> Entry {
    let delegate_public = public_bytes(delegate);
    // the stage rebinds the root beside the standing seat at /keys,
    // which the stage keeps
    let bindings = Vec::from([delegation_binding(path), site.keys_binding.clone()]);
    append_site_entry(
        site,
        &[data_op(path, &delegate_public)],
        bindings,
        Vec::from([Some(delegate_public)]),
    )
}

#[test]
fn a_delegation_binding_authorizes_its_published_key() {
    let mut site = Site::new();
    // the first entry commits the delegation binding under the standing
    // authorization, with the possession proof of the published key
    let delegate = ml_dsa_key();
    let delegate_public = public_bytes(&delegate);
    // the site signer admits the delegate key, so the build proves the
    // possession of the key it publishes
    site.signer.add_key(delegate.clone());
    let _commitment = delegate_entry(&mut site, "/keys/delegate", &delegate);
    assert_eq!(
        site.committed
            .get_value(&"/keys/delegate".try_into().expect("the path parses")),
        Some(&Value::Data(delegate_public.clone())),
        "the delegate published",
    );
    // the delegate signs the next entry over its published bytes, and
    // the delegation verifier passes at its first detached check
    let delegation = verifier("/keys/delegate");
    let site_governing = Vec::from([
        delegation_binding("/keys/delegate"),
        site.keys_binding.clone(),
    ]);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: delegation,
        authorization_signer: delegate_public,
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let mut delegate_signer = Signer::with_keys(Vec::from([delegate.clone()]));
    let authorized = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[value_op("/notes", Value::Str(String::from("delegated")))],
        &inputs,
        &mut delegate_signer,
    );
    let expected_counts = counts(&site.log);
    assert_eq!(
        expected_counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(0)],
        "the standing primary route counts its second check, the delegated \
         proof its first",
    );
    assert_eq!(authorized.seqno().as_u64(), 2, "the chain advanced");
    assert_eq!(site.log.head, *authorized.address(), "the head advanced");
}

#[test]
fn the_delegation_chain_rotates_to_a_second_delegate() {
    let mut site = Site::new();
    // the first entry delegates to the first delegate
    let first = ml_dsa_key();
    let first_public = public_bytes(&first);
    site.signer.add_key(first.clone());
    let _bound = delegate_entry(&mut site, "/keys/delegate", &first);
    // the first delegate signs the entry that rebinds to the second
    // delegate, and its ring holds the second key for the publication
    // proof
    let second = ml_dsa_key();
    let second_public = public_bytes(&second);
    let mut first_ring = Signer::with_keys(Vec::from([first.clone()]));
    first_ring.add_key(second.clone());
    // the governing list carries the root verifier of the first
    // delegate and the standing seat at /keys, which covers the relay
    // publication
    let site_governing = Vec::from([
        delegation_binding("/keys/delegate"),
        site.keys_binding.clone(),
    ]);
    let bindings = Vec::from([delegation_binding("/keys/relay"), site.keys_binding.clone()]);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: verifier("/keys/delegate"),
        authorization_signer: first_public,
        bindings,
        governing: site_governing,
        op_signers: Vec::from([Some(second_public.clone())]),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let _rotated = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[data_op("/keys/relay", &second_public)],
        &inputs,
        &mut first_ring,
    );
    // the committed binding names the relay verifier, and the second
    // delegate signs the next entry over it
    assert!(
        site.committed
            .get_value(&"/keys/relay".try_into().expect("the path parses"))
            .is_some(),
        "the relay key published",
    );
    let mut second_signer = Signer::with_keys(Vec::from([second]));
    let site_governing = Vec::from([delegation_binding("/keys/relay"), site.keys_binding.clone()]);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: verifier("/keys/relay"),
        authorization_signer: second_public,
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let relayed = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &inputs,
        &mut second_signer,
    );
    let expected_counts = counts(&site.log);
    assert_eq!(
        expected_counts,
        vec![
            CheckCount::new(0),
            CheckCount::new(1),
            CheckCount::new(0),
            CheckCount::new(0),
        ],
        "the rotation chain keeps its per-entry authorizers",
    );
    assert_eq!(relayed.seqno().as_u64(), 3, "the chain advanced");
}

#[test]
fn a_binding_without_its_published_key_rejects_the_next_stage() {
    let mut site = Site::new();
    // the first stage commits a binding whose path no op publishes: the
    // standing verifier authorizes the change, and the ghost binding
    // lands
    let ghost = verifier("/keys/ghost");
    let binding = delegation_binding("/keys/ghost");
    let ghost_stage = append_site_entry(&mut site, &[], vec![binding.clone()], Vec::new());
    assert_eq!(site.log.entries.len(), 2, "the ghost binding landed");
    assert_eq!(
        counts(&site.log),
        vec![CheckCount::new(0), CheckCount::new(1)],
        "the ghost stage rides the standing authorization",
    );
    // the next stage rides the ghost binding: the verifier resolves no
    // key at the path, and the replay rejects at the push
    let ml = ml_dsa_key();
    let ml_public = public_bytes(&ml);
    let mut ml_signer = Signer::with_keys(Vec::from([ml]));
    let site_governing = vec![binding];
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: ghost,
        authorization_signer: ml_public,
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let staged = common::stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut ml_signer,
    );
    // the unbound ghost reference rides the verifier run of the replay
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { msg, .. }))
            if msg.contains("/keys/ghost")),
        "the delegation without its key rejects: {rejected:?}",
    );
    // the log stayed at its two entries
    assert_eq!(site.log.entries.len(), 2);
    // the staged entry rides a different sequence number, so the replay
    // of the log stays untouched
    let seqno = next_seqno(&site.log);
    assert_eq!(seqno.as_u64(), ghost_stage.seqno().as_u64() + 1);
}

#[test]
fn a_foreign_proof_codec_rejects_under_the_binding() {
    let mut site = Site::new();
    // the delegation binding publishes its own key under the standing
    // authorization, and the binding change lands in the committed state
    let delegate = ml_dsa_key();
    site.signer.add_key(delegate.clone());
    let _changed = delegate_entry(&mut site, "/keys/delegate", &delegate);
    assert_eq!(site.log.entries.len(), 2, "the binding change landed");
    // the foreign entry: a stateful key rides the delegation verifier.
    // The bound checks consult only /keys/delegate, so the proof codec
    // pairs with no check key, and the replay rejects at the codec
    // consult
    let foreign = common::stateful_key();
    let foreign_public = public_bytes(&foreign);
    let mut foreign_signer = Signer::with_keys(Vec::from([foreign]));
    let site_governing = Vec::from([
        delegation_binding("/keys/delegate"),
        site.keys_binding.clone(),
    ]);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: verifier("/keys/delegate"),
        authorization_signer: foreign_public,
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let seqno = next_seqno(&site.log);
    let links = links_of(&site.log, seqno);
    let (entry, _proposed) = common::build_entry(
        &site.vlad,
        &site.committed.clone(),
        seqno,
        &links.0,
        &links.1,
        &[],
        &inputs,
        &mut foreign_signer,
    );
    let rejected = site.log.try_append(&entry);
    assert!(
        matches!(&rejected, Err(Error::Eval(_) | Error::Log(_))),
        "the foreign proof rejects: {rejected:?}",
    );
    // the log unchanged
    assert_eq!(site.log.entries.len(), 2);
}

#[test]
fn the_delegation_stage_carries_its_new_root_binding() {
    let mut site = Site::new();
    let delegate = ml_dsa_key();
    site.signer.add_key(delegate.clone());
    // the delegation stage carries the new root binding at `/`, whose
    // lock is the verifier over the published path
    let committed_before = site.committed.clone();
    let changed = delegate_entry(&mut site, "/keys/delegate", &delegate);
    assert_eq!(changed.locks().len(), 2);
    assert_eq!(
        changed.locks()[0].path(),
        &Key::default(),
        "the delegation stage rebinds the root",
    );
    assert_eq!(
        changed.locks()[0].lock().encode(),
        verifier("/keys/delegate").encode(),
        "the delegation stage carries the delegation verifier",
    );
    assert_eq!(
        changed.locks()[1].path().as_str(),
        "/keys/",
        "the delegation stage keeps the standing key-publication seat",
    );
    // the standing state only gains the published key: the committed
    // state rides the caller's apply of the entry ops
    let mut replayed = committed_before;
    for op in changed.ops() {
        replayed.apply_op(op).expect("the delegation op replays");
    }
    assert_eq!(
        replayed.get_value(&"/keys/delegate".try_into().expect("the path parses")),
        Some(&Value::Data(public_bytes(&delegate))),
        "the delegate key rides the replayed state",
    );
    // the standing inputs over the delegation governing list name the
    // delegation verifier of the next stage: the list carries the
    // delegation root binding and the standing seat at /keys
    let delegation = delegation_binding("/keys/delegate");
    let stage_inputs = standing_inputs(
        &site.signer,
        Vec::from([delegation.clone(), site.keys_binding.clone()]),
        Vec::from([delegation, site.keys_binding.clone()]),
    );
    assert_eq!(
        stage_inputs.authorization_lock.encode(),
        verifier("/keys/delegate").encode(),
        "the next stage rides the delegation verifier",
    );
    assert_eq!(stage_inputs.bindings.len(), 2);
}

#[test]
fn a_key_publication_without_the_keys_binding_rejects_the_build() {
    let mut site = Site::new();
    // the delegate key joins the site ring, so the publication carries
    // its honest possession ride, and the governing list of the build
    // carries the root binding alone
    let delegate = ml_dsa_key();
    let delegate_public = public_bytes(&delegate);
    site.signer.add_key(delegate);
    let bindings = Vec::from([site.root_binding.clone()]);
    let op = data_op("/keys/relay", &delegate_public);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: site.signer.public(),
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: Vec::from([Some(delegate_public)]),
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let mut proposed = site.committed.clone();
    proposed.apply_op(&op).expect("the publication applies");
    // the build checks the keys rule over the governing list before any
    // run, and the list carries no /keys/ seat
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = provenance_log::entry::Builder::new()
        .with_vlad(&site.vlad)
        .with_op(&op)
        .try_build(&site.committed, &proposed, &provider, &inputs);
    drop(provider);
    site.signer.absorb();
    assert!(
        matches!(
            &built,
            Err(Error::Proposal(ProposalError::MissingKeysBinding))
        ),
        "the publication without the /keys/ seat rejects at the build: {built:?}",
    );
}

#[test]
fn a_possession_proof_of_a_foreign_key_rejects_the_publication() {
    let mut site = Site::new();
    // the delegate key owns the publication, and another key of the
    // ring rides the possession proof: the replay checks the ride
    // against the key the op publishes alone, whose /keys/ seat run the
    // governing position one carries
    let delegate = ml_dsa_key_of(55);
    let delegate_public = public_bytes(&delegate);
    let foreign = ml_dsa_key_of(56);
    let foreign_public = public_bytes(&foreign);
    site.signer.add_key(delegate);
    site.signer.add_key(foreign);
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let staged = common::stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[data_op("/keys/relay", &delegate_public)],
        &BuildInputs {
            vlad_commit: None,
            authorization_lock: site.root_lock.clone(),
            authorization_signer: site.signer.public(),
            bindings: bindings.clone(),
            governing: bindings,
            op_signers: Vec::from([Some(foreign_public)]),
            change_signers: std::collections::BTreeMap::new(),
            entry_proof: None,
            genesis: false,
        },
        &mut site.signer,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(
            &rejected,
            Err(Error::Log(LogError::VerifyFailed { msg, .. }))
                if msg.starts_with("the binding run op/0/lock/1"),
        ),
        "the forged possession rejects at the /keys/ ride: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}

#[test]
fn a_possession_proof_of_another_op_index_rejects_the_publication() {
    let mut site = Site::new();
    // the first publication rides its own key, and the second
    // publication rides the first key again: the ride of the second op
    // checks under the key the second op publishes, whose signature the
    // first key never made, so the replay stops at the second ride
    let first = ml_dsa_key_of(65);
    let first_public = public_bytes(&first);
    let second = ml_dsa_key_of(66);
    let second_public = public_bytes(&second);
    site.signer.add_key(first);
    site.signer.add_key(second);
    let bindings = Vec::from([site.root_binding.clone(), site.keys_binding.clone()]);
    let staged = common::stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[
            data_op("/keys/alpha", &first_public),
            data_op("/keys/beta", &second_public),
        ],
        &BuildInputs {
            vlad_commit: None,
            authorization_lock: site.root_lock.clone(),
            authorization_signer: site.signer.public(),
            bindings: bindings.clone(),
            governing: bindings,
            op_signers: Vec::from([Some(first_public.clone()), Some(first_public)]),
            change_signers: std::collections::BTreeMap::new(),
            entry_proof: None,
            genesis: false,
        },
        &mut site.signer,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&staged);
    assert!(
        matches!(
            &rejected,
            Err(Error::Log(LogError::VerifyFailed { msg, .. }))
                if msg.starts_with("the binding run op/1/lock/1"),
        ),
        "the second ride rejects under its own published key: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}
