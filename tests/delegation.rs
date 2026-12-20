// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the delegation flows of the log
//!
//! The delegation model of the log rides plain nodes and the lock rules:
//! one entry publishes a delegate key at a state path and rebinds the
//! `/entry` node to a two-check verifier over that path, and the next
//! entries authorize under the published key alone. The suite covers the
//! binding change, the authorized follow-up entries, the rotation to a
//! second delegate, and the rejections when the binding names no
//! published key or a foreign proof rides it.

mod common;

use common::{
    Signer, Site, address_of, append_entry, append_entry_over, ea_lock_over, entry_op, file_op,
    folder_op, publication, stateful_key,
};
use multi_key::Multikey;
use multi_vlad::Vlad;
use provenance_log::Error;
use provenance_log::Log;
use provenance_log::entry::{BuildInputs, Publication};
use provenance_log::genesis::Genesis;
use provenance_log::node::{NodeKind, NodeUpdate};
use provenance_log::op::Op;
use provenance_log::pairs::Kvp;
use provenance_log::proof::Multiproof;
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::types::CheckCount;
use provenance_log::value::Value;

/// the delegation binding of one published key path: the lock whose
/// verifier runs the two detached checks over the resolved key at the
/// path, and whose prover signs the same challenge with the key the
/// relative name `signer` names
#[must_use]
#[allow(clippy::expect_used)]
fn verifier(path: &str) -> Multiproof {
    ea_lock_over(path)
}

/// the ops that publish one delegate and rebind the entry node
#[must_use]
#[allow(clippy::expect_used)]
fn delegation_ops(path: &str, delegate: &Multikey) -> Vec<Op> {
    Vec::from([
        Op::Update(
            path.try_into()
                .unwrap_or_else(|_| panic!("the delegation path {path} parses")),
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Data(common::public_bytes(delegate))),
                lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
            },
        ),
        entry_op(&address_of(&verifier(path))),
    ])
}

/// commits one delegation stage: the publication, the binding change,
/// and the publication proof
///
/// The caller's ring signer signs the entry proof at its first member,
/// and the published key signs its publication proof at its own leaf.
#[must_use]
fn delegate_entry(
    log: &mut Log,
    vlad: &Vlad,
    committed: &mut Kvp,
    path: &str,
    delegate: &Multikey,
    signer: &mut Signer,
) -> provenance_log::Entry {
    let ops = delegation_ops(path, delegate);
    let publications = Vec::from([publication(path, delegate)]);
    append_entry(log, vlad, committed, &ops, publications, signer)
}

/// the counts of one whole verification pass
fn counts(log: &Log) -> Vec<CheckCount> {
    log.verify()
        .map(|item| item.expect("the log verifies").count)
        .collect()
}

/// the build inputs of one entry over one delegation lock
///
/// The signer handle binds the relative name `signer` of the prover
/// transcript the lock carries.
#[must_use]
#[allow(clippy::expect_used)]
fn delegation_inputs(
    container: Multiproof,
    handle: &[u8],
    publications: Vec<Publication>,
) -> BuildInputs {
    common::inputs_over(container, Vec::from(handle), publications)
}

#[test]
fn a_delegation_binding_authorizes_its_published_key() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    // the first entry commits the delegation binding under the standing
    // authorization
    let delegate = stateful_key();
    let mut signer = Signer::with_keys(Vec::from([primary_key, delegate.clone()]));
    let _commitment = delegate_entry(
        &mut log,
        &vlad,
        &mut committed,
        "/keys/delegate",
        &delegate,
        &mut signer,
    );
    assert_eq!(
        committed.node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&address_of(&verifier("/keys/delegate"))),
        "the binding changed to the delegation verifier",
    );
    // the delegate signs the next entry over its published bytes, and
    // the delegation proof passes at the first check: Success(0)
    let mut delegate_signer = Signer::new(signer.key_of(1).clone());
    let delegation = address_of(&verifier("/keys/delegate"));
    let authorized = append_entry_over(
        &mut log,
        &vlad,
        &mut committed,
        &[
            folder_op("/notes", &delegation),
            file_op(
                "/notes/delegated",
                Value::Str(String::from("delegated")),
                &delegation,
            ),
        ],
        &delegation_inputs(
            verifier("/keys/delegate"),
            &common::public_bytes(&delegate),
            Vec::new(),
        ),
        &mut delegate_signer,
    );
    let expected_counts = counts(&log);
    assert_eq!(
        expected_counts,
        vec![CheckCount::new(0), CheckCount::new(1), CheckCount::new(0)],
        "the delegation proof passes before the standing checks",
    );
    assert_eq!(authorized.seqno().as_u64(), 2, "the chain advanced");
}

#[test]
fn the_delegation_chain_rotates_to_a_second_delegate() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    // the first entry delegates to the first delegate
    let first = stateful_key();
    let mut signer = Signer::with_keys(Vec::from([primary_key, first.clone()]));
    let _bound = delegate_entry(
        &mut log,
        &vlad,
        &mut committed,
        "/keys/delegate",
        &first,
        &mut signer,
    );
    // the first delegate signs the entry that rebinding to the second
    // delegate commits, and its ring holds the second key for the
    // publication proof
    let second = stateful_key();
    let mut second_signer =
        Signer::with_keys(Vec::from([signer.key_of(1).clone(), second.clone()]));
    let _rotated = append_entry_over(
        &mut log,
        &vlad,
        &mut committed,
        &delegation_ops("/keys/relay", &second),
        &delegation_inputs(
            verifier("/keys/delegate"),
            &common::public_bytes(&first),
            Vec::from([publication("/keys/relay", &second)]),
        ),
        &mut second_signer,
    );
    // the build commits no ops, so the relay binding change rides the
    // caller's state
    for op in delegation_ops("/keys/relay", &second) {
        committed.apply_op(&op).expect("the relay ops commit");
    }
    // the committed binding names the relay verifier, and the second
    // delegate signs the next entry over it
    assert_eq!(
        committed.node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&address_of(&verifier("/keys/relay"))),
    );
    let mut second_signer = Signer::new(second_signer.key_of(1).clone());
    let relayed = append_entry_over(
        &mut log,
        &vlad,
        &mut committed,
        &[],
        &delegation_inputs(
            verifier("/keys/relay"),
            &common::public_bytes(&second),
            Vec::new(),
        ),
        &mut second_signer,
    );
    let expected_counts = counts(&log);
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
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    // the first stage commits a binding whose path no op publishes:
    // the gate resolves the committed binding of the stage, so the
    // standing verifier authorizes it, and the ghost binding lands
    let ghost = verifier("/keys/ghost");
    let ghost_address = address_of(&ghost);
    let ops = vec![entry_op(&ghost_address)];
    let mut signer = Signer::new(primary_key);
    let staged = common::stage_appended_entry(
        &log,
        &vlad,
        &committed,
        &ops,
        &common::inputs_over(
            (*ENTRY_AUTHORIZATION_LOCK).clone(),
            common::public_bytes(signer.key_of(0)),
            Vec::new(),
        ),
        &mut signer,
    );
    log.try_append(&staged)
        .expect("the ghost binding change lands");
    committed
        .apply_op(&ops[0])
        .expect("the ghost binding commits");
    assert_eq!(
        committed.node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&ghost_address),
        "the ghost binding landed",
    );
    // the next stage rides the ghost binding: the run resolves no key
    // at the path, and the replay rejects. The stage signs with an
    // ML-DSA key, whose proof carries no one-time leaf conflict
    let ml = common::ml_dsa_key();
    let mut ml_signer = Signer::new(ml);
    let staged = common::stage_appended_entry(
        &log,
        &vlad,
        &committed,
        &[],
        &delegation_inputs(
            ghost,
            &common::public_bytes(ml_signer.key_of(0)),
            Vec::new(),
        ),
        &mut ml_signer,
    );
    let rejected = log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Eval(_))),
        "the delegation without its key rejects: {rejected:?}",
    );
    // the log stayed at its two entries, and the binding still names
    // the ghost verifier
    assert_eq!(log.iter().count(), 2);
    assert_eq!(
        committed.node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&ghost_address),
    );
}

#[test]
fn a_foreign_proof_codec_rejects_under_the_binding() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    // the delegation binding publishes its own key under the standing
    // authorization, and the binding change lands in the committed state
    let delegate = stateful_key();
    let mut signer = Signer::with_keys(Vec::from([primary_key, delegate.clone()]));
    let _changed = append_entry_over(
        &mut log,
        &vlad,
        &mut committed,
        &delegation_ops("/keys/delegate", &delegate),
        &delegation_inputs(
            (*ENTRY_AUTHORIZATION_LOCK).clone(),
            &common::public_bytes(signer.key_of(0)),
            Vec::from([publication("/keys/delegate", &delegate)]),
        ),
        &mut signer,
    );
    // the build commits no ops, so the binding change rides the
    // caller's state
    for op in delegation_ops("/keys/delegate", &delegate) {
        committed.apply_op(&op).expect("the delegation ops commit");
    }
    assert_eq!(log.iter().count(), 2, "the binding change landed");
    // the foreign entry: an ML-DSA key signs the entry proof. The
    // bound checks consult only /keys/delegate, so the proof codec
    // pairs with no check key, and the replay rejects at the codec
    // consult
    let mut ml_signer = Signer::new(common::ml_dsa_key());
    let staged = common::stage_appended_entry(
        &log,
        &vlad,
        &committed,
        &[],
        &delegation_inputs(
            verifier("/keys/delegate"),
            &common::public_bytes(ml_signer.key_of(0)),
            Vec::new(),
        ),
        &mut ml_signer,
    );
    let rejected = log.try_append(&staged);
    assert!(
        matches!(&rejected, Err(Error::Eval(_))),
        "the foreign proof rejects: {rejected:?}",
    );
    // the log unchanged, and the binding stays the delegation verifier
    assert_eq!(log.iter().count(), 2);
    assert_eq!(
        committed.node_lock(&"/entry".try_into().expect("the path parses")),
        Some(&address_of(&verifier("/keys/delegate"))),
    );
}
