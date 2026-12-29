// SPDX-License-Identifier: Apache-2.0

//! The mixed-algorithm site: a stateless primary beside a stateful
//! merkle-Lamport recovery.
//!
//! The standing entry-authorization lock probes the recovery key before
//! the primary, so a primary-signed entry hands an ML-DSA signature to
//! a merkle-Lamport key on its first check. The pairing mismatch is a
//! failed check, never an accepted one and never an abort: the lock
//! falls through to the primary, a recovery-signed rotation passes at
//! the recovery check, a signature of a third key passes neither, and a
//! malformed proof still rejects the entry. The suite runs in the `pqc`
//! and the classic builds alike.

#![allow(clippy::missing_docs_in_private_items)]

mod common;

use common::{
    PRIMARY_PATH, RECOVERY_PATH, Signer, Site, build_entry, data_op, inputs_over, links_of,
    merkle_lamport_vlad_key, ml_dsa_key, next_seqno, public_bytes, standing_inputs, value_op,
};
use multi_codec::Codec;
use multi_util::CodecInfo as _;
use provenance_log::entry::BuildInputs;
use provenance_log::error::{Error, LogError};
use provenance_log::value::Value;
use std::collections::BTreeMap;

/// the mixed site: an ML-DSA primary and a merkle-Lamport recovery
fn mixed_site() -> Site {
    let site = Site::with_standing_keys(ml_dsa_key(), merkle_lamport_vlad_key());
    assert_eq!(site.signer.key().codec(), Codec::MlDsa65Priv);
    assert!(
        matches!(
            site.recovery.codec(),
            Codec::LamportMerkleBlake3512Priv | Codec::LamportMerkleSha2512Priv
        ),
        "the recovery is a merkle-Lamport key: {:?}",
        site.recovery.codec()
    );
    site
}

#[test]
fn the_mixed_site_verifies_a_primary_signed_update() {
    let mut site = mixed_site();
    // the genesis replay already ran the recovery probe over the
    // possession proofs; the update rides the primary alone
    let governing = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = standing_inputs(&site.signer, governing.clone(), governing);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let mut signer = site.signer.clone();
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &inputs,
        &mut signer,
    );
    // the standing lock probes the recovery key first: the ML-DSA
    // signature pairs with no merkle-Lamport key, the check fails, and
    // the primary check passes with count one
    site.log
        .try_append(&entry)
        .expect("the primary-signed update appends over the mixed site");
    let reports: Vec<_> = site
        .log
        .verify()
        .collect::<Result<_, Error>>()
        .expect("the mixed log verifies");
    assert_eq!(reports.len(), 2);
    assert_eq!(
        reports[1].count.as_u32(),
        1,
        "the primary passes after the recovery check failed"
    );
}

#[test]
fn the_mixed_site_verifies_a_recovery_signed_rotation() {
    let mut site = mixed_site();
    // the recovery-authorized entry rotates both standing keys: a fresh
    // ML-DSA primary and a fresh merkle-Lamport recovery, each with its
    // possession proof through the /keys binding
    let fresh_primary = ml_dsa_key();
    let fresh_recovery = merkle_lamport_vlad_key();
    let fresh_primary_public = public_bytes(&fresh_primary);
    let fresh_recovery_public = public_bytes(&fresh_recovery);
    let ops = vec![
        data_op(PRIMARY_PATH, &fresh_primary_public),
        data_op(RECOVERY_PATH, &fresh_recovery_public),
    ];
    // the site signer's recovery state is the leaf-one state the genesis
    // possession proof left, at ring position one
    let recovery_public = site.signer.public_of(1);
    assert_eq!(recovery_public, site.recovery_public);
    let mut signer = Signer::with_keys(vec![
        site.signer.key_of(1).clone(),
        fresh_primary,
        fresh_recovery,
    ]);
    let governing = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: recovery_public,
        bindings: governing.clone(),
        governing,
        op_signers: vec![Some(fresh_primary_public), Some(fresh_recovery_public)],
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &ops,
        &inputs,
        &mut signer,
    );
    site.log
        .try_append(&entry)
        .expect("the recovery-signed rotation appends over the mixed site");
    let reports: Vec<_> = site
        .log
        .verify()
        .collect::<Result<_, Error>>()
        .expect("the mixed log verifies");
    assert_eq!(reports.len(), 2);
    assert_eq!(
        reports[1].count.as_u32(),
        0,
        "the recovery passes at the first check"
    );
}

#[test]
fn a_signature_of_a_third_key_passes_neither_check() {
    let mut site = mixed_site();
    // a third ML-DSA key signs the entry proof: the recovery check fails
    // on the pairing, the primary check fails on the signature, and the
    // entry rejects at the replay as a failed run, not as an abort
    let stranger = ml_dsa_key();
    let stranger_public = public_bytes(&stranger);
    let mut signer = Signer::new(stranger);
    let governing = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = inputs_over(
        site.root_lock.clone(),
        stranger_public,
        governing.clone(),
        governing,
    );
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &inputs,
        &mut signer,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&entry);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the stranger's signature rejects as a failed run: {rejected:?}"
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
}
