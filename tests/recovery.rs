// SPDX-License-Identifier: Apache-2.0

//! The threshold recovery flow of the log
//!
//! The suite stands one fixture site whose standing set rides the
//! merkle-Lamport suite of standing keys: a depth-one primary and a
//! depth-one recovery key whose share set the guardians hold. The
//! genesis entry binds the standing entry-authorization lock at the
//! root beside the standing key-publication lock at `/keys`, and every
//! later entry rides the canonical lock, whose recovery check runs
//! first and whose primary check runs second, so a recovery proof
//! passes with count zero and a primary proof passes with count one.
//! The genesis VLAD carries the canonical genesis lock, whose slot pins
//! the identity key whose leaf zero signs the commit and whose leaf one
//! signs the genesis proof, and whose secret drops after the two
//! signatures.
//!
//! The recovery entry of the suite carries the whole two-pass flow the
//! staged entry proof serves: the first build runs the possession runs
//! and the authorization run over a throwaway signer whose provider
//! files the challenge the run squeezed, the guardians sign their
//! shares over that challenge, the combine joins them into the leaf-one
//! signature, and the second build stages the combined bytes as the
//! entry proof. The entry whose proof passes the recovery check carries
//! the rotation rule, the entry the rule rejects, and the fork
//! resolution that ranks the recovery pass over the primary pass.

#[path = "common/mod.rs"]
mod common;

use common::{
    PRIMARY_PATH, RECOVERY_PATH, RecoverySite, Rotation, Signer, THRESHOLD, build_entry, data_op,
    links_of, merkle_lamport_vlad_key, ml_dsa_key, next_seqno, public_bytes,
    recovery_authorized_entry,
};
use provenance_log::entry::BuildInputs;
use provenance_log::error::{Error, LogError};
use provenance_log::key::Key;
use provenance_log::value::Value;
use std::collections::BTreeMap;

/// three guardians recover the log and rotate both standing keys
///
/// The recovery entry of the three-of-five tier rides the canonical
/// lock, whose recovery check passes the combined leaf-one signature at
/// count zero, and the rotation rule reads the two fresh standing keys
/// the entry publishes through their possession proofs, so the append
/// lands the fresh standing set over the reserved paths.
#[test]
fn three_guardians_recover_the_log_and_rotate_both_standing_keys() {
    let mut site = RecoverySite::new(THRESHOLD, 5);

    let new_primary = merkle_lamport_vlad_key();
    let new_recovery = merkle_lamport_vlad_key();
    let new_primary_public = public_bytes(&new_primary);
    let new_recovery_public = public_bytes(&new_recovery);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::Both {
            primary: new_primary,
            recovery: new_recovery,
        },
    );
    site.log
        .try_append(&entry)
        .unwrap_or_else(|why| panic!("the recovery entry appends: {why}"));
    for op in &[
        data_op(PRIMARY_PATH, &new_primary_public),
        data_op(RECOVERY_PATH, &new_recovery_public),
    ] {
        site.committed.apply_op(op).expect("the rotation commits");
    }

    let fresh_recovery: Key = RECOVERY_PATH.try_into().expect("the path parses");
    let fresh_primary: Key = PRIMARY_PATH.try_into().expect("the path parses");
    let fresh_recovery = site
        .committed
        .get_value(&fresh_recovery)
        .cloned()
        .expect("the fresh recovery key commits");
    let fresh_primary = site
        .committed
        .get_value(&fresh_primary)
        .cloned()
        .expect("the fresh primary key commits");
    assert!(
        matches!(fresh_recovery, Value::Data(bytes) if bytes == new_recovery_public),
        "the fresh recovery key commits over the reserved path"
    );
    assert!(
        matches!(fresh_primary, Value::Data(bytes) if bytes == new_primary_public),
        "the fresh primary key commits over the reserved path"
    );
    assert_eq!(
        site.log.head,
        *entry.address(),
        "the append lands the entry"
    );
}

/// a recovery entry without rotation rejects
///
/// The combined signature of the guardians passes the recovery check,
/// and the recovery rule rejects the entry whose ops publish no fresh
/// key: the tier the shares spend buys the fresh standing set alone,
/// never a second pass over the standing one.
#[test]
fn a_recovery_entry_without_rotation_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(&site, seqno, &prev, &lipmaa, &Rotation::None);
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the recovery entry without rotation rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the standing entry: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// a recovery entry publishing the recovery key alone rejects
///
/// The combined signature of the guardians passes the recovery check,
/// and the recovery rule rejects the entry whose ops publish the fresh
/// recovery key alone: the standing set the tier re-opens the log
/// through carries the fresh primary key too, and a repurchase that
/// buys one half of the standing set leaves the other half standing
/// with no fresh value, so the entry publishes no full rotation.
#[test]
fn a_recovery_entry_publishing_only_the_recovery_key_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::RecoveryOnly {
            recovery: merkle_lamport_vlad_key(),
        },
    );
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the recovery entry publishing the recovery key alone rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the recovery-only standing set: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// a recovery entry publishing the primary key alone rejects
///
/// The combined signature of the guardians passes the recovery check,
/// and the recovery rule rejects the entry whose ops publish the fresh
/// primary key alone: a recovery-authorized entry names no fresh value
/// at the recovery path, so the tier's shares buy no fresh standing set
/// and the entry publishes no rotation the rule re-opens the log over.
#[test]
fn a_recovery_entry_publishing_only_the_primary_key_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::PrimaryOnly {
            primary: merkle_lamport_vlad_key(),
        },
    );
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the recovery entry publishing the primary key alone rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the primary-only standing set: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// a recovery entry rotating the ceremony recovery into a foreign codec
/// rejects
///
/// The fixture's standing recovery key carries the ceremony suite, whose
/// shares the guardians hold, and the rotation rule holds the fresh
/// recovery key to that suite: an entry whose recovery pass publishes a
/// foreign codec leaves the shares a tier their next split cannot ride,
/// so the entry rejects with the no-rotation rejection.
#[test]
fn a_recovery_entry_rotating_the_ceremony_recovery_to_a_foreign_codec_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::Both {
            primary: merkle_lamport_vlad_key(),
            recovery: ml_dsa_key(),
        },
    );
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the foreign-codec recovery rotation rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the foreign-codec recovery key: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// the recovery proof outranks the primary proof at the same sequence
/// number
///
/// Two candidates at one fork position carry the recovery pass and the
/// primary pass of the canonical lock: the recovery candidate's combined
/// signature passes the recovery check at count zero, and the primary
/// candidate's signature fails the recovery check and passes the
/// primary check at count one, so the count rung of the ladder picks
/// the recovery entry in either call order.
#[test]
fn the_recovery_proof_outranks_the_primary_proof_at_the_same_seqno() {
    let site = RecoverySite::new(THRESHOLD, 5);

    let new_primary = merkle_lamport_vlad_key();
    let new_recovery = merkle_lamport_vlad_key();
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);

    let recovery_entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::Both {
            primary: new_primary,
            recovery: new_recovery,
        },
    );

    // the primary candidate: the primary's live signature over the same
    // sequence number and links, whose body carries no publication run
    let mut primary_signer = Signer::with_keys(vec![site.signer.key_of(0).clone()]);
    let bindings = site.standing_pair();
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.canonical_root.lock().clone(),
        authorization_signer: site.primary_public.clone(),
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let (primary_entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[],
        &inputs,
        &mut primary_signer,
    );

    let winner = site
        .log
        .resolve_fork(&[recovery_entry.clone(), primary_entry.clone()])
        .expect("the fork resolves");
    assert_eq!(
        winner, 0,
        "the recovery candidate wins the first call order"
    );
    let winner = site
        .log
        .resolve_fork(&[primary_entry, recovery_entry])
        .expect("the fork resolves over the second call order");
    assert_eq!(
        winner, 1,
        "the recovery candidate wins the second call order"
    );
}

#[cfg(feature = "pqc")]
mod pqc {
    use super::*;
    use multi_codec::Codec;
    use multi_key::{Builder as KeyBuilder, ViewBuilder as KeyViewBuilder};

    /// an `Ed25519` key whose material the profile's key views refuse,
    /// so the publication the key would seek never forms
    ///
    /// The profile leaves `Ed25519` out of every gate and key view, so
    /// even the public bytes a publication would pin cannot derive from
    /// the secret: the gate error ahead of every log op names the
    /// codec, and the publication never reaches the provider.
    #[test]
    fn a_pqc_build_rejects_an_ed25519_key_publication() {
        let secret = KeyBuilder::new(Codec::Ed25519Priv)
            .with_key_bytes(&[0u8; 32])
            .try_build()
            .expect("the Ed25519 key mints");
        common::assert_gate_refuses(
            KeyViewBuilder::new(&secret).conv().build(),
            Codec::Ed25519Priv,
            "the Ed25519 key's public view",
        );
    }

    /// a `BLAKE3-256` merkle-Lamport genesis whose staging the
    /// profile's key gate refuses ahead of any log op
    ///
    /// The profile leaves the `BLAKE3-256` row out of the key builder,
    /// so the genesis key cannot mint, and the publication the key
    /// would seek never reaches the provider.
    #[test]
    fn a_pqc_build_rejects_a_blake3_256_lamport_genesis() {
        common::assert_gate_refuses(
            KeyBuilder::new_from_random_bytes_with_depth(
                Codec::LamportMerkleBlake3256Priv,
                1,
                &mut rand_010::rng(),
            ),
            Codec::LamportMerkleBlake3256Priv,
            "the BLAKE3-256 merkle-Lamport key staging",
        );
    }
}

#[cfg(all(feature = "pqc", feature = "compat"))]
mod pqc_compat {
    use super::*;
    use multi_codec::Codec;
    use multi_key::{Builder as KeyBuilder, ViewBuilder as KeyViewBuilder};
    /// an `ES256` key whose material the profile's key views refuse,
    /// so the publication the key would seek never forms
    ///
    /// With `compat` also on, the profile still leaves the classical
    /// `P-256` row out of every gate and key view, so the compat codec
    /// never reaches the provider.
    #[test]
    fn a_pqc_compat_build_rejects_an_es256_key_publication() {
        let secret = KeyBuilder::new(Codec::P256Priv)
            .with_key_bytes(&[1u8; 32])
            .try_build()
            .expect("the P256 key mints");
        common::assert_gate_refuses(
            KeyViewBuilder::new(&secret).conv().build(),
            Codec::P256Priv,
            "the P256 key's public view",
        );
    }
}

/// the `fips` build names the `SHA-2-512` registry row of the ceremony
/// suite, whose fixture keys the suite mints and whose whole recovery
/// flow the e2e tests of the suite pass under the same build
#[test]
#[cfg(feature = "fips")]
fn a_fips_genesis_uses_the_sha2_512_suite() {
    assert_eq!(
        provenance_log::GENESIS_SUITE,
        "lamport-merkle-sha2-512-v1",
        "the fips build names the SHA2-512 registry row"
    );
}

/// the standard build names the `BLAKE3-512` registry row of the
/// ceremony suite
#[test]
#[cfg(not(feature = "fips"))]
fn the_standard_genesis_mints_the_blake3_512_suite() {
    assert_eq!(
        provenance_log::GENESIS_SUITE,
        "lamport-merkle-blake3-512-v1",
        "the standard build names the BLAKE3-512 registry row"
    );
}
