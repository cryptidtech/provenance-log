// SPDX-License-Identifier: Apache-2.0

//! The canonical locks of the log
//!
//! Every canonical lock is one container with a verifier transcript and
//! its prover transcript. The prover repeats the absorb and squeeze
//! steps of its verifier, and then signs, so both runs derive the same
//! challenge from the same values under the same labels.
//!
//! The verifier of a lock resolves its reference public values against
//! the state and the entry the run evaluates, and the prover binds the
//! relative name `signer` to the key handle the caller selects. The run
//! entry points live in [`crate::entry`] for the prover runs of a build,
//! and in [`crate::proposal`] and [`crate::log`] for the verifier runs
//! of the verification pass.
//!
//! The standing entry-authorization lock and the key-publication lock
//! are containers whose every public value is a reference or a constant
//! byte string, so the containers are constants of this crate. The
//! genesis lock carries one dynamic byte string, the ephemeral public
//! key, so a function builds it per run. The genesis lock is the one
//! verifier-only container of this module: the VLAD the genesis
//! ceremony commits carries its bytes, and the published log runs its
//! verifier transcript alone, while the build runs the prover twin
//! [`genesis_prover_lock`] the ceremony keeps crate-private. The
//! MPC-in-the-head key suites stay unimplemented in this release, so
//! every lock here carries the signature family.
//!
//! Public value 0 of each lock is the sigil of SHA2-512, the default
//! hash of the container builder. No squeeze of these locks carries a
//! length value: one squeeze is 64 octets.
//!
//! The containers of this module are build-time checked constants: the
//! static shape check of the builder runs at build time and the unit
//! tests of the module pin every table.

use crate::engine::{LockInstruction, PlogEngine};
use crate::proof::{Family, Multiproof, Purpose};
use multi_proof::{Builder, PublicValue, Reference};
use multi_trait::EncodeIntoBuffer as _;
use multi_transcript::ValueIndex;
use std::sync::LazyLock;

/// The standing entry-authorization lock of the log
///
/// The verifier pushes the stored entry-authorization proof first. It
/// absorbs the `/entry` value of the proposed entry under the label
/// `entry`, squeezes one 64-octet challenge, and checks the proof against
/// the recovery threshold key first. A failed check continues to the
/// primary key, so a recovery proof passes with `Success(0)` and a primary
/// proof passes with `Success(1)`.
///
/// The prover repeats the absorption and the squeeze, and signs with the
/// key that the relative name `signer` names.
pub static ENTRY_AUTHORIZATION_LOCK: LazyLock<Multiproof> = LazyLock::new(|| {
    canonical(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/recovery"),
            reference("/keys/primary"),
            signer_reference(),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            absorb(),
            push(4),
            squeeze(),
            over(),
            over(),
            push(5),
            check_detached(),
            pop(),
            push(6),
            check_detached(),
        ],
        vec![
            push(2),
            push(3),
            absorb(),
            push(4),
            squeeze(),
            push(7),
            sign(),
        ],
    )
});

/// The canonical key-publication lock of the log
///
/// The verifier absorbs the `/ctx/entry/body` value under the label
/// `entry`, the relative `op-index` value under the label `op`, and the
/// published key under the label `key`, squeezes one 64-octet challenge,
/// pushes the stored publication proof and the published key, and checks
/// the proof through the possession check of the log over
/// [`crate::provider::POSSESSION_CONTEXT`]. A failed check stops the run,
/// because the possession check is a verify form.
///
/// The possession check is a verify form, so it records no pass of the
/// run. The verifier closes the run with the plain preimage check over
/// the squeezed challenge: it duplicates the challenge, hashes it under
/// the standing BLAKE3 codec of the lock, and checks the hash as the
/// preimage of itself, which passes for every byte string the run
/// reaches it with, so the run closes with one pass whose check count
/// the schedule run reports. Every run that reaches the closure has
/// passed the possession check, because the verify form stops the run on
/// a fail, so the closure records the pass the possession check earned.
///
/// The prover repeats the three absorptions and the squeeze, and proves
/// possession with the key handle that the relative name `signer` names.
pub static KEY_PUBLICATION_LOCK: LazyLock<Multiproof> = LazyLock::new(|| {
    canonical(
        Purpose::KeyPublication,
        vec![
            reference("proof"),
            bytes_value(b"entry"),
            reference("/ctx/entry/body"),
            bytes_value(b"op"),
            reference("op-index"),
            bytes_value(b"key"),
            reference("key"),
            bytes_value(b"possession"),
            signer_reference(),
            hash_codec_value(),
        ],
        vec![
            push(2),
            push(3),
            absorb(),
            push(4),
            push(5),
            absorb(),
            push(6),
            push(7),
            absorb(),
            push(8),
            squeeze(),
            dup(),
            push(1),
            push(7),
            check_possession(),
            dup(),
            push(10),
            hash(),
            check_preimage(),
            pop(),
        ],
        vec![
            push(2),
            push(3),
            absorb(),
            push(4),
            push(5),
            absorb(),
            push(6),
            push(7),
            absorb(),
            push(8),
            squeeze(),
            push(9),
            prove_possession(),
        ],
    )
});

/// the bytes one public value carries
fn bytes_value(bytes: &[u8]) -> PublicValue {
    PublicValue::Bytes(bytes.to_vec())
}

/// the encoded codec of the hash step the key-publication closure runs
///
/// The BLAKE3 codec rides as one public value, so the closure hashes the
/// squeezed challenge under the standing codec of the lock: the value is
/// the varuint encoding of the codec number, the form the `hash` step
/// reads.
fn hash_codec_value() -> PublicValue {
    let mut bytes = Vec::new();
    u64::from(multi_codec::Codec::Blake3).encode_into_buffer(&mut bytes);
    PublicValue::Bytes(bytes)
}

/// the public value of the relative name `signer`
fn signer_reference() -> PublicValue {
    reference("signer")
}

/// one validated reference public value
fn reference(name: &str) -> PublicValue {
    PublicValue::Reference(
        Reference::new(name.to_owned())
            .expect("every canonical reference name stays under the cap"),
    )
}

/// one `push` of a public value
fn push(index: u32) -> LockInstruction {
    LockInstruction::Push(ValueIndex::new(index))
}

/// one `absorb` of the stacked label and data
fn absorb() -> LockInstruction {
    LockInstruction::Absorb
}

/// one 64-octet `squeeze` under the stacked label
fn squeeze() -> LockInstruction {
    LockInstruction::Squeeze
}

/// one `over` copy of the second value to the top
fn over() -> LockInstruction {
    LockInstruction::Over
}

/// one `dup` copy of the top value
fn dup() -> LockInstruction {
    LockInstruction::Dup
}

/// one `pop`
fn pop() -> LockInstruction {
    LockInstruction::Pop
}

/// one detached-signature check
fn check_detached() -> LockInstruction {
    LockInstruction::CheckDetachedSignature
}

/// one hash of the stacked data under the stacked codec
fn hash() -> LockInstruction {
    LockInstruction::Hash
}

/// one preimage check of the stacked preimage over the stacked digest
fn check_preimage() -> LockInstruction {
    LockInstruction::CheckPreimage
}

/// one possession check verify form
fn check_possession() -> LockInstruction {
    LockInstruction::CheckPossessionVerify
}

/// one `prove possession` of the stacked handle and challenge
fn prove_possession() -> LockInstruction {
    LockInstruction::ProvePossession
}

/// one `sign` of the stacked challenge over the stacked handle
fn sign() -> LockInstruction {
    LockInstruction::Sign
}

/// compile one canonical lock with its verifier and prover transcripts
fn canonical(
    purpose: Purpose,
    values: Vec<PublicValue>,
    verifier: Vec<LockInstruction>,
    prover: Vec<LockInstruction>,
) -> Multiproof {
    Builder::<Purpose, Family, PlogEngine>::engine(purpose, Family::Signature)
        .public_values(values)
        .verifier(verifier)
        .prover(prover)
        .try_build()
        .expect("every canonical lock table is build time checked")
}

/// The verifier-only genesis lock of the log: the container the genesis
/// VLAD carries
///
/// The verifier pushes the stored entry proof of the genesis entry,
/// absorbs the `/entry` value under the label `entry`, squeezes one
/// 64-octet challenge under the label `sign-message`, and checks the
/// proof against the ephemeral public key: the one signature the VLAD
/// commit carries beside it. A valid genesis entry passes with
/// `Success(0)`.
///
/// The container carries no prover transcript: the verification pass of
/// a published log runs the verifier alone, and the genesis ceremony's
/// build runs the prover twin [`genesis_prover_lock`] instead, whose
/// verifier transcript is the same program and whose value order keeps
/// the verifier value indices of this container.
///
/// The byte string of the ephemeral public key is the only dynamic
/// slot.
///
/// # Errors
///
/// Reports the container rejection of the builder, which rejects a slot
/// whose byte string exceeds the public-value cap, like every container
/// table.
pub fn genesis_lock(ephemeral_public_key: &[u8]) -> Result<Multiproof, crate::Error> {
    Ok(Builder::<Purpose, Family, PlogEngine>::engine(
        Purpose::EventAuthorization,
        Family::Signature,
    )
    .public_values(vec![
        bytes_value(ephemeral_public_key),
        reference("/proofs/entry"),
        bytes_value(b"entry"),
        reference("/entry"),
        bytes_value(b"sign-message"),
    ])
    .verifier(vec![
        push(2),
        push(3),
        push(4),
        absorb(),
        push(5),
        squeeze(),
        push(1),
        check_detached(),
    ])
    .try_build()?)
}

/// The prover twin of the genesis lock: the container the genesis
/// ceremony's build runs
///
/// The twin carries the same public values and the same verifier
/// transcript as [`genesis_lock`], with the relative name `signer` last
/// in the value table and the prover transcript whose `sign` closes the
/// run, so both runs derive the same challenge from the same values
/// under the same labels. Only the ceremony build uses the twin: the
/// build inputs stage it as the `authorization_lock`, and the VLAD
/// carries the verifier-only container.
///
/// The prover lock appends `signer` after all shared public values, so
/// the verifier value indices of the verifier-only lock carry over.
///
/// # Panics
///
/// The table is build time checked, and no canonical name can reject.
pub(crate) fn genesis_prover_lock(ephemeral_public_key: &[u8]) -> Multiproof {
    canonical(
        Purpose::EventAuthorization,
        vec![
            bytes_value(ephemeral_public_key),
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            signer_reference(),
        ],
        vec![
            push(2),
            push(3),
            push(4),
            absorb(),
            push(5),
            squeeze(),
            push(1),
            check_detached(),
        ],
        vec![
            push(3),
            push(4),
            absorb(),
            push(5),
            squeeze(),
            push(6),
            sign(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::{
        ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK, genesis_lock, genesis_prover_lock,
    };
    use crate::proof::{Family, Multiproof, Purpose};
    use multi_proof::PublicValue;
    use multi_transcript::TranscriptRole;

    /// the instruction tags of the verifier transcript of one lock
    fn verifier_tags(lock: &Multiproof) -> Vec<u64> {
        lock.verifier_transcript()
            .instructions()
            .iter()
            .map(|instruction| instruction.tag())
            .collect()
    }

    /// the instruction tags of the prover transcript of one lock
    fn prover_tags(lock: &Multiproof) -> Vec<u64> {
        lock.prover_transcript()
            .expect("every canonical lock carries its prover transcript")
            .instructions()
            .iter()
            .map(|instruction| instruction.tag())
            .collect()
    }

    /// public value 0 of one lock holds the canonical varuint of 0x13,
    /// the sigil of SHA2-512
    fn sigil_of(lock: &Multiproof) -> Vec<u8> {
        match lock.public_values().first() {
            Some(PublicValue::Bytes(bytes)) if bytes.as_slice() == [0x13] => bytes.clone(),
            other => panic!("public value 0 is the sigil of SHA2-512: {other:?}"),
        }
    }

    /// the standing entry-authorization lock carries the event
    /// authorization purpose, the signature family, the seven caller
    /// values beside public value 0, and the two detached checks
    #[test]
    fn test_entry_authorization_lock() {
        let lock = &*ENTRY_AUTHORIZATION_LOCK;
        assert_eq!(lock.purpose(), &Purpose::EventAuthorization);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 8);
        assert_eq!(sigil_of(lock), vec![0x13]);
        assert_eq!(
            verifier_tags(lock),
            vec![0, 0, 0, 5, 0, 6, 3, 3, 0, 14, 1, 0, 14]
        );
    }

    /// the canonical key-publication lock carries the key publication
    /// purpose and one possession check over the relative names, closed
    /// by the preimage check of the squeezed challenge
    #[test]
    fn test_key_publication_lock() {
        let lock = &*KEY_PUBLICATION_LOCK;
        assert_eq!(lock.purpose(), &Purpose::KeyPublication);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 11);
        assert_eq!(sigil_of(lock), vec![0x13]);
        assert_eq!(
            verifier_tags(lock),
            vec![0, 0, 5, 0, 0, 5, 0, 0, 5, 0, 6, 2, 0, 0, 30, 2, 0, 7, 16, 1]
        );
    }

    /// the standing locks carry non-empty prover transcripts that end
    /// with one `sign` or one `prove possession` of the signer reference
    #[test]
    fn test_standing_prover_transcripts() {
        assert_eq!(
            prover_tags(&ENTRY_AUTHORIZATION_LOCK),
            vec![0, 0, 5, 0, 6, 0, 8]
        );
        assert_eq!(
            prover_tags(&KEY_PUBLICATION_LOCK),
            vec![0, 0, 5, 0, 0, 5, 0, 0, 5, 0, 6, 0, 29]
        );
    }

    /// the genesis lock is the verifier-only container over the
    /// ephemeral slot: six public values beside the sigil, one detached
    /// check, and no prover transcript
    #[test]
    fn test_genesis_lock() {
        let lock = genesis_lock(&[9u8; 32]).expect("the genesis lock table builds");
        assert_eq!(lock.purpose(), &Purpose::EventAuthorization);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 6);
        assert_eq!(sigil_of(&lock), vec![0x13]);
        assert_eq!(verifier_tags(&lock), vec![0, 0, 0, 5, 0, 6, 0, 14]);
        assert!(
            lock.prover_transcript().is_none(),
            "the published genesis lock carries no prover transcript",
        );
    }

    /// the genesis prover twin carries the signer value after the shared
    /// values, the same verifier program, and one prover transcript that
    /// ends with one `sign`
    #[test]
    fn test_genesis_prover_lock() {
        let lock = genesis_prover_lock(&[9u8; 32]);
        assert_eq!(lock.purpose(), &Purpose::EventAuthorization);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 7);
        assert_eq!(sigil_of(&lock), vec![0x13]);
        assert_eq!(verifier_tags(&lock), vec![0, 0, 0, 5, 0, 6, 0, 14]);
        assert_eq!(prover_tags(&lock), vec![0, 0, 5, 0, 6, 0, 8]);
    }

    /// every canonical lock carries the verifier role on its verifier
    /// transcript and the prover role on its prover transcript, and the
    /// verifier-only genesis lock carries no prover transcript
    #[test]
    fn test_transcript_roles() {
        let genesis = genesis_lock(&[9u8; 32]).expect("the genesis lock table builds");
        for lock in [&*ENTRY_AUTHORIZATION_LOCK, &*KEY_PUBLICATION_LOCK] {
            assert_eq!(lock.verifier_transcript().role(), TranscriptRole::Verifier);
            let prover = lock.prover_transcript().expect("a canonical prover");
            assert_eq!(prover.role(), TranscriptRole::Prover);
        }
        assert_eq!(
            genesis.verifier_transcript().role(),
            TranscriptRole::Verifier
        );
        assert!(
            genesis.prover_transcript().is_none(),
            "the published genesis lock carries no prover transcript",
        );
    }
}
