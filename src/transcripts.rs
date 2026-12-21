// SPDX-License-Identifier: Apache-2.0

//! The canonical locks of the log
//!
//! Every canonical lock is one container with a verifier transcript and
//! its prover transcript. The prover repeats the absorb and squeeze
//! steps of its verifier, and then signs, so both runs derive the same
//! challenge from the same values under the same labels.
//!
//! The prover names its signing key with the relative name `signer`, and
//! the caller of [`prove`] binds that name to the key handle it selects.
//!
//! The standing entry-authorization lock and the key-publication lock
//! are containers whose every public value is a reference or a constant
//! byte string, so the containers are constants of this crate. The
//! genesis lock carries one dynamic byte string, the ephemeral public
//! key, so a function builds it per run. The MPC-in-the-head key suites
//! stay unimplemented in this release, so every lock here carries the
//! signature family.
//!
//! Public value 0 of each lock is the sigil of SHA2-512, the default
//! hash of the container builder. No squeeze of these locks carries a
//! length value: one squeeze is 64 octets.
//!
//! The containers of this module are build-time checked constants: the
//! static shape check of the builder runs at build time and the unit
//! tests of the module pin every table.

use crate::context::{EntryContext, EvalError, EvalOutcome, GenesisContext, KeyPublicationContext};
use crate::engine::{LockInstruction, PlogEngine};
use crate::entry::Entry;
use crate::pairs::Kvp;
use crate::proof::{Family, Multiproof, Purpose};
use crate::provider::PassDetailled;
use crate::types::Pass;
use multi_proof::{Builder, Context, CryptoProvider, PublicValue, Reference, Stack};
use multi_transcript::{TranscriptRole, ValueIndex};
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
/// The verifier pushes the stored publication proof first. It absorbs the
/// `/ctx/entry/body` value and the published key, squeezes one 64-octet
/// challenge, and checks the proof against the published key. A pass
/// gives `Success(0)`.
///
/// The prover repeats the two absorptions and the squeeze, and signs with
/// the key that the relative name `signer` names.
pub static KEY_PUBLICATION_LOCK: LazyLock<Multiproof> = LazyLock::new(|| {
    canonical(
        Purpose::KeyPublication,
        vec![
            reference("proof"),
            bytes_value(b"entry"),
            reference("/ctx/entry/body"),
            bytes_value(b"key"),
            reference("key"),
            bytes_value(b"sign-message"),
            signer_reference(),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            absorb(),
            push(4),
            push(5),
            absorb(),
            push(6),
            squeeze(),
            push(5),
            check_detached(),
        ],
        vec![
            push(2),
            push(3),
            absorb(),
            push(4),
            push(5),
            absorb(),
            push(6),
            squeeze(),
            push(7),
            sign(),
        ],
    )
});

/// the bytes one public value carries
fn bytes_value(bytes: &[u8]) -> PublicValue {
    PublicValue::Bytes(bytes.to_vec())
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

/// one `pop`
fn pop() -> LockInstruction {
    LockInstruction::Pop
}

/// one detached-signature check
fn check_detached() -> LockInstruction {
    LockInstruction::CheckDetachedSignature
}

/// one combined-signature verify form
fn check_combined_verify() -> LockInstruction {
    LockInstruction::CheckCombinedSignatureVerify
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

/// the canonical genesis lock: the lock of one genesis ceremony
///
/// The verifier checks the combined signature of the VLAD over the inner
/// Multisig and the container, and the detached check of the genesis
/// entry proof over one challenge, so a valid genesis entry passes with
/// `Success(0)`. The byte string of the ephemeral public key is the only
/// dynamic slot.
///
/// The prover repeats the entry absorption and the squeeze, and signs
/// with the key that the relative name `signer` names.
///
/// # Panics
///
/// The table is build time checked, and no canonical name can reject.
#[must_use]
pub fn genesis_lock(ephemeral_public_key: &[u8]) -> Multiproof {
    canonical(
        Purpose::EventAuthorization,
        vec![
            reference("/ctx/vlad/multisig"),
            reference("/ctx/container"),
            bytes_value(ephemeral_public_key),
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            signer_reference(),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            check_combined_verify(),
            push(4),
            push(5),
            push(6),
            absorb(),
            push(7),
            squeeze(),
            push(3),
            check_detached(),
        ],
        vec![
            push(5),
            push(6),
            absorb(),
            push(7),
            squeeze(),
            push(8),
            sign(),
        ],
    )
}

/// run the prover transcript of one lock and return the proof data
///
/// The caller binds the relative name `signer` to the key handle it
/// selects, and passes the name-path of the published key for a lock of
/// the key-publication kind. A lock whose prover transcript is empty
/// rejects with [`EvalError::MissingProver`].
///
/// # Errors
///
/// Returns [`EvalError`] for every unresolved reference, every stack
/// violation, and every check that the interpreter rejects.
pub fn prove<C>(
    lock: &Multiproof,
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
    context_path: Option<&str>,
    key_handle: &[u8],
) -> Result<Vec<u8>, EvalError>
where
    C: CryptoProvider,
    C::Check: PassDetailled,
{
    let mut stack = Stack::new();
    let signer = Some(key_handle.to_vec());
    let outcome = if let Some(context_path) = context_path {
        let mut context = KeyPublicationContext::new(
            &mut stack,
            committed,
            proposed,
            entry,
            lock,
            context_path,
            provider,
            TranscriptRole::Prover,
            signer,
        )?;
        context.evaluate()?
    } else {
        let mut context = EntryContext::new(
            &mut stack,
            committed,
            proposed,
            entry,
            lock,
            provider,
            TranscriptRole::Prover,
            signer,
        )?;
        context.evaluate()?
    };
    match outcome {
        EvalOutcome::Proof(bytes) => Ok(bytes),
        EvalOutcome::Verified(_) => Err(EvalError::ProofData),
    }
}

/// run the verifier transcript of one entry lock and return the pass of
/// its run
///
/// A verifier run of the entry-authorization kind takes no context path,
/// and a verifier run of the key-publication kind takes the name-path of
/// the published key as its context path.
///
/// # Errors
///
/// Returns [`EvalError`] for every unresolved reference, every stack
/// violation, and every check that the interpreter rejects.
pub fn verify_lock<C>(
    entry_lock: &Multiproof,
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
    context_path: Option<&str>,
) -> Result<Option<Pass>, EvalError>
where
    C: CryptoProvider,
    C::Check: PassDetailled,
{
    let mut stack = Stack::new();
    let outcome = if let Some(context_path) = context_path {
        let mut context = KeyPublicationContext::new(
            &mut stack,
            committed,
            proposed,
            entry,
            entry_lock,
            context_path,
            provider,
            TranscriptRole::Verifier,
            None,
        )?;
        context.evaluate()?
    } else {
        let mut context = EntryContext::new(
            &mut stack,
            committed,
            proposed,
            entry,
            entry_lock,
            provider,
            TranscriptRole::Verifier,
            None,
        )?;
        context.evaluate()?
    };
    match outcome {
        EvalOutcome::Verified(count) => Ok(count),
        EvalOutcome::Proof(_) => Err(EvalError::ProofData),
    }
}

/// run the verifier transcript of the genesis lock of the VLAD over one
/// proposed genesis entry
///
/// The verifier binds the names `/ctx/vlad/multisig` and
/// `/ctx/container` to the VLAD and the container the lock carries.
///
/// # Errors
///
/// Returns [`EvalError`] for every unresolved reference, every stack
/// violation, and every check that the interpreter rejects.
pub fn verify_genesis_lock<C>(
    genesis: &Multiproof,
    vlad_multisig: &[u8],
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
) -> Result<Option<Pass>, EvalError>
where
    C: CryptoProvider,
    C::Check: PassDetailled,
{
    let mut stack = Stack::new();
    let mut context = GenesisContext::new(
        &mut stack,
        committed,
        proposed,
        entry,
        genesis,
        vlad_multisig.to_vec(),
        provider,
        TranscriptRole::Verifier,
        None,
    )?;
    match context.evaluate()? {
        EvalOutcome::Verified(count) => Ok(count),
        EvalOutcome::Proof(_) => Err(EvalError::ProofData),
    }
}

#[cfg(test)]
mod tests {
    use super::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK, genesis_lock};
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
    /// purpose and one detached check over the relative names
    #[test]
    fn test_key_publication_lock() {
        let lock = &*KEY_PUBLICATION_LOCK;
        assert_eq!(lock.purpose(), &Purpose::KeyPublication);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 8);
        assert_eq!(sigil_of(lock), vec![0x13]);
        assert_eq!(verifier_tags(lock), vec![0, 0, 0, 5, 0, 0, 5, 0, 6, 0, 14]);
    }

    /// the standing locks carry non-empty prover transcripts that end
    /// with one `sign` of the signer reference
    #[test]
    fn test_standing_prover_transcripts() {
        assert_eq!(
            prover_tags(&ENTRY_AUTHORIZATION_LOCK),
            vec![0, 0, 5, 0, 6, 0, 8]
        );
        assert_eq!(
            prover_tags(&KEY_PUBLICATION_LOCK),
            vec![0, 0, 5, 0, 0, 5, 0, 6, 0, 8]
        );
    }

    /// the genesis lock checks the combined signature and the entry
    /// proof, and its prover ends with one `sign`
    #[test]
    fn test_genesis_lock() {
        let lock = genesis_lock(&[9u8; 32]);
        assert_eq!(lock.purpose(), &Purpose::EventAuthorization);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 9);
        assert_eq!(sigil_of(&lock), vec![0x13]);
        assert_eq!(
            verifier_tags(&lock),
            vec![0, 0, 0, 13, 0, 0, 0, 5, 0, 6, 0, 14]
        );
        assert_eq!(prover_tags(&lock), vec![0, 0, 5, 0, 6, 0, 8]);
    }

    /// every canonical lock carries the verifier role on its verifier
    /// transcript and the prover role on its prover transcript
    #[test]
    fn test_transcript_roles() {
        let genesis = genesis_lock(&[9u8; 32]);
        for lock in [&*ENTRY_AUTHORIZATION_LOCK, &*KEY_PUBLICATION_LOCK, &genesis] {
            assert_eq!(lock.verifier_transcript().role(), TranscriptRole::Verifier);
            let prover = lock.prover_transcript().expect("a canonical prover");
            assert_eq!(prover.role(), TranscriptRole::Prover);
        }
    }
}
