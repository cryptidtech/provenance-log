// SPDX-License-Identifier: Apache-2.0

//! The canonical prover and verifier pairs of the log
//!
//! Every canonical verifier has a canonical prover. The prover repeats the
//! absorb and squeeze steps of its verifier, and then signs, so both runs
//! derive the same challenge from the same values under the same labels.
//!
//! The standing entry-authorization lock and the key-publication lock are
//! verifier containers whose every public value is a reference or a
//! constant byte string, so the containers are constants of this crate.
//! The three prover containers and the genesis verifier each carry one
//! key or one handle as a byte-string slot, so functions build them per
//! run. The MPC-in-the-head key suites stay unimplemented in this release,
//! so every pair here carries the signature family.
//!
//! The containers of this module are compile-time checked constants: the
//! static shape check of the builder runs at build time and the unit
//! tests of the module pin every table.

use crate::context::{EntryContext, EvalError, EvalOutcome, GenesisContext, KeyPublicationContext};
use crate::entry::Entry;
use crate::pairs::Kvp;
use crate::proof::{Family, Multiproof, Purpose};
use crate::types::CheckCount;
use multi_proof::{Builder, Context, CryptoProvider, PublicValue, Reference, Role, Stack};
use multi_trait::EncodeInto;
use multi_transcript::{Command, ValueIndex};
use std::sync::LazyLock;

/// The standing entry-authorization lock of the log
///
/// The verifier pushes the stored entry-authorization proof first. It
/// absorbs the `/entry` value of the proposed entry under the label
/// `entry`, squeezes one 64-octet challenge, and checks the proof against
/// the recovery threshold key first. A failed check continues to the
/// primary key, so a recovery proof passes with `Success(0)` and a primary
/// proof passes with `Success(1)`.
pub static ENTRY_AUTHORIZATION_LOCK: LazyLock<Multiproof> = LazyLock::new(|| {
    canonical(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            squeeze_length(),
            reference("/keys/recovery"),
            reference("/keys/primary"),
        ],
        vec![
            push(0),
            push(1),
            push(2),
            absorb(),
            push(3),
            push(4),
            squeeze(),
            Command::Over,
            Command::Over,
            push(5),
            check_detached(),
            Command::Pop,
            push(6),
            check_detached(),
        ],
    )
});

/// The canonical key-publication lock of the log
///
/// The verifier pushes the stored publication proof first. It absorbs the
/// `/ctx/entry/body` value and the published key, squeezes one 64-octet
/// challenge, and checks the proof against the published key. A pass
/// gives `Success(0)`.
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
            squeeze_length(),
        ],
        vec![
            push(0),
            push(1),
            push(2),
            absorb(),
            push(3),
            push(4),
            absorb(),
            push(5),
            push(6),
            squeeze(),
            push(4),
            check_detached(),
        ],
    )
});

/// the canonical byte string of the squeeze length of one challenge
fn squeeze_length() -> PublicValue {
    PublicValue::Bytes(64u64.encode_into())
}

/// the bytes one public value carries
fn bytes_value(bytes: &[u8]) -> PublicValue {
    PublicValue::Bytes(bytes.to_vec())
}

/// one validated reference public value
fn reference(name: &str) -> PublicValue {
    PublicValue::Reference(
        Reference::new(name.to_owned())
            .expect("every canonical reference name stays under the cap"),
    )
}

/// one `push` of a public value
fn push(index: u32) -> Command {
    Command::Push(ValueIndex::new(index))
}

/// one `absorb` of the stacked label and data
fn absorb() -> Command {
    Command::Absorb
}

/// one `squeeze` under the stacked label with the stacked length
fn squeeze() -> Command {
    Command::Squeeze
}

/// one detached-signature check
fn check_detached() -> Command {
    Command::CheckDetachedSignature
}

/// one combined-signature verify form
fn check_combined_verify() -> Command {
    Command::CheckCombinedSignatureVerify
}

/// one `sign` of the stacked challenge over the stacked handle
fn sign() -> Command {
    Command::Sign
}

/// compile one canonical verifier container
fn canonical(purpose: Purpose, values: Vec<PublicValue>, commands: Vec<Command>) -> Multiproof {
    Builder::new(purpose, Family::Signature)
        .role(Role::Verifier)
        .public_values(values)
        .transcript(commands)
        .try_build()
        .expect("every canonical container table is compile time checked")
}

/// compile one canonical prover container
fn canonical_prover(
    purpose: Purpose,
    values: Vec<PublicValue>,
    commands: Vec<Command>,
) -> Multiproof {
    Builder::new(purpose, Family::Signature)
        .role(Role::Prover)
        .public_values(values)
        .transcript(commands)
        .try_build()
        .expect("every canonical container table is compile time checked")
}

/// the canonical genesis verifier: the genesis lock of one ceremony
///
/// The byte string of the ephemeral public key is the only dynamic slot.
/// The container carries the `check_combined_signature_verify` step over
/// the VLAD, and the detached check of the genesis entry proof over one
/// challenge, so a valid genesis entry passes with `Success(0)`.
///
/// # Panics
///
/// The table is compile time checked, and no canonical name can reject.
#[must_use]
pub fn genesis_verifier(ephemeral_public_key: &[u8]) -> Multiproof {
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
            squeeze_length(),
        ],
        vec![
            push(0),
            push(1),
            push(2),
            check_combined_verify(),
            push(3),
            push(4),
            push(5),
            absorb(),
            push(6),
            push(7),
            squeeze(),
            push(2),
            check_detached(),
        ],
    )
}

/// the canonical genesis prover: the entry-authorization proof of the
/// genesis ceremony
///
/// The prover absorbs the `/entry` value of the staged genesis entry
/// under the label `entry`, squeezes one 64-octet challenge, and signs
/// with the ephemeral key that the handle names.
///
/// # Panics
///
/// The table is compile time checked, and no canonical name can reject.
#[must_use]
pub fn genesis_prover(ephemeral_handle: &[u8]) -> Multiproof {
    entry_absorption_prover(ephemeral_handle)
}

/// the canonical prover of the standing entry-authorization lock
///
/// The prover absorbs the `/entry` value of the staged entry under the
/// label `entry`, squeezes the same challenge as its verifier, and signs
/// with the event-signer key that the handle names. The provider of the
/// producer maps that handle to the key it holds, so the primary key and
/// the recovery threshold key share one handle form.
///
/// # Panics
///
/// The table is compile time checked, and no canonical name can reject.
#[must_use]
pub fn entry_authorization_prover(event_signer_handle: &[u8]) -> Multiproof {
    entry_absorption_prover(event_signer_handle)
}

/// the shared table of the entry-absorption provers
fn entry_absorption_prover(handle: &[u8]) -> Multiproof {
    canonical_prover(
        Purpose::EventAuthorization,
        vec![
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            squeeze_length(),
            bytes_value(handle),
        ],
        vec![
            push(0),
            push(1),
            absorb(),
            push(2),
            push(3),
            squeeze(),
            push(4),
            sign(),
        ],
    )
}

/// the canonical prover of the key-publication lock
///
/// The prover absorbs the `/ctx/entry/body` value and the published key,
/// squeezes the same challenge as its verifier, and signs with the key
/// that the handle names. The handle is the canonical byte form of the
/// published key.
///
/// # Panics
///
/// The table is compile time checked, and no canonical name can reject.
#[must_use]
pub fn key_publication_prover(published_key_handle: &[u8]) -> Multiproof {
    canonical_prover(
        Purpose::KeyPublication,
        vec![
            bytes_value(b"entry"),
            reference("/ctx/entry/body"),
            bytes_value(b"key"),
            reference("key"),
            bytes_value(b"sign-message"),
            squeeze_length(),
            bytes_value(published_key_handle),
        ],
        vec![
            push(0),
            push(1),
            absorb(),
            push(2),
            push(3),
            absorb(),
            push(4),
            push(5),
            squeeze(),
            push(6),
            sign(),
        ],
    )
}

/// run one prover container and return the proof data
///
/// A prover container of the entry-authorization kind takes no context
/// path, and a prover container of the key-publication kind takes the
/// name-path of the published key. Any other role rejects.
///
/// # Errors
///
/// Returns [`EvalError`] for every unresolved reference, every stack
/// violation, and every check that the interpreter rejects.
pub fn prove<C: CryptoProvider>(
    prover: &Multiproof,
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
    context_path: Option<&str>,
) -> Result<Vec<u8>, EvalError> {
    let mut stack = Stack::new();
    let outcome = if let Some(context_path) = context_path {
        let mut context = KeyPublicationContext::new(
            &mut stack,
            committed,
            proposed,
            entry,
            prover,
            context_path,
            provider,
        );
        context.evaluate()?
    } else {
        let mut context =
            EntryContext::new(&mut stack, committed, proposed, entry, prover, provider);
        context.evaluate()?
    };
    match outcome {
        EvalOutcome::Proof(bytes) => Ok(bytes),
        EvalOutcome::Verified(_) => Err(EvalError::RoleMismatch),
    }
}

/// run one verifier container and return the check count of its pass
///
/// A verifier container of the entry-authorization kind takes no context
/// path, and a verifier container of the key-publication kind takes the
/// name-path of the published key as its context path. Any other role
/// rejects.
///
/// # Errors
///
/// Returns [`EvalError`] for every unresolved reference, every stack
/// violation, and every check that the interpreter rejects.
pub fn verify_lock<C: CryptoProvider>(
    entry_lock: &Multiproof,
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
    context_path: Option<&str>,
) -> Result<Option<CheckCount>, EvalError> {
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
        );
        context.evaluate()?
    } else {
        let mut context =
            EntryContext::new(&mut stack, committed, proposed, entry, entry_lock, provider);
        context.evaluate()?
    };
    match outcome {
        EvalOutcome::Verified(count) => Ok(count),
        EvalOutcome::Proof(_) => Err(EvalError::RoleMismatch),
    }
}

/// run the genesis lock of the VLAD over one proposed genesis entry
///
/// The verifier binds the names `/ctx/vlad/multisig` and
/// `/ctx/container` to the VLAD and the container the lock carries.
///
/// # Errors
///
/// Returns [`EvalError`] for every unresolved reference, every stack
/// violation, and every check that the interpreter rejects.
pub fn verify_genesis_lock<C: CryptoProvider>(
    genesis: &Multiproof,
    vlad_multisig: &[u8],
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
) -> Result<Option<CheckCount>, EvalError> {
    let mut stack = Stack::new();
    let mut context = GenesisContext::new(
        &mut stack,
        committed,
        proposed,
        entry,
        genesis,
        vlad_multisig.to_vec(),
        provider,
    );
    match context.evaluate()? {
        EvalOutcome::Verified(count) => Ok(count),
        EvalOutcome::Proof(_) => Err(EvalError::RoleMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        entry_authorization_prover, genesis_prover, genesis_verifier, key_publication_prover,
        ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK,
    };
    use crate::proof::{Family, Multiproof, Purpose};
    use multi_proof::{PublicValue, Role};

    /// the command tags of one container
    fn tags_of(container: &Multiproof) -> Vec<u64> {
        container
            .transcript()
            .commands()
            .iter()
            .map(|command| command.tag())
            .collect()
    }

    /// the standing entry-authorization lock carries the verifier role,
    /// the event-authorization purpose, two detached checks, and the
    /// seven public values of its table
    #[test]
    fn test_entry_authorization_lock() {
        let lock = &*ENTRY_AUTHORIZATION_LOCK;
        assert_eq!(lock.role(), Role::Verifier);
        assert_eq!(lock.purpose(), &Purpose::EventAuthorization);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 7);
        assert_eq!(
            tags_of(lock),
            vec![0, 0, 0, 5, 0, 0, 6, 3, 3, 0, 14, 1, 0, 14]
        );
    }

    /// the canonical key-publication lock carries the key-publication
    /// purpose and one detached check over the relative names
    #[test]
    fn test_key_publication_lock() {
        let lock = &*KEY_PUBLICATION_LOCK;
        assert_eq!(lock.role(), Role::Verifier);
        assert_eq!(lock.purpose(), &Purpose::KeyPublication);
        assert_eq!(lock.family(), &Family::Signature);
        assert_eq!(lock.public_values().len(), 7);
        assert_eq!(tags_of(lock), vec![0, 0, 0, 5, 0, 0, 5, 0, 0, 6, 0, 14]);
    }

    /// the genesis verifier carries the combined-signature verify form
    /// and the detached check of the genesis entry proof
    #[test]
    fn test_genesis_verifier() {
        let verifier = genesis_verifier(&[9u8; 32]);
        assert_eq!(verifier.role(), Role::Verifier);
        assert_eq!(verifier.purpose(), &Purpose::EventAuthorization);
        assert_eq!(verifier.family(), &Family::Signature);
        assert_eq!(verifier.public_values().len(), 8);
        assert_eq!(
            tags_of(&verifier),
            vec![0, 0, 0, 13, 0, 0, 0, 5, 0, 0, 6, 0, 14]
        );
    }

    /// every canonical prover ends in one sign over one squeeze of the
    /// entry absorption of its verifier
    #[test]
    fn test_entry_absorption_provers() {
        let prover = entry_authorization_prover(&[7u8; 16]);
        assert_eq!(prover.role(), Role::Prover);
        assert_eq!(prover.public_values().len(), 5);
        assert_eq!(tags_of(&prover), vec![0, 0, 5, 0, 0, 6, 0, 8]);

        let genesis = genesis_prover(&[7u8; 16]);
        assert_eq!(tags_of(&genesis), tags_of(&prover));
    }

    /// the canonical key-publication prover absorbs the entry body and
    /// the published key, and signs with the published handle
    #[test]
    fn test_key_publication_prover() {
        let prover = key_publication_prover(&[7u8; 16]);
        assert_eq!(prover.role(), Role::Prover);
        assert_eq!(prover.public_values().len(), 7);
        assert_eq!(tags_of(&prover), vec![0, 0, 5, 0, 0, 5, 0, 0, 6, 0, 8]);
    }

    /// the squeeze length of every table is the canonical varuint of 64
    #[test]
    fn test_squeeze_length_value() {
        let lock = &*ENTRY_AUTHORIZATION_LOCK;
        let bytes = match lock.public_values().get(4) {
            Some(PublicValue::Bytes(bytes)) => bytes.clone(),
            other => panic!("the squeeze length sits at index four: {other:?}"),
        };
        assert_eq!(bytes, vec![0x40]);
    }
}
