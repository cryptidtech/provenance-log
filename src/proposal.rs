// SPDX-License-Identifier: Apache-2.0

//! The acceptance gate of a proposed entry, and the shared lock
//! resolution the verification pass runs
//!
//! A proposed entry carries its authorization containers inside its own
//! `Entry.locks` list, and the states the entry evaluates bind those
//! containers by their content addresses: the committed `/entry` node
//! binds the standing entry-authorization lock, and every node a
//! key-publishing op lands on binds its leaf lock. The resolver of this
//! module finds, for each evaluated lock, the carried container whose
//! content address the state names, and applies the lock rules of the
//! provenance-log specification to the containers it found.
//!
//! The lock rules are the ones the specification fixes for every lock an
//! entry evaluates:
//!
//! 1. An authorization lock of the `EventAuthorization` purpose offers a
//!    minimum of two signer paths: a plain signature check is one path,
//!    a threshold check over `n` signers is one path at `n` one and two
//!    paths at two or more, and a verify form is no path. The genesis
//!    lock of a genesis entry is exempt, because the VLAD carries it and
//!    the genesis ceremony fixes its form.
//! 2. The leaf lock of a key-publishing op has the purpose
//!    `KeyPublication`.
//!
//! A thin entry-authorization lock rejects with
//! `ProposalError::AuthorizationLockThin`, and a leaf lock
//! with a foreign purpose rejects with
//! `ProposalError::LeafPurposeNotKeyPublication`. The resolver reports
//! every state binding the entry leaves unresolved with
//! `ProposalError::MissingEvaluatedLock`, and the exact-set rule of
//! the locks rule rejects a carried container the entry does not
//! evaluate with `ProposalError::ExtraEvaluatedLock`.
//!
//! The [`gate`] is the structural pre-check of one proposed entry
//! against one committed state: it applies the entry's ops to a copy of
//! the committed state, runs the resolution and the exact-set rule, and
//! reports the first rejection. The gate runs no proof run: the
//! verification pass of the log runs the lock programs over a connected
//! provider, and the gate holds the structural duties alone.

use crate::Key;
use crate::engine::LockInstruction;
use crate::entry::Entry;
use crate::error::{LogError, ProposalError};
use crate::node::LockAddress;
use crate::op::Op;
use crate::pairs::Kvp;
use crate::proof::{Multiproof, Purpose};
use crate::value::Value;
use multi_codec::Codec;
use multi_key::Multikey;
use multi_sig::Multisig;
use multi_trait::TryDecodeFrom;
use multi_vlad::Vlad;
use std::collections::BTreeSet;

/// the standing name path of the entry node
const ENTRY_NODE: &str = "/entry";

/// the lock runs of one entry
pub(crate) struct Runs {
    /// the entry-authorization run of the entry
    pub authorization: RunAuthority,
    /// one leaf run per key-publishing op, in op order
    pub leaves: Vec<LeafRun>,
}

/// the entry-authorization lock an entry runs
pub(crate) enum RunAuthority {
    /// the carried container whose content address the committed `/entry`
    /// node binds
    Authorization(Multiproof),
    /// the genesis lock of the VLAD, decoded from the VLAD's message,
    /// with the byte string of the VLAD's inner multisig the combined
    /// check binds at `/ctx/vlad/multisig`. A genesis entry runs the
    /// pair but carries it in no `Entry.locks` list
    Genesis(Multiproof, Vec<u8>),
}

/// the leaf lock of one key-publishing op
pub(crate) struct LeafRun {
    /// the canonical leaf name-path the op publishes at
    pub path: Key,
    /// the carried container whose content address the proposed state
    /// binds at the leaf path
    pub lock: Multiproof,
}

/// the canonical bytes of the inner multisig of one VLAD wire form
///
/// The wire form of a VLAD frames its inner combined multisig with the
/// VLAD sigil, and the genesis lock binds the inner multisig alone.
///
/// # Errors
///
/// Reports [`LogError::VerifyFailed`] for a VLAD wire form that does not
/// decode into a canonical inner multisig.
fn vlad_multisig_bytes(vlad_bytes: &[u8]) -> Result<Vec<u8>, crate::Error> {
    let (_, rest) = Codec::try_decode_from(vlad_bytes)?;
    let (multisig, tail) =
        Multisig::try_decode_from(rest).map_err(|why| LogError::VerifyFailed {
            msg: format!("the VLAD wire form carries no decodable inner multisig: {why}"),
            seqno: None,
            entry_link: None,
        })?;
    if !tail.is_empty() {
        return Err(LogError::VerifyFailed {
            msg: "the VLAD wire form carries bytes after its inner multisig".to_string(),
            seqno: None,
            entry_link: None,
        }
        .into());
    }
    Ok(Vec::from(&multisig))
}

/// resolve the lock runs of one entry, and apply the lock rules
///
/// The entry-authorization container is the carried member whose content
/// address the committed `/entry` node binds, and the genesis container
/// of a genesis entry is the VLAD's message. The leaf containers are the
/// carried members whose content addresses the proposed state binds at
/// the published key paths, in op order and named once per op. A key
/// publication is an update op whose written value decodes as a public
/// key: the op's lock field plays no role in that classification.
///
/// Every resolved container passes the lock rules: an `EventAuthorization`
/// container with fewer than two signer paths rejects with
/// `ProposalError::AuthorizationLockThin`, and a leaf container with a
/// foreign purpose rejects with
/// `ProposalError::LeafPurposeNotKeyPublication`. A state binding no
/// carried container resolves rejects with
/// `ProposalError::MissingEvaluatedLock`.
///
/// # Errors
///
/// Reports the errors above, and the KVP error of the entry's own
/// malformed op paths.
pub(crate) fn resolve_runs(
    entry: &Entry,
    committed: &Kvp,
    proposed: &Kvp,
) -> Result<Runs, crate::Error> {
    // the entry-authorization run
    let authorization = if entry.is_genesis() {
        let vlad_wire = entry.vlad_bytes();
        let (vlad, tail) = Vlad::try_decode_from(vlad_wire.as_slice()).map_err(|why| {
            ProposalError::MissingEvaluatedLock {
                msg: format!("the genesis entry carries no decodable VLAD: {why}"),
            }
        })?;
        if !tail.is_empty() {
            return Err(ProposalError::MissingEvaluatedLock {
                msg: "the genesis entry carries bytes after its VLAD".to_string(),
            }
            .into());
        }
        let genesis = Multiproof::try_from(vlad.message()).map_err(|why| {
            ProposalError::MissingEvaluatedLock {
                msg: format!("the genesis lock of the VLAD does not decode: {why}"),
            }
        })?;
        let vlad_multisig = vlad_multisig_bytes(&vlad_wire)?;
        RunAuthority::Genesis(genesis, vlad_multisig)
    } else {
        let entry_path = Key::try_from(ENTRY_NODE)?;
        let binding = committed.node_lock(&entry_path).ok_or_else(|| {
            ProposalError::MissingEvaluatedLock {
                msg: "the committed /entry node binds no lock".to_string(),
            }
        })?;
        let lock = carried_by_address(entry, binding)?;
        check_authorization_form(&lock)?;
        RunAuthority::Authorization(lock)
    };

    // the key publications of the entry, in op order, one run per op
    let mut leaves: Vec<LeafRun> = Vec::new();
    for op in entry.ops() {
        let Op::Update(path, update) = op else {
            continue;
        };
        // the written value decides the publication, whatever the op's
        // lock field carries
        let Some(Value::Data(blob)) = &update.value else {
            continue;
        };
        if Multikey::try_from(blob.as_slice()).is_err() {
            continue;
        }
        if leaves.iter().any(|leaf: &LeafRun| leaf.path == *path) {
            // the state binds one lock per published path, and the
            // resolution binds every op of a repeated path to the lock the
            // full proposed state holds, so the first run speaks for the
            // final binding and the later ops repeat it
            continue;
        }
        let binding =
            proposed
                .node_lock(path)
                .ok_or_else(|| ProposalError::MissingEvaluatedLock {
                    msg: format!(
                        "the proposed state binds no lock at the published path {}",
                        path.as_str()
                    ),
                })?;
        let lock = carried_by_address(entry, binding)?;
        if lock.purpose() != &Purpose::KeyPublication {
            return Err(ProposalError::LeafPurposeNotKeyPublication.into());
        }
        leaves.push(LeafRun {
            path: path.clone(),
            lock,
        });
    }

    Ok(Runs {
        authorization,
        leaves,
    })
}

/// the carried container whose content address the state names
///
/// # Errors
///
/// Reports `ProposalError::MissingEvaluatedLock` when no carried
/// member's content address matches the binding, which is both the
/// missing evaluated lock and the rejected stale lock of an entry whose
/// op rebinds the same name path.
fn carried_by_address(entry: &Entry, binding: &LockAddress) -> Result<Multiproof, crate::Error> {
    for lock in entry.locks() {
        if LockAddress::of_lock(lock)? == *binding {
            return Ok(lock.clone());
        }
    }
    Err(ProposalError::MissingEvaluatedLock {
        msg: "the entry's locks hold no container for the address the state names".to_string(),
    }
    .into())
}

/// the entry-authorization form rules of one entry-authorization lock
///
/// The rule counts the signer paths of the verifier transcript: a plain
/// signature check is one path, a threshold check over `n` signers is
/// one path at `n` one and two paths at two or more, and a verify form
/// is no path. A lock of a purpose other than `EventAuthorization`
/// passes: the rule binds the authorization locks alone.
///
/// # Errors
///
/// Reports `ProposalError::AuthorizationLockThin` for a lock that
/// offers fewer than two signer paths.
pub(crate) fn check_authorization_form(lock: &Multiproof) -> Result<(), crate::Error> {
    if lock.purpose() != &Purpose::EventAuthorization {
        return Ok(());
    }
    let paths = signer_paths(lock);
    if paths < 2 {
        return Err(ProposalError::AuthorizationLockThin { paths }.into());
    }
    Ok(())
}

/// the number of signer paths the verifier transcript of one lock offers
fn signer_paths(lock: &Multiproof) -> usize {
    lock.verifier_transcript()
        .instructions()
        .iter()
        .map(|instruction| match instruction {
            LockInstruction::CheckDetachedSignature | LockInstruction::CheckCombinedSignature => 1,
            LockInstruction::CheckThreshold(_, signers) if signers.get() <= 1 => 1,
            LockInstruction::CheckThreshold(..) => 2,
            _ => 0,
        })
        .sum()
}

/// the exact-set rule of the locks rule
///
/// `Entry.locks` holds exactly the evaluated locks: the carried member
/// set equals the set of content addresses the resolution found, with
/// the genesis lock of a genesis entry absent, because the VLAD carries
/// it and no `Entry.locks` list does.
///
/// # Errors
///
/// Reports `ProposalError::ExtraEvaluatedLock` for a carried member
/// the entry does not evaluate, and the resolution failure of an
/// unresolvable carried address.
pub(crate) fn check_carried(entry: &Entry, runs: &Runs) -> Result<(), crate::Error> {
    // the content addresses the entry evaluates
    let mut required = BTreeSet::new();
    if let RunAuthority::Authorization(lock) = &runs.authorization {
        required.insert(LockAddress::of_lock(lock)?);
    }
    for leaf in &runs.leaves {
        required.insert(LockAddress::of_lock(&leaf.lock)?);
    }
    // the content addresses the entry carries
    let mut carried = BTreeSet::new();
    for lock in entry.locks() {
        carried.insert(LockAddress::of_lock(lock)?);
    }
    // the exact-set comparison, with a named rejection per direction
    if carried.difference(&required).next().is_some() {
        let extra = carried
            .difference(&required)
            .map(LockAddress::hex)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ProposalError::ExtraEvaluatedLock {
            msg: format!("the entry carries unevaluated locks: {extra}"),
        }
        .into());
    }
    if required.difference(&carried).next().is_some() {
        let missing = required
            .difference(&carried)
            .map(LockAddress::hex)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(ProposalError::MissingEvaluatedLock {
            msg: format!("the entry carries not every evaluated lock: {missing}"),
        }
        .into());
    }
    Ok(())
}

/// the structural acceptance gate of one proposed entry
///
/// The gate applies the entry's ops to a copy of the committed state,
/// resolves the lock runs the entry evaluates over the committed and the
/// proposed state, applies the lock rules, and reports the exact-set
/// rejection of the carried containers. A proposal the gate accepts is
/// structurally admissible: the log's verification pass is the pass that
/// runs the containers over a connected provider.
///
/// The first entry a site proposes is the genesis entry, and the gate
/// resolves its authorization from the VLAD the entry identifies. The
/// `/entry` op shape rules live in the KVP store: a create, a set value,
/// or a delete on `/entry` that breaks the lock-only rule rejects in the
/// op application the gate runs.
///
/// # Errors
///
/// Reports the KVP op-application failure, and the resolution failures
/// of `resolve_runs` and `check_carried`.
pub fn gate(entry: &Entry, committed: &Kvp) -> Result<(), crate::Error> {
    let mut proposed = committed.clone();
    proposed
        .apply_entry_ops(entry)
        .map_err(|why| LogError::UpdateKvpFailed {
            msg: why.to_string(),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        })?;
    let runs = resolve_runs(entry, committed, &proposed)?;
    check_carried(entry, &runs)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_authorization_form;
    use crate::engine::{LockInstruction, PlogEngine};
    use crate::error::ProposalError;
    use crate::proof::{Family, Multiproof, Purpose};
    use multi_proof::PublicValue;
    use multi_transcript::{ThresholdMinimum, ValueIndex};

    /// the two byte values the verifier pushes of the test locks reach
    fn test_values() -> Vec<PublicValue> {
        vec![
            PublicValue::Bytes(vec![0x01]),
            PublicValue::Bytes(vec![0x02]),
        ]
    }

    /// one event-authorization lock over one verifier transcript
    fn authorization_lock(verifier: Vec<LockInstruction>) -> Multiproof {
        multi_proof::Builder::<Purpose, Family, PlogEngine>::engine(
            Purpose::EventAuthorization,
            Family::Signature,
        )
        .public_values(test_values())
        .verifier(verifier)
        .try_build()
        .expect("the test lock builds")
    }

    /// one plain signature check beside one eq-verify offers one signer
    /// path, and the rule of two rejects the thin lock
    #[test]
    fn test_one_signature_check_and_one_eq_verify_fail_the_rule_of_two() {
        let lock = authorization_lock(vec![
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(2)),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(2)),
            LockInstruction::CheckEqVerify,
        ]);
        let error = check_authorization_form(&lock).expect_err("the lock offers one path");
        assert!(
            matches!(
                error,
                crate::Error::Proposal(ProposalError::AuthorizationLockThin { paths: 1 })
            ),
            "the rule rejects one path: {error:?}"
        );
    }

    /// one threshold check over two of three signers offers two signer
    /// paths, and the rule of two accepts the lock
    #[test]
    fn test_one_threshold_with_two_of_three_passes_the_rule_of_two() {
        let (minimum, signers) =
            ThresholdMinimum::pair(2, 3).expect("two of three obeys the threshold rule");
        let lock = authorization_lock(vec![
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(2)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(2)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(2)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::CheckThreshold(minimum, signers),
        ]);
        check_authorization_form(&lock).expect("the threshold offers two paths");
    }

    /// a lock of a purpose other than event-authorization sits outside
    /// the rule, and the form check passes it
    #[test]
    fn test_a_key_publication_lock_passes_the_rule_of_two() {
        let lock = multi_proof::Builder::<Purpose, Family, PlogEngine>::engine(
            Purpose::KeyPublication,
            Family::Signature,
        )
        .public_values(test_values())
        .verifier(vec![
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(2)),
            LockInstruction::CheckDetachedSignature,
        ])
        .try_build()
        .expect("the key-publication lock builds");
        check_authorization_form(&lock).expect("the rule binds the authorization locks alone");
    }
}
