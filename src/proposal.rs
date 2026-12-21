// SPDX-License-Identifier: Apache-2.0

//! The acceptance gate of a proposed entry, and the rule sets the
//! verification pass shares with the builder
//!
//! The decision rule of the gate evaluates one proposed entry against one
//! governing binding list, the `locks` list of the previous entry. Every
//! run of the entry reads the state and the bindings before the entry, so
//! a new binding cannot approve its own installation. The rules, in the
//! order the specification fixes:
//!
//! 1. The governing bindings are the `locks` list of the previous entry,
//!    and the genesis entry reads the genesis lock of the VLAD message as
//!    the binding at `/`.
//! 2. The collection of a target path is each binding whose path is the
//!    root, a folder above the target, or the target itself. An op on the
//!    target and a binding change at the target take the same collection.
//! 3. The binding at `/` sits in every collection: a binding list with no
//!    binding at `/` rejects, and the binding at `/` carries the
//!    `EventAuthorization` purpose and a grant.
//! 4. The binding at `/` runs one time per entry, over the entire entry,
//!    with the proof `entry`. Every other binding of a collection runs
//!    one time per target, with the proof `op/<i>/lock/<j>`,
//!    `bind/<k>/lock/<j>`, or `unbind/<k>/lock/<j>`.
//! 5. Each collection holds a grant, because the binding at `/` is a
//!    grant. The check stays explicit in `check_binding_list`.
//! 6. A grant is a lock whose verifier transcript carries at least one
//!    signature, threshold, or possession check ([grant check](crate::lock::is_grant)).
//! 7. An op that writes a public `Multikey` under `/keys/` needs the
//!    possession proof `op/<i>/possession`, whose challenge the entry
//!    body and the op index derive.
//! 8. The removal of the binding at `/` rejects, and a replacement
//!    follows rule 3.
//! 9. The exact-proofs rule: `Entry.proofs` holds exactly the proof
//!    names the runs of the entry require.
//! 10. The order of the runs does not change the decision, and the
//!     verification report lists the results from the target to `/`.
//!
//! The [`gate`] is the structural pre-check of one proposed entry
//! against one committed state and one governing list: it applies the
//! entry's ops to a copy of the committed state, computes the required
//! runs, and applies rules 3, 7, and 9. The gate runs no proof run: the
//! verification pass of the log runs the lock programs over a connected
//! provider, and the gate holds the structural duties alone.

use crate::entry::Entry;
use crate::error::{LogError, ProposalError};
use crate::key::Key;
use crate::lock::{LockBinding, ProofName};
use crate::op::Op;
use crate::pairs::Kvp;
use crate::proof::{Multiproof, Purpose};
use crate::value::Value;
use multi_codec::Codec;
#[cfg(feature = "multiformats")]
use multi_sig::Multisig;
#[cfg(feature = "multiformats")]
use multi_trait::TryDecodeFrom;
use multi_util::CodecInfo;
use multi_vlad::Vlad;
use std::collections::BTreeSet;

/// the proof run the decision rule requires over one target
///
/// The run carries the proof name of the run, the governing binding index
/// the run evaluates, and the op index of an op target, and nothing on a
/// binding-change target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RequiredRun {
    /// the proof name of the run
    pub name: ProofName,
    /// the position of the governing binding the run evaluates
    pub binding: usize,
    /// the position of the op target, and nothing on a binding-change
    /// target
    pub op: Option<usize>,
}

/// the lock runs of one entry
///
/// The verification pass of the log runs one context of the interpreter
/// over every run: the authorization run of the binding at `/`, every op
/// and binding run of the governing bindings, and the direct possession
/// check of every key-writing op.
pub(crate) struct Runs {
    /// the entry-authorization run of the entry
    pub authorization: RunAuthority,
    /// the op and binding runs of the governing bindings, in ascending
    /// proof-name order
    pub bindings: Vec<RequiredRun>,
    /// the op positions of the possession proofs, in op order
    pub possessions: Vec<usize>,
}

/// the entry-authorization lock an entry runs
pub(crate) enum RunAuthority {
    /// the lock of the binding at `/` of the governing list
    Authorization(Multiproof),
    /// the genesis lock of the VLAD, decoded from the VLAD's message,
    /// with the byte string of the VLAD's inner multisig the combined
    /// check binds at `/ctx/vlad/multisig`. A genesis entry runs the
    /// pair and its binding list carries the same lock at `/`
    Genesis(Multiproof, Vec<u8>),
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
pub(crate) fn vlad_multisig_bytes(vlad_bytes: &[u8]) -> Result<Vec<u8>, crate::Error> {
    #[cfg(feature = "vbare")]
    if crate::wire::is_sealed_header(vlad_bytes) {
        let vlad =
            <Vlad as multi_util::serde::vbare::VbareValue>::open(vlad_bytes).map_err(|why| {
                LogError::VerifyFailed {
                    msg: format!("the VLAD wire form carries no decodable inner multisig: {why}"),
                    seqno: None,
                    entry_link: None,
                }
            })?;
        // the sealed body of the VLAD carries the sealed bytes of its
        // inner multisig, which the genesis lock binds verbatim
        return Ok(multi_util::serde::vbare::VbareValue::seal(vlad.multisig()));
    }
    #[cfg(feature = "multiformats")]
    {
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
    #[cfg(not(feature = "multiformats"))]
    {
        // the sealed build carries the sealed VLAD form alone, whose
        // sealed header led the first read of this function
        Err(LogError::VerifyFailed {
            msg: "the VLAD wire form carries no sealed header".to_string(),
            seqno: None,
            entry_link: None,
        }
        .into())
    }
}

/// whether one binding path sits in the collection of one target path
///
/// The collection of a target path carries the target itself, and every
/// folder above the target. The binding at the root joins every
/// collection on the same rule, and the run set treats it separately,
/// because the binding at `/` runs one time per entry.
///
#[must_use]
pub(crate) fn in_collection(target: &Key, holder: &Key) -> bool {
    target == holder || (holder.is_branch() && target.as_str().starts_with(holder.as_str()))
}

/// the op of one entry whose target writes a public `Multikey` under
/// `/keys/`, and its path
///
/// A key publication is an update op whose written value decodes as one
/// public `Multikey` on a path under `/keys/`: the possession rule binds
/// every such op, and the keys rule binds every other op under `/keys/`.
///
#[must_use]
pub(crate) fn key_publication(op: &Op) -> Option<&Key> {
    let Op::Update(path, value) = op else {
        return None;
    };
    if !under_keys_path(path) {
        return None;
    }
    let Value::Data(blob) = value else {
        return None;
    };
    let Ok(key) = crate::serde::decode_multikey(blob.as_slice()) else {
        return None;
    };
    if is_private_codec(key.codec()) {
        return None;
    }
    Some(path)
}

/// the op positions of the possession proofs, in op order
#[must_use]
pub(crate) fn possession_targets(ops: &[Op]) -> Vec<usize> {
    ops.iter()
        .enumerate()
        .filter_map(|(index, op)| key_publication(op).map(|_| index))
        .collect()
}

/// whether one name path sits under the `/keys/` prefix
///
/// The path `/keys` itself counts as under the prefix, and every path
/// with the prefix counts, so the keys rule governs the whole tree.
#[must_use]
fn under_keys_path(path: &Key) -> bool {
    let name = path.as_str();
    name == "/keys" || name.starts_with("/keys/")
}

/// whether one key codec carries private key material
///
/// The multicodec table names every private key codec with a priv form
/// in its name, and no public codec carries one, so the name decides
/// the private form.
#[must_use]
fn is_private_codec(codec: Codec) -> bool {
    codec.as_str().contains("priv")
}

/// the keys rule of the staged operations
///
/// An update whose value decodes as a `Multikey` must have its path
/// under `/keys/`, and an update under `/keys/` must carry a public
/// `Multikey` value. A delete under `/keys/` takes no value, and the
/// rule binds no delete.
///
/// # Errors
///
/// Reports [`ProposalError::MultikeyOutsideKeysPath`],
/// [`ProposalError::KeysPathNotMultikey`], and
/// [`ProposalError::KeysPathPrivateKey`].
///
pub(crate) fn check_keys_rule(ops: &[Op]) -> Result<(), crate::Error> {
    for op in ops {
        let Op::Update(path, value) = op else {
            continue;
        };
        let Value::Data(blob) = value else {
            if under_keys_path(path) {
                return Err(ProposalError::KeysPathNotMultikey {
                    path: path.to_string(),
                }
                .into());
            }
            continue;
        };
        let Ok(key) = crate::serde::decode_multikey(blob.as_slice()) else {
            if under_keys_path(path) {
                return Err(ProposalError::KeysPathNotMultikey {
                    path: path.to_string(),
                }
                .into());
            }
            continue;
        };
        if under_keys_path(path) {
            if is_private_codec(key.codec()) {
                return Err(ProposalError::KeysPathPrivateKey {
                    path: path.to_string(),
                }
                .into());
            }
        } else {
            // any multikey value, private or public, sits under /keys/,
            // where the keys rule and the possession rule govern it
            return Err(ProposalError::MultikeyOutsideKeysPath {
                path: path.to_string(),
            }
            .into());
        }
    }
    Ok(())
}

/// the required runs of one decision rule application
///
/// The runs, in ascending proof-name order: the run of governing binding
/// `j` for every op target whose path the binding's path governs, the
/// same for the added or replaced bindings of the new list, and the same
/// for the removed bindings the new list carries not. The binding at `/`
/// runs one time per entry, so every per-target run skips it.
///
#[must_use]
pub(crate) fn required_runs(
    ops: &[Op],
    governing: &[LockBinding],
    new: &[LockBinding],
) -> Vec<RequiredRun> {
    let mut runs: Vec<RequiredRun> = Vec::new();
    // one run per op target and per governing binding of its collection
    for (index, op) in ops.iter().enumerate() {
        let path = op.path();
        for (at, binding) in governing.iter().enumerate() {
            if is_root_path(binding.path()) || !in_collection(path, binding.path()) {
                continue;
            }
            runs.push(RequiredRun {
                name: ProofName::op_lock(index, at),
                binding: at,
                op: Some(index),
            });
        }
    }
    // one run per added or replaced binding and per governing binding of
    // its collection
    for (added, binding) in new.iter().enumerate() {
        let path = binding.path();
        if is_root_path(path) {
            continue;
        }
        for (at, governing_binding) in governing.iter().enumerate() {
            if is_root_path(governing_binding.path())
                || !in_collection(path, governing_binding.path())
            {
                continue;
            }
            runs.push(RequiredRun {
                name: ProofName::bind_lock(added, at),
                binding: at,
                op: None,
            });
        }
    }
    // one run per removed binding and per governing binding of its
    // collection
    for (removed, binding) in governing.iter().enumerate() {
        let path = binding.path();
        if is_root_path(path) {
            continue;
        }
        if new.iter().any(|standing| standing.path() == path) {
            continue;
        }
        for (at, governing_binding) in governing.iter().enumerate() {
            if is_root_path(governing_binding.path())
                || !in_collection(path, governing_binding.path())
            {
                continue;
            }
            runs.push(RequiredRun {
                name: ProofName::unbind_lock(removed, at),
                binding: at,
                op: None,
            });
        }
    }
    runs.sort_by(|one, other| one.name.cmp(&other.name));
    runs
}

/// whether one path names the root of the namespace
fn is_root_path(path: &Key) -> bool {
    path == &Key::default()
}

/// the binding list checks of rule 3 and rule 8
///
/// A binding list carries the binding at `/`, whose lock carries the
/// `EventAuthorization` purpose and a grant. The genesis entry installs
/// the genesis lock of the VLAD at `/`, whose content address the
/// binding must carry, because a foreign root lock would approve its own
/// installation.
///
/// # Errors
///
/// Reports [`ProposalError::MissingRootBinding`],
/// [`ProposalError::RootBindingNotEventAuthorization`],
/// [`ProposalError::RootBindingNotGrant`], and
/// [`ProposalError::RootNotGenesisLock`].
///
pub(crate) fn check_binding_list(
    entry: &Entry,
    genesis_lock: Option<&Multiproof>,
) -> Result<(), crate::Error> {
    let root = Key::default();
    let Some(root_binding) = entry.locks().iter().find(|binding| binding.path() == &root) else {
        return Err(ProposalError::MissingRootBinding.into());
    };
    let lock = root_binding.lock();
    if lock.purpose() != &Purpose::EventAuthorization {
        return Err(ProposalError::RootBindingNotEventAuthorization.into());
    }
    if !crate::lock::is_grant(lock) {
        return Err(ProposalError::RootBindingNotGrant.into());
    }
    if let Some(genesis) = genesis_lock
        && lock != genesis
    {
        return Err(ProposalError::RootNotGenesisLock.into());
    }
    Ok(())
}

/// the grant check of every collection (rules 5 and 7)
///
/// Every collection of the gate carries a grant: the collection of each
/// op target and of each added or removed binding holds at least one
/// binding whose lock carries a grant, because the binding at `/` sits in
/// every collection and the check stays explicit in the code.
///
/// # Errors
///
/// Reports [`ProposalError::RootBindingNotGrant`] for a collection that
/// holds no grant.
///
pub(crate) fn check_collection_grants(
    ops: &[Op],
    governing: &[LockBinding],
    new: &[LockBinding],
) -> Result<(), crate::Error> {
    let grants: Vec<bool> = governing
        .iter()
        .map(|binding| crate::lock::is_grant(binding.lock()))
        .collect();
    let collection = |target: &Key| -> bool {
        grants
            .iter()
            .enumerate()
            .any(|(at, grant)| *grant && in_collection(target, governing[at].path()))
    };
    for op in ops {
        if !collection(op.path()) {
            return Err(ProposalError::RootBindingNotGrant.into());
        }
    }
    for binding in new {
        if !collection(binding.path()) {
            return Err(ProposalError::RootBindingNotGrant.into());
        }
    }
    Ok(())
}

/// the exact-proofs rule of rule 9
///
/// `Entry.proofs` holds exactly the proof names the decision rule
/// requires: the `entry` run, the op and binding runs of the governing
/// bindings, and the possession proof of every key-writing op.
///
/// # Errors
///
/// Reports [`ProposalError::MissingProof`] for a required name the entry
/// carries not, and [`ProposalError::ExtraProof`] for a carried name the
/// rule does not require.
///
pub(crate) fn check_exact_proofs(
    entry: &Entry,
    governing: &[LockBinding],
) -> Result<(), crate::Error> {
    let mut required = BTreeSet::new();
    for run in required_runs(entry.ops(), governing, entry.locks()) {
        required.insert(run.name);
    }
    for index in possession_targets(entry.ops()) {
        required.insert(ProofName::op_possession(index));
    }
    required.insert(ProofName::entry());
    for name in entry.proof_names() {
        if !required.contains(name) {
            return Err(ProposalError::ExtraProof {
                name: name.to_string(),
            }
            .into());
        }
    }
    for name in &required {
        if !entry.proof_names().any(|carried| carried == name) {
            return Err(ProposalError::MissingProof {
                name: name.to_string(),
            }
            .into());
        }
    }
    Ok(())
}

/// resolve the lock runs of one entry over one governing list
///
/// The authorization run is the lock of the governing binding at `/`, or
/// the genesis lock of the VLAD on a genesis entry, and the binding runs
/// and possession targets follow the rules above.
///
/// # Errors
///
/// Reports the VLAD decode failures of a genesis entry, and
/// [`LogError::VerifyFailed`] for a governing list that carries no
/// binding at the root for a normal entry.
///
pub(crate) fn resolve_runs(entry: &Entry, governing: &[LockBinding]) -> Result<Runs, crate::Error> {
    let authorization = if entry.is_genesis() {
        let vlad_wire = entry.vlad_bytes();
        // the VLAD of the entry decodes in the entry's own form: the form
        // record of the decoded entry carries the wire form its bytes used,
        // so the decode of a vbare entry reads the sealed VLAD of that form
        // in every build, and the decode never rides the build default
        let vlad = match entry.wire_form() {
            #[cfg(feature = "multiformats")]
            crate::wire::WireForm::Multiformats => {
                let (vlad, tail) = Vlad::try_decode_from(vlad_wire.as_slice()).map_err(|why| {
                    LogError::VerifyFailed {
                        msg: format!("the genesis entry carries no decodable VLAD: {why}"),
                        seqno: Some(entry.seqno().as_u64()),
                        entry_link: Some(entry.address().clone()),
                    }
                })?;
                if !tail.is_empty() {
                    return Err(LogError::VerifyFailed {
                        msg: "the genesis entry carries bytes after its VLAD".to_string(),
                        seqno: Some(entry.seqno().as_u64()),
                        entry_link: Some(entry.address().clone()),
                    }
                    .into());
                }
                vlad
            }
            #[cfg(feature = "vbare")]
            crate::wire::WireForm::Vbare => <Vlad as multi_util::serde::vbare::VbareValue>::open(
                vlad_wire.as_slice(),
            )
            .map_err(|why| LogError::VerifyFailed {
                msg: format!("the genesis entry carries no decodable VLAD: {why}"),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?,
        };
        let genesis = crate::wire::container_from_message(vlad.message()).map_err(|why| {
            LogError::VerifyFailed {
                msg: format!("the genesis lock of the VLAD does not decode: {why}"),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            }
        })?;
        RunAuthority::Genesis(genesis, vlad_multisig_bytes(&vlad_wire)?)
    } else {
        let root = Key::default();
        let lock = governing
            .iter()
            .find(|binding| binding.path() == &root)
            .map(|binding| binding.lock().clone())
            .ok_or_else(|| LogError::VerifyFailed {
                msg: "the governing list carries no binding at the root".to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        RunAuthority::Authorization(lock)
    };
    Ok(Runs {
        authorization,
        bindings: required_runs(entry.ops(), governing, entry.locks()),
        possessions: possession_targets(entry.ops()),
    })
}

/// the structural acceptance gate of one proposed entry
///
/// The gate applies the entry's ops to a copy of the committed state,
/// resolves the runs the decision rule requires over the governing list,
/// applies the binding-list checks of rule 3 and rule 8, and applies the
/// exact-proofs rule of rule 9. A proposal the gate accepts is
/// structurally admissible: the log's verification pass is the pass that
/// runs the lock programs over a connected provider.
///
/// The first entry a site proposes is the genesis entry, and the gate
/// resolves its authorization from the VLAD the entry identifies, and
/// holds its root binding to the genesis lock.
///
/// # Errors
///
/// Reports the KVP op-application failure, and the rule rejections of
/// `check_keys_rule`, `resolve_runs`, `check_binding_list`, and
/// `check_exact_proofs`.
///
pub fn gate(entry: &Entry, committed: &Kvp, governing: &[LockBinding]) -> Result<(), crate::Error> {
    let mut proposed = committed.clone();
    proposed
        .apply_entry_ops(entry)
        .map_err(|why| LogError::UpdateKvpFailed {
            msg: why.to_string(),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        })?;
    check_keys_rule(entry.ops())?;
    let runs = resolve_runs(entry, governing)?;
    let genesis_lock = if entry.is_genesis() {
        match &runs.authorization {
            RunAuthority::Genesis(lock, _) => Some(lock),
            RunAuthority::Authorization(_) => None,
        }
    } else {
        None
    };
    check_binding_list(entry, genesis_lock)?;
    check_collection_grants(entry.ops(), governing, entry.locks())?;
    check_exact_proofs(entry, governing)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{RequiredRun, in_collection, key_publication, required_runs};
    use crate::engine::{LockInstruction, PlogEngine};
    use crate::error::ProposalError;
    use crate::key::Key;
    use crate::lock::LockBinding;
    use crate::op::Op;
    use crate::proof::{Family, Multiproof, Purpose};
    use crate::value::Value;
    use multi_key::{Builder as MultikeyBuilder, Multikey};
    use multi_proof::PublicValue;
    use multi_transcript::ValueIndex;
    use multi_util::CodecInfo;

    /// the two byte values the verifier pushes of the test locks reach
    fn test_values() -> Vec<PublicValue> {
        vec![
            PublicValue::Bytes(vec![0x01]),
            PublicValue::Bytes(vec![0x02]),
        ]
    }

    /// one plain event-authorization lock over one verifier transcript
    fn test_lock(instructions: Vec<LockInstruction>) -> Multiproof {
        multi_proof::Builder::<Purpose, Family, PlogEngine>::engine(
            Purpose::EventAuthorization,
            Family::Signature,
        )
        .public_values(test_values())
        .verifier(instructions)
        .try_build()
        .expect("the test lock builds")
    }

    /// one event-authorization lock that holds a grant: one signature
    /// check over two key slots
    fn grant_lock() -> Multiproof {
        test_lock(vec![
            LockInstruction::Push(ValueIndex::new(0)),
            LockInstruction::Push(ValueIndex::new(0)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::CheckCombinedSignature,
        ])
    }

    /// one op of the test that updates one path with one nil value
    fn update(path: &str) -> Op {
        Op::Update(
            Key::try_from(path).expect("the test path builds"),
            Value::Nil,
        )
    }

    /// one binding of the test on one path with one lock
    fn binding(path: &str, lock: Multiproof) -> LockBinding {
        LockBinding::new(Key::try_from(path).expect("the test path builds"), lock)
            .expect("the test binding builds")
    }

    /// the proof names of one required-run list
    fn names(runs: &[RequiredRun]) -> Vec<String> {
        runs.iter()
            .map(|run| String::from(run.name.as_str()))
            .collect()
    }

    /// the collection of a target path holds the folder bindings above
    /// the target and the target itself, and no sibling
    #[test]
    fn test_the_collection_of_a_target_governs_root_to_leaf() {
        let a = Key::try_from("/a/").expect("the path builds");
        let ab = Key::try_from("/a/b/").expect("the path builds");
        let abc = Key::try_from("/a/b/c").expect("the path builds");
        let b = Key::try_from("/b").expect("the path builds");
        // a lock at /a governs /a/b/c and does not govern /b
        assert!(in_collection(&abc, &a));
        assert!(in_collection(&abc, &ab));
        assert!(!in_collection(&b, &a));
        assert!(!in_collection(&ab, &b));
        // the root governs every path
        assert!(in_collection(&abc, &Key::default()));
        assert!(in_collection(&Key::default(), &Key::default()));
    }

    /// one op run of the governing bindings for the target op and the
    /// binding changes of the new list
    #[test]
    fn test_required_runs_follow_the_collections() {
        let root = binding(
            "/",
            multi_proof::Builder::<Purpose, Family, PlogEngine>::engine(
                Purpose::EventAuthorization,
                Family::Signature,
            )
            .public_values(test_values())
            .verifier(vec![
                LockInstruction::Push(ValueIndex::new(0)),
                LockInstruction::Push(ValueIndex::new(1)),
                LockInstruction::CheckEqVerify,
            ])
            .try_build()
            .expect("the root lock builds"),
        );
        let folder = binding("/keys/", grant_lock());
        let governing = vec![root.clone(), folder.clone()];
        // one op under the folder, one op outside it
        let ops = vec![update("/keys/delegated/one"), update("/data")];
        let new = vec![root, folder, binding("/keys/delegated", grant_lock())];
        let runs = required_runs(&ops, &governing, &new);
        // the re-declared folder binding runs, and the names ascend
        let expect = vec!["bind/1/lock/1", "bind/2/lock/1", "op/0/lock/1"];
        assert_eq!(names(&runs), expect);
    }

    /// one run of the removed binding for the removal of a path, and no
    /// run for the binding at the root
    #[test]
    fn test_required_runs_cover_removals_and_skip_the_root() {
        let root = binding(
            "/",
            multi_proof::Builder::<Purpose, Family, PlogEngine>::engine(
                Purpose::EventAuthorization,
                Family::Signature,
            )
            .public_values(test_values())
            .verifier(vec![
                LockInstruction::Push(ValueIndex::new(0)),
                LockInstruction::Push(ValueIndex::new(1)),
                LockInstruction::CheckEqVerify,
            ])
            .try_build()
            .expect("the root lock builds"),
        );
        let folder = binding("/keys/", grant_lock());
        let governing = vec![root, folder];
        // the removal of the folder binding carries no folder binding in
        // the new list, and one op inside the subtree runs the folder
        // binding too, and per-target runs skip the root
        let ops = vec![update("/keys/one")];
        let new = vec![binding(
            "/",
            multi_proof::Builder::<Purpose, Family, PlogEngine>::engine(
                Purpose::EventAuthorization,
                Family::Signature,
            )
            .public_values(test_values())
            .verifier(vec![
                LockInstruction::Push(ValueIndex::new(0)),
                LockInstruction::Push(ValueIndex::new(1)),
                LockInstruction::CheckEqVerify,
            ])
            .try_build()
            .expect("the root lock builds"),
        )];
        let runs = required_runs(&ops, &governing, &new);
        let expect = vec!["op/0/lock/1", "unbind/1/lock/1"];
        assert_eq!(names(&runs), expect);
    }

    /// one genesis application with no governing list requires no op or
    /// binding run
    #[test]
    fn test_a_genesis_application_requires_no_binding_run() {
        let ops = vec![update("/keys/one")];
        let new = vec![binding("/keys/", grant_lock())];
        let runs = required_runs(&ops, &[], &new);
        assert_eq!(names(&runs), Vec::<String>::new());
    }

    /// the keys rule of the gate holds every multikey under /keys/ and
    /// every update under /keys/ to one public multikey
    #[test]
    fn test_the_keys_rule_rejects() {
        use super::check_keys_rule;
        let public = multikey_bytes(multi_codec::Codec::Ed25519Pub);
        let private = multikey_bytes(multi_codec::Codec::Ed25519Priv);
        // one public multikey under /keys/ passes
        let ok = vec![Op::Update(
            Key::try_from("/keys/primary").expect("the path builds"),
            Value::Data(public.clone()),
        )];
        check_keys_rule(&ok).expect("the public key under /keys/ passes");
        // one public multikey outside /keys/ rejects
        let outside = vec![Op::Update(
            Key::try_from("/delegated/one").expect("the path builds"),
            Value::Data(public.clone()),
        )];
        let error = check_keys_rule(&outside).expect_err("the outside key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::MultikeyOutsideKeysPath { path })
                    if path == "/delegated/one"
            ),
            "the outside key rejects: {error:?}"
        );
        // one private multikey under /keys/ rejects
        let private_ok = vec![Op::Update(
            Key::try_from("/keys/private").expect("the path builds"),
            Value::Data(private.clone()),
        )];
        let error = check_keys_rule(&private_ok).expect_err("the private key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KeysPathPrivateKey { path })
                    if path == "/keys/private"
            ),
            "the private key rejects: {error:?}"
        );
        // one non-multikey update under /keys/ rejects
        let not_a_key = vec![Op::Update(
            Key::try_from("/keys/note").expect("the path builds"),
            Value::Str(String::from("note")),
        )];
        let error = check_keys_rule(&not_a_key).expect_err("the non-key value rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KeysPathNotMultikey { path })
                    if path == "/keys/note"
            ),
            "the non-key value rejects: {error:?}"
        );
        // one op whose value differs of the rule rejects outside /keys/
        let key_outside = vec![Op::Update(
            Key::try_from("/notes/one").expect("the path builds"),
            Value::Data(private.clone()),
        )];
        let error = check_keys_rule(&key_outside).expect_err("the outside private key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::MultikeyOutsideKeysPath { path })
                    if path == "/notes/one"
            ),
            "the outside private key rejects: {error:?}"
        );
        // one delete under /keys/ needs no value, and the rule binds it not
        let delete = vec![Op::Delete(
            Key::try_from("/keys/old").expect("the path builds"),
        )];
        check_keys_rule(&delete).expect("the delete carries no value");
    }

    /// the key publication of the gate names one public multikey update
    /// under /keys/, and no other op
    #[test]
    fn test_key_publication_names_the_public_key_updates() {
        let public = multikey_bytes(multi_codec::Codec::Ed25519Pub);
        let private = multikey_bytes(multi_codec::Codec::Ed25519Priv);
        // one public multikey update under /keys/ names the op
        let publication = Op::Update(
            Key::try_from("/keys/primary").expect("the path builds"),
            Value::Data(public.clone()),
        );
        assert!(key_publication(&publication).is_some());
        // one private multikey under /keys/ names no publication
        let private_write = Op::Update(
            Key::try_from("/keys/private").expect("the path builds"),
            Value::Data(private.clone()),
        );
        assert!(key_publication(&private_write).is_none());
        // one multikey outside /keys/ names no publication
        let outside = Op::Update(
            Key::try_from("/delegated/one").expect("the path builds"),
            Value::Data(public),
        );
        assert!(key_publication(&outside).is_none());
        // one non-key value under /keys/ names no publication
        let note = Op::Update(
            Key::try_from("/keys/note").expect("the path builds"),
            Value::Nil,
        );
        assert!(key_publication(&note).is_none());
        // one delete names no publication
        let delete = Op::Delete(Key::try_from("/keys/old").expect("the path builds"));
        assert!(key_publication(&delete).is_none());
    }

    /// the encoded multikey of one codec, from zero key bytes
    fn multikey_bytes(codec: multi_codec::Codec) -> Vec<u8> {
        let key = MultikeyBuilder::new(codec)
            .with_key_bytes(&[0u8; 32])
            .try_build()
            .expect("the test multikey builds");
        Vec::from(&key)
    }

    /// the encoded form of the test multikeys round-trips through the
    /// parse the rule runs, so the test bytes carry one real multikey
    #[test]
    fn test_the_test_multikeys_decode() {
        let public = multikey_bytes(multi_codec::Codec::Ed25519Pub);
        let key = Multikey::try_from(public.as_slice()).expect("the public multikey decodes");
        assert_eq!(key.codec(), multi_codec::Codec::Ed25519Pub);
        let private = multikey_bytes(multi_codec::Codec::Ed25519Priv);
        let key = Multikey::try_from(private.as_slice()).expect("the private multikey decodes");
        assert_eq!(key.codec(), multi_codec::Codec::Ed25519Priv);
        assert!(super::is_private_codec(key.codec()));
    }

    /// the exact-proofs rule rejects the extra name the rule requires
    /// not, over the set-of-one entry the genesis ceremony publishes
    #[test]
    fn test_the_exact_proofs_rule_rejects_one_extra_name() {
        use crate::lock::ProofName;

        // the genesis entry carries exactly its published proofs, whose
        // required set the rule computes over its own binding list
        let set = crate::genesis::run(2, 3, &mut rand_010::rng()).expect("the ceremony runs");
        let mut entry = set.genesis_entry.clone();
        let governing: Vec<LockBinding> = entry.locks().to_vec();
        super::check_exact_proofs(&entry, &governing).expect("the carried set satisfies the rule");
        // the extra in-range name of the op run of the root binding, which
        // the rule requires not, and the rule rejects it
        let extra = ProofName::parse("op/0/lock/0").expect("the extra name parses");
        entry.insert_proof(extra, Vec::from([0x01u8]));
        let rejected = super::check_exact_proofs(&entry, &governing);
        assert!(
            matches!(
                &rejected,
                Err(crate::Error::Proposal(ProposalError::ExtraProof { name }))
                    if name == "op/0/lock/0",
            ),
            "the extra name rejects at the exact-proofs rule: {rejected:?}",
        );
    }
}
