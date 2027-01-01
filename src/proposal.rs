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
//!    and the genesis entry reads the verifier-only genesis lock of the
//!    VLAD message as the binding at `/`, whose ephemeral slot key
//!    verifies the VLAD signature and whose program the gate holds to
//!    the canonical genesis table.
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
//! 7. An op that writes a public `Multikey` under `/keys/` runs the
//!    binding at `/keys` over the op, whose challenge the entry body,
//!    the op index, and the published key derive, and the governing
//!    list carries a standing `KeyPublication` binding at `/keys` when
//!    one op publishes a key. An op that writes a public KEM `Multikey`
//!    under `/kem/` publishes an encryption key: the write rides the
//!    covering bindings of its path like any op, and no possession run,
//!    because the KEM suites prove no possession the build serves. A
//!    `Multikey` value outside the two trees rejects.
//! 8. The removal of the binding at `/` rejects, and a replacement
//!    follows rule 3.
//! 9. The exact-proofs rule: `Entry.proofs` holds exactly the proof
//!    names the runs of the entry require.
//! 10. The runs follow one schedule: the op targets in entry order,
//!     then the binding changes in their order, and per target the
//!     covering bindings root first, then by binding position. The
//!     first failed run rejects the entry with the run name, and the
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
use multi_proof::PublicValue;
use multi_sig::Multisig;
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

impl RequiredRun {
    /// the path of the binding whose seat the run reads, and nothing on
    /// an op target
    ///
    /// A binding-change run reads the committed key under the path of
    /// the binding it changes, whose primary key the relative `key`
    /// name binds, so the run proves the possession of the key the
    /// binding holds before the entry applies.
    #[must_use]
    pub(crate) fn seat<'b>(
        &self,
        governing: &'b [LockBinding],
        new: &'b [LockBinding],
    ) -> Option<&'b Key> {
        if let Some(added) = self.name.bind_index() {
            return new.get(added).map(LockBinding::path);
        }
        if let Some(removed) = self.name.unbind_index() {
            return governing.get(removed).map(LockBinding::path);
        }
        None
    }
}

/// the lock runs of one entry
///
/// The verification pass of the log runs one context of the interpreter
/// over every run: the authorization run of the binding at `/`, and the
/// op and binding runs of the governing bindings, in the schedule order
/// `required_runs` computes.
pub(crate) struct Runs {
    /// the entry-authorization run of the entry
    pub authorization: RunAuthority,
    /// the op and binding runs of the governing bindings, in schedule
    /// order
    pub bindings: Vec<RequiredRun>,
}

/// the entry-authorization lock an entry runs
pub(crate) enum RunAuthority {
    /// the lock of the binding at `/` of the governing list
    Authorization(Multiproof),
    /// the verifier-only genesis lock of the VLAD, decoded from the
    /// VLAD's message and held to the canonical genesis table, the VLAD
    /// signature, and the leaf-0 rule of the identity commit before the
    /// run, with the canonical handle bytes of the ephemeral identity key
    /// the ledger seeds: the leaf the identity commit spent rides the
    /// ledger the genesis run reads. A genesis entry runs its verifier
    /// transcript, and its binding list carries the standing lock at `/`
    Genesis(Multiproof, Vec<u8>),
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
/// public `Multikey` on a path under `/keys/`: the keys rule binds every
/// such op to the standing branch binding at `/keys/`, and every other
/// op under `/keys/` too.
///
#[must_use]
pub(crate) fn key_publication(op: &Op) -> Option<&Key> {
    let Op::Update(path, value) = op else {
        return None;
    };
    if key_tree(path) != Some(KeyTree::Keys) {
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

/// the reserved key trees of the namespace
///
/// Every `Multikey` value of a log sits in one of the two trees: the
/// signing keys under `/keys/`, whose publication runs the possession
/// proof of the key, and the KEM public keys under `/kem/`, whose
/// publication rides the covering bindings of the path alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyTree {
    /// the `/keys/` tree of the signing keys
    Keys,
    /// the `/kem/` tree of the KEM public keys
    Kem,
}

/// the reserved key tree one name path sits under, and nothing outside
/// the two trees
///
/// Every path with a tree prefix counts, so the keys rule and a binding
/// at the branch `/keys/` or `/kem/` govern the same tree, and a write at
/// the branch name itself stays outside the governed tree. The prefix
/// keeps every `Multikey` value inside the tree whose rules hold it, so
/// a `Multikey` at the branch name alone can never bypass the rules of
/// its tree.
#[must_use]
fn key_tree(path: &Key) -> Option<KeyTree> {
    let path = path.as_str();
    if path.starts_with("/keys/") {
        Some(KeyTree::Keys)
    } else if path.starts_with("/kem/") {
        Some(KeyTree::Kem)
    } else {
        None
    }
}

/// whether one name path sits under a reserved key tree, `/keys/` or
/// `/kem/`
///
/// The key-return rule of the log reads both trees: a key a past entry
/// replaced or deleted at any tree path, signing or KEM, cannot return
/// at any tree path, so a leaked old encryption key is never
/// reinstated any more than a rotated-away signing key is.
#[must_use]
pub(crate) fn under_key_tree(path: &Key) -> bool {
    key_tree(path).is_some()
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

/// the value rules of the key trees over the staged operations,
/// governing-free
///
/// An update whose value decodes as a `Multikey` must have its path
/// under `/keys/` or `/kem/`. An update under `/keys/` must carry a
/// public `Multikey` value whose codec names a signing key, which the
/// possession run of the publication proves, and a delete under `/keys/`
/// rejects: the rule binds no delete of the key store. An update under
/// `/kem/` must carry a public `Multikey` value whose codec sits in the
/// KEM list of the build, the list the encapsulation gate seals to, so
/// the tree carries the encryption keys of the log and nothing else; a
/// delete under `/kem/` rides the rule, because no possession proof
/// binds the tree.
///
/// The rule reads the ops alone: [`check_keys_rule`] adds the governing
/// duty of a key publication, and the typed ingest of the wire runs
/// this rule at the decode, so the ingest and the gate stay one rule.
///
/// # Errors
///
/// Reports [`ProposalError::MultikeyOutsideKeysPath`],
/// [`ProposalError::KeysPathNotMultikey`],
/// [`ProposalError::KeysPathPrivateKey`],
/// [`ProposalError::KeysPathNotSigningKey`],
/// [`ProposalError::KeysPathDelete`],
/// [`ProposalError::KemPathNotMultikey`],
/// [`ProposalError::KemPathPrivateKey`], and
/// [`ProposalError::KemPathNotKemKey`].
///
pub(crate) fn check_key_values(ops: &[Op]) -> Result<(), crate::Error> {
    for op in ops {
        let (path, value) = match op {
            Op::Update(path, value) => (path, value),
            // a delete under /keys/ rejects on the rule: the key store
            // carries publications alone, and the possession of one
            // deleted key has no publication the run proves
            Op::Delete(path) => {
                if key_tree(path) == Some(KeyTree::Keys) {
                    return Err(ProposalError::KeysPathDelete {
                        path: path.to_string(),
                    }
                    .into());
                }
                continue;
            }
        };
        let tree = key_tree(path);
        let key = match value {
            Value::Data(blob) => crate::serde::decode_multikey(blob.as_slice()).ok(),
            _ => None,
        };
        match (tree, key) {
            // a value outside the trees that is no multikey is no
            // concern of the rule
            (None, None) => {}
            // any multikey value, private or public, sits under /keys/
            // or /kem/, where the rules of its tree govern it
            (None, Some(_)) => {
                return Err(ProposalError::MultikeyOutsideKeysPath {
                    path: path.to_string(),
                }
                .into());
            }
            (Some(KeyTree::Keys), None) => {
                return Err(ProposalError::KeysPathNotMultikey {
                    path: path.to_string(),
                }
                .into());
            }
            (Some(KeyTree::Kem), None) => {
                return Err(ProposalError::KemPathNotMultikey {
                    path: path.to_string(),
                }
                .into());
            }
            (Some(KeyTree::Keys), Some(key)) => check_signing_key(path, key.codec())?,
            (Some(KeyTree::Kem), Some(key)) => check_kem_key(path, key.codec())?,
        }
    }
    Ok(())
}

/// the codec rule of one publication under `/keys/`
///
/// Every published key is one public signing key: the possession run
/// proves the published key through its signing suite, and a private
/// codec or a public codec whose suite names no signing key rejects.
fn check_signing_key(path: &Key, codec: Codec) -> Result<(), crate::Error> {
    if is_private_codec(codec) {
        return Err(ProposalError::KeysPathPrivateKey {
            path: path.to_string(),
        }
        .into());
    }
    if crate::provider::signing_codec_for_public_key(codec).is_none() {
        return Err(ProposalError::KeysPathNotSigningKey {
            path: path.to_string(),
            codec,
        }
        .into());
    }
    Ok(())
}

/// the codec rule of one publication under `/kem/`
///
/// Every published KEM key is one public key of the KEM list of the
/// build: a private codec rejects, and a public codec outside the list
/// rejects, so the tree admits exactly the recipients the encapsulation
/// gate of the same build seals to.
fn check_kem_key(path: &Key, codec: Codec) -> Result<(), crate::Error> {
    if is_private_codec(codec) {
        return Err(ProposalError::KemPathPrivateKey {
            path: path.to_string(),
        }
        .into());
    }
    if !crate::provider::allowlist::is_kem_codec(codec) {
        return Err(ProposalError::KemPathNotKemKey {
            path: path.to_string(),
            codec,
        }
        .into());
    }
    Ok(())
}

/// the keys rule of the staged operations
///
/// The rule holds the value rules of [`check_key_values`] over every op,
/// and, when one op publishes a key under `/keys/`, the governing list
/// must carry one binding at the branch `/keys/` whose lock is the
/// standing key-publication lock, so the entry's publication runs prove
/// the possession of every key the entry publishes. A KEM publication
/// under `/kem/` owes no binding: its write rides the covering bindings
/// of its path like any op.
///
/// # Errors
///
/// Reports the rejections of [`check_key_values`],
/// [`ProposalError::MissingKeysBinding`], and
/// [`ProposalError::KeysBindingNotStanding`].
///
pub(crate) fn check_keys_rule(ops: &[Op], governing: &[LockBinding]) -> Result<(), crate::Error> {
    check_key_values(ops)?;
    // one key publication needs the standing key-publication binding at
    // the branch /keys/, whose run proves the possession of the
    // published keys
    let publishes = ops.iter().any(|op| key_publication(op).is_some());
    if publishes {
        let binding = governing
            .iter()
            .find(|binding| binding.path().as_str() == "/keys/")
            .ok_or(ProposalError::MissingKeysBinding)?;
        if binding.lock() != &*crate::transcripts::KEY_PUBLICATION_LOCK {
            return Err(ProposalError::KeysBindingNotStanding.into());
        }
    }
    Ok(())
}

/// the required runs of one decision rule application, in schedule order
///
/// The schedule runs the op targets in op order, then the binding
/// changes in list order: the added or replaced bindings of the new
/// list, then the removed bindings of the governing list. Per target,
/// the covering bindings order root first, then by binding position,
/// and the binding at `/` runs one time per entry, so every per-target
/// run skips it. A binding whose path and lock the governing list
/// carries already is no binding change, and its run is not required.
///
#[must_use]
pub(crate) fn required_runs(
    ops: &[Op],
    governing: &[LockBinding],
    new: &[LockBinding],
) -> Vec<RequiredRun> {
    let mut runs: Vec<RequiredRun> = Vec::new();
    // one run per op target and per covering governing binding, root
    // first
    for (index, op) in ops.iter().enumerate() {
        for at in covering_bindings(op.path(), governing) {
            runs.push(RequiredRun {
                name: ProofName::op_lock(index, at),
                binding: at,
                op: Some(index),
            });
        }
    }
    // one run per added or replaced binding and per covering governing
    // binding, root first. A binding the governing list carries with the
    // same path and lock is no binding change
    for (added, binding) in new.iter().enumerate() {
        let path = binding.path();
        if is_root_path(path) || unchanged_in(governing, binding) {
            continue;
        }
        for at in covering_bindings(path, governing) {
            runs.push(RequiredRun {
                name: ProofName::bind_lock(added, at),
                binding: at,
                op: None,
            });
        }
    }
    // one run per removed binding and per covering governing binding,
    // root first
    for (removed, binding) in governing.iter().enumerate() {
        let path = binding.path();
        if is_root_path(path) {
            continue;
        }
        if new.iter().any(|standing| standing.path() == path) {
            continue;
        }
        for at in covering_bindings(path, governing) {
            runs.push(RequiredRun {
                name: ProofName::unbind_lock(removed, at),
                binding: at,
                op: None,
            });
        }
    }
    runs
}

/// the governing positions of the bindings that cover one target path
///
/// The covering set holds every non-root governing binding whose path
/// governs the target, ordered root first, then by binding position.
#[must_use]
fn covering_bindings(target: &Key, governing: &[LockBinding]) -> Vec<usize> {
    let mut covering: Vec<usize> = governing
        .iter()
        .enumerate()
        .filter(|(_, binding)| {
            !is_root_path(binding.path()) && in_collection(target, binding.path())
        })
        .map(|(at, _)| at)
        .collect();
    covering.sort_by_key(|&at| (path_depth(governing[at].path()), at));
    covering
}

/// the segment count of one name path, for the root-first cover order
#[must_use]
fn path_depth(path: &Key) -> usize {
    path.as_str()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .count()
}

/// whether the governing list carries one binding with the same path
/// and lock
#[must_use]
fn unchanged_in(governing: &[LockBinding], binding: &LockBinding) -> bool {
    governing
        .iter()
        .any(|standing| standing.path() == binding.path() && standing.lock() == binding.lock())
}

/// whether one path names the root of the namespace
fn is_root_path(path: &Key) -> bool {
    path == &Key::default()
}

/// the binding list checks of rule 2, rule 3, rule 4, and rule 8
///
/// The canonical form of the binding list of one entry binds the list
/// to the root rule and the grant rule: the list carries the binding at
/// `/` whose lock names the `EventAuthorization` purpose and a grant,
/// every binding of the list carries a grant, and on a genesis entry
/// the root lock is the standing entry-authorization lock of the log,
/// whose content address the binding must carry, because a foreign root
/// lock would approve its own installation.
///
/// The grant rule of the every-binding check binds the collections the
/// binding list carries: the binding at `/` sits in every collection,
/// so the collection check alone leaves the other bindings the grant
/// rule never reaches, and the check holds every binding of the list to
/// one.
///
/// # Errors
///
/// Reports [`ProposalError::MissingRootBinding`],
/// [`ProposalError::RootBindingNotEventAuthorization`],
/// [`ProposalError::RootBindingNotGrant`],
/// [`ProposalError::BindingNotGrant`], and
/// [`ProposalError::RootNotEntryAuthorizationLock`].
///
pub(crate) fn check_binding_list(entry: &Entry) -> Result<(), crate::Error> {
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
    for binding in entry.locks() {
        if !crate::lock::is_grant(binding.lock()) {
            return Err(ProposalError::BindingNotGrant {
                path: binding.path().as_str().to_string(),
            }
            .into());
        }
    }
    if entry.is_genesis() && lock != &*crate::transcripts::ENTRY_AUTHORIZATION_LOCK {
        return Err(ProposalError::RootNotEntryAuthorizationLock.into());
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

/// the binding list the per-target runs of one entry run over
///
/// A genesis entry governs itself, so its schedule runs over the
/// binding list the entry stages, and its publication runs prove the
/// possession of the keys the entry publishes. Every other entry runs
/// over the governing list the caller passes.
#[must_use]
pub(crate) fn schedule_governing<'b>(
    entry: &'b Entry,
    governing: &'b [LockBinding],
) -> &'b [LockBinding] {
    if entry.is_genesis() {
        entry.locks()
    } else {
        governing
    }
}

/// the gate rules of one entry over one governing list
///
/// The bundle runs the structural checks of the gate, in the order the
/// gate applies them around its run resolve: the keys rule of rule 7,
/// the binding-list checks of rule 3 and rule 8, and the
/// collection-grant check of rules 5 and 7. Every check reads the list
/// [`schedule_governing`] names, so a genesis entry holds its own
/// binding list to the rules and every other entry reads the governing
/// list the previous entry carries.
///
/// The verification pass of the log calls the bundle on the one path
/// every entry verification shares, so the replay of a log and the fork
/// candidates hold the same rules the gate of an append holds, and a
/// log whose entries no gate saw plays by them in its verification.
///
/// # Errors
///
/// Reports the rejections of [`check_keys_rule`],
/// [`check_binding_list`], and [`check_collection_grants`].
///
pub(crate) fn check_gate_rules(
    entry: &Entry,
    governing: &[LockBinding],
) -> Result<(), crate::Error> {
    check_keys_rule(entry.ops(), schedule_governing(entry, governing))?;
    check_binding_list(entry)?;
    check_collection_grants(
        entry.ops(),
        schedule_governing(entry, governing),
        entry.locks(),
    )
}

/// the exact-proofs rule of rule 9
///
/// `Entry.proofs` holds exactly the proof names the decision rule
/// requires: the `entry` run, and the op and binding runs of the
/// governing bindings, whose publication runs prove the possession of
/// every key the entry writes through the binding at `/keys`.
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
    let governing = schedule_governing(entry, governing);
    let mut required = BTreeSet::new();
    for run in required_runs(entry.ops(), governing, entry.locks()) {
        required.insert(run.name);
    }
    required.insert(ProofName::entry());
    // the identity commit: exactly one `vlad` proof rides the genesis
    // entry, whose commit the verification resolves against the VLAD,
    // and no entry above the genesis carries the name
    if entry.seqno() == crate::types::SeqNo::FIRST {
        required.insert(ProofName::vlad());
    }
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
/// the verifier-only genesis lock of the VLAD on a genesis entry, and
/// the binding runs follow the schedule of the rules above, over the
/// governing list, or over the binding list the genesis entry stages.
///
/// The genesis branch holds the genesis model before any run resolves:
/// the VLAD carries the verifier-only container, a container with a
/// prover transcript rejects, the ephemeral slot key of the table
/// decodes and passes [`crate::genesis::genesis_ephemeral_key_gate`],
/// the container rebuilds from the slot byte-for-byte, and the VLAD
/// signature verifies under the slot key.
///
/// # Errors
///
/// Reports the VLAD decode failures of a genesis entry, the genesis
/// model rejections of [`ProposalError`], and
/// [`LogError::VerifyFailed`] for a governing list that carries no
/// binding at the root for a normal entry.
///
pub(crate) fn resolve_runs(entry: &Entry, governing: &[LockBinding]) -> Result<Runs, crate::Error> {
    let authorization = if entry.is_genesis() {
        let vlad_wire = entry.vlad_bytes();
        let (vlad, tail) =
            Vlad::try_decode_from(vlad_wire.as_slice()).map_err(|why| LogError::VerifyFailed {
                msg: format!("the genesis entry carries no decodable VLAD: {why}"),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        if !tail.is_empty() {
            return Err(LogError::VerifyFailed {
                msg: "the genesis entry carries bytes after its VLAD".to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            }
            .into());
        }
        let genesis =
            Multiproof::try_from(vlad.message()).map_err(|why| LogError::VerifyFailed {
                msg: format!("the genesis lock of the VLAD does not decode: {why}"),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        // the verifier-only genesis lock: a container with a prover
        // transcript runs a sign the published log can never carry
        if genesis.prover_transcript().is_some() {
            return Err(ProposalError::GenesisLockCarriesProver.into());
        }
        // the ephemeral slot: public value 1 of the canonical genesis
        // lock carries the ephemeral key, whose bytes the gate holds to
        // the build's depth-one suite key and whose key the VLAD
        // signature verifies under
        let genesis_slot = match genesis.public_values().get(crate::genesis::EPHEMERAL_SLOT) {
            Some(PublicValue::Bytes(bytes)) => bytes.clone(),
            _ => return Err(ProposalError::GenesisLockNotCanonical.into()),
        };
        let ephemeral = crate::serde::decode_multikey(&genesis_slot)
            .map_err(|_| ProposalError::GenesisEphemeralKeyUnsupported)?;
        crate::genesis::genesis_ephemeral_key_gate(&ephemeral)?;
        let rebuilt = crate::transcripts::genesis_lock(&genesis_slot)?;
        if genesis != rebuilt {
            return Err(ProposalError::GenesisLockNotCanonical.into());
        }
        // the identity commit rides the `vlad` proof of the genesis
        // entry, whose bytes the gate decodes as one multisig and holds
        // to the digest the VLAD carries, and the proof carries no bytes
        // past the commit
        let commitment = entry
            .proof(&ProofName::vlad())
            .ok_or_else(|| LogError::VerifyFailed {
                msg: "the genesis entry carries no identity commit proof".to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        let (commitment, commit_tail) =
            Multisig::try_decode_from(commitment).map_err(|why| LogError::VerifyFailed {
                msg: format!("the identity commit of the genesis entry does not decode: {why}"),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        if !commit_tail.is_empty() {
            return Err(LogError::VerifyFailed {
                msg:
                    "the identity commit proof of the genesis entry carries bytes after the commit"
                        .to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            }
            .into());
        }
        // the commit carries the combined form the identity rule
        // serves: the bytes of the commit digest to the digest the VLAD
        // carries, so a commit the ceremony never minted rejects ahead
        // of the signature run
        vlad.check_commit(&commitment)?;
        // the VLAD commitment: the combined signature embeds the
        // container bytes as its message, and the slot public key
        // verifies the signature through the multi-key verify view, the
        // same pairing the provider's combined-signature check runs. The
        // slot is public evidence of the ceremony, so the check runs on
        // the public form: a multi-vlad `verify` call needs the spent
        // private codec and a published log carries only the public
        // bytes.
        if commitment.message.as_slice() != vlad.message() {
            return Err(ProposalError::VladSignatureInvalid {
                why: "the combined signature does not carry the container bytes it commits"
                    .to_string(),
            }
            .into());
        }
        let view = multi_key::ViewBuilder::new(&ephemeral)
            .verify()
            .build()
            .map_err(|why| ProposalError::VladSignatureInvalid {
                why: why.to_string(),
            })?;
        multi_key::VerifyView::verify(&*view, &commitment, Some(&commitment.message)).map_err(
            |why| ProposalError::VladSignatureInvalid {
                why: why.to_string(),
            },
        )?;
        // the leaf-0 rule of the identity commit: the commitment rides a
        // stateful one-time key whose two-leaf pool the ceremony spends
        // over the container bytes and the entry proof, and the leaf the
        // signature data carries reads as the identity commit's leaf. A
        // re-wrapped commit whose signature rides the next leaf of the
        // pool rejects here, ahead of any run of the entry, and the leaf
        // the commit spent rides the ledger seed of the genesis run
        let codec = commitment.codec();
        if crate::provider::is_stateful_codec(codec) {
            let leaf = crate::provider::stateful_leaf_index(codec, &commitment).map_err(|why| {
                crate::Error::from(ProposalError::VladSignatureInvalid {
                    why: why.to_string(),
                })
            })?;
            if leaf != 0 {
                return Err(ProposalError::VladSignatureInvalid {
                    why: format!(
                        "the identity commit of the VLAD rides leaf {leaf}, and \
                         the commit rides leaf 0"
                    ),
                }
                .into());
            }
        }
        RunAuthority::Genesis(genesis, Vec::from(&ephemeral))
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
        bindings: required_runs(
            entry.ops(),
            schedule_governing(entry, governing),
            entry.locks(),
        ),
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
/// resolves its authorization from the VLAD the entry identifies
/// through `resolve_runs`, whose genesis branch holds the
/// verifier-only container, the slot key gate, the byte-for-byte
/// rebuild, and the VLAD signature, and the gate holds its binding
/// list to the standing lock at the root.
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
    check_keys_rule(entry.ops(), schedule_governing(entry, governing))?;
    // the runs resolve, and the genesis reject of a VLAD gate rejects
    // the entry before any run evaluates
    resolve_runs(entry, governing)?;
    check_binding_list(entry)?;
    check_collection_grants(
        entry.ops(),
        schedule_governing(entry, governing),
        entry.locks(),
    )?;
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
        // the re-declared folder binding is no binding change, so only
        // the changed binding and the op run: the names follow the
        // schedule order, op targets first
        let expect = vec!["op/0/lock/1", "bind/2/lock/1"];
        assert_eq!(names(&runs), expect);
        // the seat of the bind run is the changed binding path, and the
        // op run reads no seat
        let added = runs
            .iter()
            .find(|run| run.name.bind_index().is_some())
            .expect("the added binding runs");
        assert_eq!(
            added.seat(&governing, &new).map(Key::as_str),
            Some("/keys/delegated")
        );
        let op_run = runs
            .iter()
            .find(|run| run.op.is_some())
            .expect("the op run");
        assert!(op_run.seat(&governing, &new).is_none());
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
    /// every update under /keys/ to one public signing-key multikey,
    /// with a key publication to one standing key-publication branch
    /// binding at /keys and a delete under /keys/ to one rejection
    #[test]
    fn test_the_keys_rule_rejects() {
        use super::check_keys_rule;
        use crate::transcripts::KEY_PUBLICATION_LOCK;
        // the public fixture carries MlDsa65, whose codec names one
        // signing suite over every profile of the build: the classical
        // rows of the map ride the builds without the `pqc` profile
        let public = multikey_bytes(multi_codec::Codec::MlDsa65Pub);
        let private = multikey_bytes(multi_codec::Codec::Ed25519Priv);
        let standing = vec![binding("/keys/", (*KEY_PUBLICATION_LOCK).clone())];
        // one public multikey under /keys/ passes over the standing list
        let ok = vec![Op::Update(
            Key::try_from("/keys/primary").expect("the path builds"),
            Value::Data(public.clone()),
        )];
        check_keys_rule(&ok, &standing).expect("the public key under /keys/ passes");
        // one public multikey outside /keys/ rejects
        let outside = vec![Op::Update(
            Key::try_from("/delegated/one").expect("the path builds"),
            Value::Data(public.clone()),
        )];
        let error = check_keys_rule(&outside, &standing).expect_err("the outside key rejects");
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
        let error = check_keys_rule(&private_ok, &standing).expect_err("the private key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KeysPathPrivateKey { path })
                    if path == "/keys/private"
            ),
            "the private key rejects: {error:?}"
        );
        // one public multikey whose codec names no signing key
        // rejects: a KEM key publication carries no signing suite the
        // possession run proves
        let kem = vec![Op::Update(
            Key::try_from("/keys/kem").expect("the path builds"),
            Value::Data(multikey_bytes(multi_codec::Codec::Mlkem768Pub)),
        )];
        let error = check_keys_rule(&kem, &standing).expect_err("the KEM key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KeysPathNotSigningKey { path, codec })
                    if path == "/keys/kem" && *codec == multi_codec::Codec::Mlkem768Pub
            ),
            "the KEM key rejects: {error:?}"
        );
        // one non-multikey update under /keys/ rejects
        let not_a_key = vec![Op::Update(
            Key::try_from("/keys/note").expect("the path builds"),
            Value::Str(String::from("note")),
        )];
        let error = check_keys_rule(&not_a_key, &standing).expect_err("the non-key value rejects");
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
        let error =
            check_keys_rule(&key_outside, &standing).expect_err("the outside private key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::MultikeyOutsideKeysPath { path })
                    if path == "/notes/one"
            ),
            "the outside private key rejects: {error:?}"
        );
        // one delete under /keys/ rejects on the rule: the rule binds
        // no delete of the key store
        let delete = vec![Op::Delete(
            Key::try_from("/keys/old").expect("the path builds"),
        )];
        let error =
            check_keys_rule(&delete, &standing).expect_err("the delete under /keys/ rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KeysPathDelete { path })
                    if path == "/keys/old"
            ),
            "the delete under /keys/ rejects: {error:?}"
        );
    }

    /// a key publication needs the standing key-publication binding at
    /// /keys, and every other op needs it not
    #[test]
    fn test_the_keys_rule_requires_the_standing_keys_binding() {
        use super::check_keys_rule;
        use crate::transcripts::KEY_PUBLICATION_LOCK;

        // one public multikey update under /keys/ publishes a key:
        // the fixture carries MlDsa65, whose codec names one signing
        // suite over every profile of the build
        let public = multikey_bytes(multi_codec::Codec::MlDsa65Pub);
        let ok = vec![Op::Update(
            Key::try_from("/keys/primary").expect("the path builds"),
            Value::Data(public),
        )];
        // one governing list with no binding at /keys rejects
        let error = check_keys_rule(&ok, &[]).expect_err("the missing binding rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::MissingKeysBinding)
            ),
            "the missing binding rejects: {error:?}"
        );
        // one foreign lock at /keys/ rejects
        let foreign = vec![binding("/keys/", grant_lock())];
        let error = check_keys_rule(&ok, &foreign).expect_err("the foreign lock rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KeysBindingNotStanding)
            ),
            "the foreign lock rejects: {error:?}"
        );
        // the standing key-publication lock at /keys passes
        let standing = vec![binding("/keys/", (*KEY_PUBLICATION_LOCK).clone())];
        check_keys_rule(&ok, &standing).expect("the standing lock passes");
        // one op that writes no key needs no binding at /keys
        let plain = vec![update("/data")];
        check_keys_rule(&plain, &[]).expect("the plain op needs no /keys binding");
    }

    /// the KEM rule of the gate admits every KEM public-key codec of the
    /// build's list under /kem/, needs no binding for the publication,
    /// and lets a delete under /kem/ through
    #[test]
    fn test_the_kem_rule_accepts_the_kem_list_of_the_build() {
        use super::check_keys_rule;
        use crate::provider::allowlist::KEM_CODECS;
        // every codec of the build's KEM list publishes under /kem/, with
        // no binding at /keys or /kem in the governing list: the
        // publication owes no possession run
        for codec in KEM_CODECS {
            let ops = vec![Op::Update(
                Key::try_from("/kem/encryption").expect("the path builds"),
                Value::Data(multikey_bytes(codec)),
            )];
            check_keys_rule(&ops, &[])
                .unwrap_or_else(|why| panic!("the {codec} key under /kem/ passes: {why}"));
            assert!(
                key_publication(&ops[0]).is_none(),
                "the {codec} publication under /kem/ is no /keys/ publication",
            );
        }
        // a delete under /kem/ rides the rule
        let delete = vec![Op::Delete(
            Key::try_from("/kem/old").expect("the path builds"),
        )];
        check_keys_rule(&delete, &[]).expect("the delete under /kem/ passes");
    }

    /// the KEM rule of the gate refuses a private key, a signing key, a
    /// plain X25519 key, a non-multikey value, and a KEM key the
    /// active profile leaves out of its list
    #[test]
    fn test_the_kem_rule_rejects() {
        use super::check_keys_rule;
        // one private KEM key under /kem/ rejects
        let private = vec![Op::Update(
            Key::try_from("/kem/private").expect("the path builds"),
            Value::Data(multikey_bytes(multi_codec::Codec::Mlkem768Priv)),
        )];
        let error = check_keys_rule(&private, &[]).expect_err("the private KEM key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KemPathPrivateKey { path })
                    if path == "/kem/private"
            ),
            "the private KEM key rejects: {error:?}"
        );
        // one public signing key under /kem/ rejects: the signing keys
        // sit under /keys/, where their possession run proves them
        let signing = vec![Op::Update(
            Key::try_from("/kem/signing").expect("the path builds"),
            Value::Data(multikey_bytes(multi_codec::Codec::MlDsa65Pub)),
        )];
        let error = check_keys_rule(&signing, &[]).expect_err("the signing key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KemPathNotKemKey { path, codec })
                    if path == "/kem/signing" && *codec == multi_codec::Codec::MlDsa65Pub
            ),
            "the signing key rejects: {error:?}"
        );
        // one plain X25519 key under /kem/ rejects: the KEM list of no
        // build carries the plain Diffie-Hellman codec
        let x25519 = vec![Op::Update(
            Key::try_from("/kem/x25519").expect("the path builds"),
            Value::Data(multikey_bytes(multi_codec::Codec::X25519Pub)),
        )];
        let error = check_keys_rule(&x25519, &[]).expect_err("the X25519 key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KemPathNotKemKey { path, codec })
                    if path == "/kem/x25519" && *codec == multi_codec::Codec::X25519Pub
            ),
            "the X25519 key rejects: {error:?}"
        );
        // one non-multikey update under /kem/ rejects, as a string, as
        // nil, and as bytes that decode to no multikey
        for value in [
            Value::Str(String::from("note")),
            Value::Nil,
            Value::Data(Vec::from([0xde, 0xad])),
        ] {
            let not_a_key = vec![Op::Update(
                Key::try_from("/kem/note").expect("the path builds"),
                value,
            )];
            let error = check_keys_rule(&not_a_key, &[]).expect_err("the non-key value rejects");
            assert!(
                matches!(
                    &error,
                    crate::Error::Proposal(ProposalError::KemPathNotMultikey { path })
                        if path == "/kem/note"
                ),
                "the non-key value rejects: {error:?}"
            );
        }
        // one KEM key at the branch name /kem itself sits outside the
        // tree, like a key at /keys
        let branch = vec![Op::Update(
            Key::try_from("/kem").expect("the path builds"),
            Value::Data(multikey_bytes(multi_codec::Codec::Mlkem768Pub)),
        )];
        let error = check_keys_rule(&branch, &[]).expect_err("the branch-name key rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::MultikeyOutsideKeysPath { path })
                    if path == "/kem"
            ),
            "the branch-name key rejects: {error:?}"
        );
        // the KEM rule leaves the /keys/ rule in place: a KEM key under
        // /keys/ rejects as before
        let under_keys = vec![Op::Update(
            Key::try_from("/keys/kem").expect("the path builds"),
            Value::Data(multikey_bytes(multi_codec::Codec::Mlkem768Pub)),
        )];
        let error =
            check_keys_rule(&under_keys, &[]).expect_err("the KEM key under /keys/ rejects");
        assert!(
            matches!(
                &error,
                crate::Error::Proposal(ProposalError::KeysPathNotSigningKey { path, codec })
                    if path == "/keys/kem" && *codec == multi_codec::Codec::Mlkem768Pub
            ),
            "the KEM key under /keys/ rejects: {error:?}"
        );
    }

    /// the `pqc` profile leaves the X25519 hybrid rows out of the KEM
    /// list, so a hybrid publication under /kem/ rejects in the profile
    #[cfg(feature = "pqc")]
    #[test]
    fn test_the_kem_rule_rejects_the_hybrids_under_pqc() {
        use super::check_keys_rule;
        for codec in [
            multi_codec::Codec::X25519Mlkem768Pub,
            multi_codec::Codec::X25519Sntrup761Pub,
            multi_codec::Codec::X25519Frodokem640AesPub,
            multi_codec::Codec::X25519Frodokem640ShakePub,
        ] {
            let hybrid = vec![Op::Update(
                Key::try_from("/kem/hybrid").expect("the path builds"),
                Value::Data(multikey_bytes(codec)),
            )];
            let error = check_keys_rule(&hybrid, &[]).expect_err("the hybrid key rejects");
            assert!(
                matches!(
                    &error,
                    crate::Error::Proposal(ProposalError::KemPathNotKemKey { path, codec: rejected })
                        if path == "/kem/hybrid" && *rejected == codec
                ),
                "the {codec} hybrid rejects under the pqc profile: {error:?}"
            );
        }
    }

    /// the builds without the `pqc` profile carry the X25519 hybrid rows
    /// in the KEM list, so a hybrid publication under /kem/ passes
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_the_kem_rule_accepts_the_hybrids_without_pqc() {
        use super::check_keys_rule;
        for codec in [
            multi_codec::Codec::X25519Mlkem768Pub,
            multi_codec::Codec::X25519Sntrup761Pub,
            multi_codec::Codec::X25519Frodokem640AesPub,
            multi_codec::Codec::X25519Frodokem640ShakePub,
        ] {
            let hybrid = vec![Op::Update(
                Key::try_from("/kem/hybrid").expect("the path builds"),
                Value::Data(multikey_bytes(codec)),
            )];
            check_keys_rule(&hybrid, &[])
                .unwrap_or_else(|why| panic!("the {codec} hybrid passes without pqc: {why}"));
        }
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

    /// the genesis entry whose proofs lack the `vlad` commit rejects at
    /// the exact-proofs rule
    ///
    /// The 11 genesis carries exactly one `vlad` proof, whose commit
    /// the verification resolves, so a genesis entry whose proof map
    /// lacks the name rejects at the required set of the rule.
    #[test]
    fn test_the_exact_proofs_rule_requires_the_vlad_proof_at_genesis() {
        use crate::entry::{Entry, EntryVlad};
        use crate::lock::ProofName;
        use crate::types::{SeqNo, Version};
        use multi_cid::Cid;
        use multi_trait::Null as _;

        // the ceremony genesis entry, rebuilt over the same body and
        // proofs without the `vlad` commit
        let set = crate::genesis::run(2, 3, &mut rand_010::rng()).expect("the ceremony runs");
        let genesis = &set.genesis_entry;
        let vlad = match genesis.vlad() {
            EntryVlad::Full(vlad) => vlad.clone(),
            other @ EntryVlad::Cid(_) => {
                panic!("the genesis entry carries the full VLAD: {other:?}")
            }
        };
        let mut rebuilt = Entry::staged(
            Version::CURRENT,
            EntryVlad::Full(vlad),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            genesis.ops().to_vec(),
            genesis.locks().to_vec(),
        )
        .expect("the rebuilt genesis entry stages");
        for (name, bytes) in genesis.proofs() {
            if name == &ProofName::vlad() {
                continue;
            }
            rebuilt.insert_proof(name.clone(), bytes.to_vec());
        }
        let rebuilt = rebuilt.seal().expect("the rebuilt genesis entry seals");
        let governing = genesis.locks().to_vec();
        let rejected = super::check_exact_proofs(&rebuilt, &governing);
        assert!(
            matches!(
                &rejected,
                Err(crate::Error::Proposal(ProposalError::MissingProof { name }))
                    if name == "vlad",
            ),
            "the genesis entry requires the vlad proof: {rejected:?}",
        );
    }

    /// the entry above the genesis whose proofs carry the `vlad` name
    /// rejects at the exact-proofs rule
    ///
    /// An entry above sequence number 0 carries no `vlad` proof: the
    /// extra name rejects at the exact-proofs rule.
    #[test]
    fn test_the_exact_proofs_rule_rejects_the_vlad_proof_above_genesis() {
        use crate::entry::{Entry, EntryVlad};
        use crate::lock::ProofName;
        use crate::types::{SeqNo, Version};
        use multi_cid::Cid;
        use multi_trait::Null as _;

        let later = Entry::staged(
            Version::CURRENT,
            EntryVlad::Cid(Cid::null()),
            Cid::null(),
            Cid::null(),
            SeqNo::new(1),
            Vec::new(),
            Vec::new(),
        )
        .expect("the later entry stages");
        let mut later = later;
        later.insert_proof(ProofName::entry(), Vec::from([0x01u8]));
        later.insert_proof(ProofName::vlad(), Vec::from([0x01u8]));
        let rejected = super::check_exact_proofs(&later, &Vec::new());
        assert!(
            matches!(
                &rejected,
                Err(crate::Error::Proposal(ProposalError::ExtraProof { name }))
                    if name == "vlad",
            ),
            "the non-genesis vlad proof rejects at the exact-proofs rule: {rejected:?}",
        );
    }
}
