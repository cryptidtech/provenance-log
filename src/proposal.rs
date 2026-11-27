// SPDX-License-Identifier: Apache-2.0

//! The structural acceptance gate of a proposed entry
//!
//! An entry that a log admits carries more than a valid unlock: the
//! provenance-log specification holds each proposal to a set of structural
//! duties. The entry's evidence containers must verify against the pending
//! entry's position values, the containers must cover each key path the
//! entry touches and each key it publishes, and an entry that changes the
//! log's root lock containers must install them with the root declaration
//! pattern. The gate of this module checks those duties for one proposed
//! entry and reports the merged one-time-key consumption state the entry's
//! verified containers produced, which the log records for the next
//! proposal.
//!
//! The gate composes the pending entry's `update-position` records
//! ([`proposal_position`] and [`EvidenceTargets`]), routes every evidence
//! container an entry proof carries to the record it speaks for before
//! verification, verifies each routed container through the multi-proof
//! verifying pipeline, joins the verified coverage by each container's
//! proof role, applies the publication and authorization duties per key
//! path, and applies the root-pattern rule. Every duty reports a named
//! error; the gate never rejects with a generic verdict.
//!
//! # The record convention
//!
//! The shared fields of the `update-position` record (the subject, the
//! counters, the links, the versions, the log identifier, and the proposal
//! content bytes) compose from the pending entry's non-container fields
//! alone: the content bytes are the canonical encoding of the entry's ops
//! region, the region the entry's mutations occupy. The container regions
//! stay out of the content bytes — the unlock container is itself a
//! statement over the freshness the content bytes compose, and the lock
//! containers speak through the pairing that runs their framed programs
//! over the composed record. Every target record differs from the
//! canonical composition in exactly two fields:
//!
//! - `published_path` carries the target's key path string.
//! - `published_key` carries the value bytes that the entry's update op at
//!   that path stores; the field is empty when the target path carries no
//!   update op.
//!
//! The canonical record (the public [`proposal_position`] result) targets
//! the first affected path of the entry's affected paths in sorted order;
//! when the entry affects no path, both fields are empty. The target
//! records carry one record per affected path: an affected path whose
//! update op stores a material composes its record with that material, and
//! an affected path with no update op composes the empty key. The target
//! set of a proposal is therefore the union of one authorization target per
//! affected path and one publication target per distinct (path, material)
//! pair of its update ops, and the records of the set are pairwise distinct
//! in their two routing fields. The composition validates the link fields
//! canonically, which every record of a proposal shares, so a target
//! record composes exactly when the canonical record does.
//!
//! Two update ops on one path that store distinct values leave the
//! proposal's publication at that path ambiguous: the record does not
//! compose. Sequencing across ops — a delete op after an update op on one
//! path — stays replay's domain: the structural view counts every update
//! op, and a record composes around the stored material the ops agree on.
//!
//! # The evidence sweep
//!
//! Per decoded container, in the entry's proof-map order, the gate routes
//! before verification:
//!
//! - A key-publication container names its proven key through the public
//!   key attribute. The gate routes it to the publication target whose
//!   stored material equals that key: the target the container's context
//!   attribute names when several paths publish the same material, and the
//!   only such target otherwise. A container whose proven key matches no
//!   published material is the unpublished-evidence condition, classified
//!   before any verification runs.
//! - An authorization container names its path through the context
//!   attribute. A container with no context attribute is the
//!   unattributed-evidence condition. The gate verifies an attributed
//!   container against its named path's target record when the path is one
//!   the entry affects, and against the foreign record of the same
//!   convention otherwise. A verified foreign-context container rides: it
//!   covers nothing, and the consumption its verification performed merges
//!   with the site's record.

use crate::{
    engine::DeclarationBook,
    entry::Entry,
    error::{Error, ProposalError},
    log::LOG_VERSION,
    op::Op,
    pairs::guard_pairs,
};
use multi_hash::Multihash;
use multi_proof::{
    update_position, verify_evidence, AttrId, Multiproof, Purpose, SignStateGuard, UpdateContext,
};
use multi_trait::EncodeIntoBuffer as _;
use multi_util::Varuint;
use multi_vlad::Vlad;
use std::collections::{BTreeMap, BTreeSet};

/// the lowercase hex digits of the hex encoding
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// the lowercase hex encoding of bytes, for error messages that name keys
fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(HEX_DIGITS[usize::from(byte >> 4)].into());
        out.push(HEX_DIGITS[usize::from(byte & 0x0f)].into());
    }
    out
}

/// the proposal content bytes of an entry
///
/// The canonical encoding of the entry's ops region in the entry's binary
/// layout order, with the container regions and the proofs map excluded,
/// exactly as the entry encodes the region. The container regions stay
/// out: the unlock container is itself a statement over the freshness
/// these bytes compose, and including it in the composition would make
/// the container's own bytes part of the value it binds. The lock
/// containers speak through the pairing that runs their framed programs
/// over the composed record.
fn update_content(entry: &Entry) -> Vec<u8> {
    let mut content = Vec::new();
    Varuint(entry.ops.len()).encode_into_buffer(&mut content);
    entry
        .ops
        .iter()
        .for_each(|op| op.encode_into_buffer(&mut content));
    content
}

/// the key material each of the entry's update ops publishes
///
/// The map carries one material per update-op path. Two update ops on one
/// path that store distinct values leave the proposal's publication at
/// that path ambiguous: the proposal does not compose. Later-op sequencing
/// on a path stays replay's domain — the structural view counts every
/// update op and composes around the material the path's ops agree on.
fn published_materials(entry: &Entry) -> Result<BTreeMap<String, Vec<u8>>, ProposalError> {
    let mut materials: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for op in entry.ops() {
        let Op::Update(path, value) = op else {
            continue;
        };
        let stored = materials
            .entry(path.as_str().to_string())
            .or_insert_with(|| value.as_ref().to_vec());
        if stored.as_slice() != value.as_ref() {
            return Err(ProposalError::PositionCompose {
                msg: format!(
                    "the path {} carries two distinct published keys",
                    path.as_str()
                ),
            });
        }
    }
    Ok(materials)
}

/// compose a `update-position` record of the entry over one target path
///
/// Every record of a proposal shares its position fields; the records
/// differ only in the published path and the key material the target's ops
/// store. See the record convention of the module documentation.
///
/// # Errors
///
/// Reports [`ProposalError::PositionCompose`] when the record's link
/// fields do not decode canonically, which the multi-proof position
/// composition validates, and when the entry's update ops carry two
/// distinct published keys on one path.
fn compose_record(
    entry: &Entry,
    vlad: &Vlad,
    genesis_link: &Multihash,
    target: &str,
    material: &[u8],
) -> Result<UpdateContext, ProposalError> {
    let vlad_bytes: Vec<u8> = Vec::from(vlad.clone());
    update_position(
        &vlad_bytes,
        entry.seqno().as_u64(),
        &Vec::from(&entry.prev()),
        &Vec::from(entry.lipmaa.clone()),
        &Vec::from(genesis_link),
        entry.version().as_u64(),
        LOG_VERSION,
        material,
        target,
        &vlad_bytes,
        &update_content(entry),
    )
    .map_err(|error| ProposalError::PositionCompose {
        msg: error.to_string(),
    })
}

/// the target records of a proposed entry's evidence sweep
///
/// The canonical record targets the first affected path of the entry in
/// sorted order, and every other target record carries one affected path
/// each with the material that path's update ops store. See the record
/// convention of the module documentation.
#[derive(Clone, Debug)]
pub(crate) struct EvidenceTargets {
    /// the canonical record: the first affected path, or the empty path
    /// and the empty key when the entry affects nothing
    pub(crate) canonical: UpdateContext,
    /// one target record per affected path, keyed by the path string
    targets: BTreeMap<String, UpdateContext>,
    /// the key material each update-op path publishes
    materials: BTreeMap<String, Vec<u8>>,
}

impl EvidenceTargets {
    /// compose the target records of one proposed entry
    ///
    /// # Errors
    ///
    /// Reports [`ProposalError::PositionCompose`] when two update ops on
    /// one path store distinct materials, or when the record's link fields
    /// do not decode canonically, which the multi-proof position
    /// composition validates.
    pub(crate) fn compose(
        entry: &Entry,
        vlad: &Vlad,
        genesis_link: &Multihash,
    ) -> Result<Self, ProposalError> {
        let materials = published_materials(entry)?;
        let first_path = entry
            .affected_paths()
            .iter()
            .next()
            .map(|path| path.as_str().to_string());
        let canonical = compose_record(
            entry,
            vlad,
            genesis_link,
            first_path.as_deref().unwrap_or_default(),
            first_path
                .as_ref()
                .and_then(|path| materials.get(path))
                .map_or(&[][..], Vec::as_slice),
        )?;
        let mut targets = BTreeMap::new();
        for path in entry.affected_paths() {
            let target = compose_record(
                entry,
                vlad,
                genesis_link,
                path.as_str(),
                materials.get(path.as_str()).map_or(&[][..], Vec::as_slice),
            )?;
            targets.insert(path.as_str().to_string(), target);
        }
        Ok(Self {
            canonical,
            targets,
            materials,
        })
    }

    /// the target record of an affected path
    fn target(&self, path: &str) -> Option<&UpdateContext> {
        self.targets.get(path)
    }

    /// the foreign record of a path the entry does not affect, of the same
    /// target convention with the empty key
    fn foreign(&self, path: &str) -> UpdateContext {
        let mut record = self.canonical.clone();
        record.published_path = path.to_string();
        record.published_key = Vec::new();
        record
    }

    /// the publication target a key-publication container routes to
    ///
    /// The container names its proven key through the public-key attribute;
    /// the route is the publication target whose stored material equals
    /// that key: the target whose path the container's context attribute
    /// names when several paths publish the same material, and the only
    /// such target otherwise. `None` when the container carries no public
    /// key attribute or proves possession of a key no update op publishes.
    fn publication_route(&self, container: &Multiproof) -> Option<&UpdateContext> {
        let material = container.attributes.get(&AttrId::PublicKey)?;
        let mut candidates = self
            .materials
            .iter()
            .filter(|(_, stored)| stored.as_slice() == material.as_slice())
            .map(|(path, _)| path);
        let context = container.attributes.get(&AttrId::Context);
        let path = context
            .and_then(|value| {
                candidates
                    .clone()
                    .find(|path| path.as_bytes() == value.as_slice())
            })
            .or_else(|| candidates.next())?;
        self.targets.get(path)
    }
}

/// compose the pending entry's canonical `update-position` record
///
/// The record carries the pending entry's position values, the published
/// key path and material of the proposal's canonical target — the first
/// affected path of the entry in sorted order, with the material its
/// update ops store, or the empty path and the empty key when the entry
/// affects nothing —, the canonical bytes of the log identifier and
/// genesis entry link the caller supplies, and the entry's proposal content
/// bytes. The target records the evidence sweep routes against compose
/// through [`EvidenceTargets::compose`].
///
/// # Errors
///
/// Reports [`ProposalError::PositionCompose`] when the record's link
/// fields do not decode canonically, which the multi-proof position
/// composition validates, and when the entry's update ops carry two
/// distinct published keys on one path.
pub fn proposal_position(
    entry: &Entry,
    vlad: &Vlad,
    genesis_link: &Multihash,
) -> Result<UpdateContext, ProposalError> {
    let targets = EvidenceTargets::compose(entry, vlad, genesis_link)?;
    Ok(targets.canonical)
}

/// the site-side inputs of the structural acceptance gate
#[derive(Clone, Copy, Debug)]
pub struct ProposalInputs<'a> {
    /// the lock containers that govern the proposal: the log's first lock
    /// while the log has no entries, otherwise the last entry's locks
    pub governing_locks: &'a [Multiproof],
    /// the site's committed one-time-key consumption record, in the
    /// canonical guard export form; an empty slice carries no record
    pub consumed: &'a [u8],
    /// the declaration book the site files each lock container's
    /// declaration under
    pub book: &'a DeclarationBook,
    /// the log's genesis entry link: the null link while the log has none
    pub genesis_link: &'a Multihash,
}

/// the outcome of a proposal the gate admits
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateOutcome {
    /// the merged one-time-key consumption record the entry's verified
    /// containers produced, in the canonical guard export form the site
    /// persists for the next proposal
    pub consumed_one_time: Vec<u8>,
}

/// run the structural acceptance gate over one proposed entry
///
/// The gate runs the duties of the provenance-log specification in order:
///
/// 1. the entry's target records compose;
/// 2. the site's committed one-time-state record seeds the run's guard;
/// 3. every evidence blob decodes, routes to the record it speaks for by
///    its proof role, and verifies; the verified coverage joins by key
///    path, and no verified container reuses a one-time position the
///    committed record already holds;
/// 4. the per-path publication and authorization duties hold;
/// 5. an entry that changes the log's root lock containers installs its
///    root lock container, whose declaration the declaration book files
///    with the root declaration pattern.
///
/// # Errors
///
/// Reports the named [`ProposalError`] of the first duty the entry fails,
/// wrapped in the top-level crate error.
pub fn gate(entry: &Entry, inputs: &ProposalInputs<'_>) -> Result<GateOutcome, Error> {
    let targets = EvidenceTargets::compose(entry, &entry.vlad(), inputs.genesis_link)?;

    // the site's committed one-time-state record seeds the run's guard; an
    // empty slice carries no record
    let mut committed = SignStateGuard::new();
    if !inputs.consumed.is_empty() {
        committed
            .import(inputs.consumed)
            .map_err(|error| ProposalError::ConsumedState {
                msg: error.to_string(),
            })?;
    }

    // the verified-coverage state of the evidence sweep, keyed by path
    let mut authorized_paths: BTreeSet<String> = BTreeSet::new();
    let mut covered_publications: BTreeSet<String> = BTreeSet::new();

    for (name, blob) in &entry.proofs {
        // a blob that does not decode to a container rides the sweep
        // untouched: the entry's proofs map also carries the free-form
        // data the framed programs of the locks resolve
        let Ok(container) = Multiproof::try_from(blob.as_slice()) else {
            continue;
        };
        // the sweep routes before it verifies: each container speaks for
        // the record its authorization purpose selects
        match container.purpose() {
            Purpose::KeyPublicationAuthorization => {
                // proven possession of no key the entry publishes is the
                // unpublished-evidence condition: the pipeline's key binding
                // rejects it after the signature runs and hides the named
                // reason behind a generic verdict, so the gate names the
                // unpublished key now
                let Some(record) = targets.publication_route(&container) else {
                    let key = container
                        .attributes
                        .get(&AttrId::PublicKey)
                        .map_or_default(|bytes| lower_hex(bytes));
                    return Err(ProposalError::UnpublishedEvidence { key }.into());
                };
                verify_and_merge(&container, record, name, &mut committed)?;
                // the verified container covers its publication target
                covered_publications.insert(record.published_path.clone());
            }
            Purpose::LogEventAuthorization => {
                // the gate collects evidence against key paths, so an
                // authorization container names its path and fails closed
                // without one
                let Some(context) = container.attributes.get(&AttrId::Context) else {
                    return Err(ProposalError::UnattributedEvidence { name: name.clone() }.into());
                };
                let Ok(path) = std::str::from_utf8(context) else {
                    return Err(ProposalError::UnverifiedEvidence {
                        name: name.clone(),
                        msg: "the authorization context does not decode as a key path".to_string(),
                    }
                    .into());
                };
                // the container's named path is one the entry affects: its
                // verification covers that path. A named path the entry does
                // not affect verifies against the foreign record, rides, and
                // covers nothing; the consumption it performed still merges
                // with the site's record
                if let Some(record) = targets.target(path) {
                    verify_and_merge(&container, record, name, &mut committed)?;
                    authorized_paths.insert(path.to_string());
                } else {
                    let record = targets.foreign(path);
                    verify_and_merge(&container, &record, name, &mut committed)?;
                }
            }
            // a verified container carries a protocol purpose: the purpose
            // gate of the pipeline rejects the site-local purposes before
            // any signature work, so the arm stays beyond reach and fails
            // closed
            Purpose::SiteLocal(id) => {
                return Err(ProposalError::UnverifiedEvidence {
                    name: name.clone(),
                    msg: format!("the evidence carries no protocol purpose: SiteLocal({id:?})"),
                }
                .into());
            }
        }
    }

    // the publication duty: every published key path carries a verified
    // publication routed at its target
    for path in targets.materials.keys() {
        if !covered_publications.contains(path) {
            return Err(ProposalError::MissingKeyPublication { key: path.clone() }.into());
        }
    }
    // the authorization duty: every affected path carries a verified
    // context-attributed authorization container
    for path in targets.targets.keys() {
        if !authorized_paths.contains(path) {
            return Err(ProposalError::MissingAuthorization { path: path.clone() }.into());
        }
    }

    // the root-pattern rule: the genesis entry, or an entry whose lock
    // containers differ from the governing set, installs a new lock
    // container set for the log's root. A lock container that names no key
    // path through its context attribute, or names the root path, is a
    // root lock container; a container that names another path is a
    // path-scoped companion of the root set. The root path carries exactly
    // one lock container, and its declaration — the book's own structural
    // validation, not a digest comparison — carries the root pattern: the
    // ordered coverage contract through the two mandatory slots, with the
    // extensions of the later check positions admitted
    let changes_root =
        entry.seqno().as_u64() == 0 || entry.locks.as_slice() != inputs.governing_locks;
    if changes_root {
        let root_locks: Vec<(usize, &Multiproof)> = entry
            .locks
            .iter()
            .enumerate()
            .filter(|(_, lock)| {
                lock.attributes
                    .get(&AttrId::Context)
                    .is_none_or(|value| value.as_slice() == b"/")
            })
            .collect();
        match root_locks.as_slice() {
            [] => {
                return Err(ProposalError::RootPattern {
                    msg: "a proposal that changes the root path installs no root lock container: \
                          the genesis entry installs the root pattern, and a lock change \
                          reinstalls it"
                        .to_string(),
                }
                .into());
            }
            [(position, lock)] => {
                let bytes = Vec::from((*lock).clone());
                let declaration =
                    inputs
                        .book
                        .get(&bytes)
                        .ok_or_else(|| ProposalError::RootPattern {
                            msg: format!(
                                "root lock container at position {position} is not filed in the \
                            declaration book"
                            ),
                        })?;
                declaration.validate_root_pattern().map_err(|error| {
                    ProposalError::RootPattern {
                        msg: error.to_string(),
                    }
                })?;
            }
            _ => {
                return Err(ProposalError::RootPattern {
                    msg: "the log's root path carries exactly one lock container; a path-scoped \
                          companion names its path through the context attribute"
                        .to_string(),
                }
                .into());
            }
        }
    }

    // the outcome carries the merged one-time-state record: the committed
    // seed plus the consumption the verified containers introduced
    Ok(GateOutcome {
        consumed_one_time: committed.export(),
    })
}

/// the sweep's verification step of one routed container
///
/// The container verifies through the pipeline against a fresh probe guard:
/// the consumption the verify introduces lands in the probe, and the
/// committed record stays untouched until the probe passes. Every one-time
/// position the container consumed must be new for the site: a position the
/// committed record already holds is a reuse, and the verification rejects
/// before the state merges.
///
/// # Errors
///
/// Reports [`ProposalError::UnverifiedEvidence`] for a false verdict, and
/// the reuse and state errors of the consumption rules otherwise.
fn verify_and_merge(
    container: &Multiproof,
    update: &UpdateContext,
    name: &str,
    committed: &mut SignStateGuard,
) -> Result<(), Error> {
    let mut probe = SignStateGuard::new();
    if let Err(error) = verify_evidence(container, update, Some(&mut probe)) {
        return Err(ProposalError::UnverifiedEvidence {
            name: name.to_string(),
            msg: error.to_string(),
        }
        .into());
    }
    let fresh = probe.export();
    for (key, positions) in guard_pairs(&fresh)? {
        for position in positions {
            if committed.consumed_position(&key, position) {
                return Err(ProposalError::ReusedOneTimePosition {
                    key: lower_hex(&key),
                    position,
                }
                .into());
            }
        }
    }
    committed
        .import(&fresh)
        .map_err(|error| ProposalError::ConsumedState {
            msg: error.to_string(),
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{build_unlock, canonical_verifier_program, seal_lock};
    use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
    use multi_proof::{create_key_publication_pop, Declaration};
    use multi_trait::Null as _;
    use multi_util::CodecInfo as _;

    use crate::types::Version;
    use crate::{entry, Key, Op, SeqNo, Value};

    /// the fixed ml-dsa-65 secret key and its public key
    ///
    /// The seed is a fixed fixture: ml-dsa expands the 32-byte seed
    /// deterministically, so the keypair is the same in every build, and the
    /// codec is post-quantum, so the gate admits it in every build.
    fn ml_dsa_65_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new(multi_codec::Codec::MlDsa65Priv)
            .with_key_bytes(&[0x07u8; 32])
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (secret, public)
    }

    /// the second fixed ml-dsa-65 secret key and its public key of the
    /// two-key tests
    ///
    /// A different fixed seed from [`ml_dsa_65_keypair`]: a two-key entry
    /// publishes two distinct keys, and a stateless proof codec signs for
    /// both without any one-time state the two containers would have to
    /// advance through.
    fn second_ml_dsa_65_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new(multi_codec::Codec::MlDsa65Priv)
            .with_key_bytes(&[0x11u8; 32])
            .try_build()
            .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (secret, public)
    }

    /// the one-time merkle key and its public key of the reuse test
    ///
    /// The random depth-one merkle-Lamport key holds two one-time leaves.
    /// The codec is post-quantum, so the gate admits it in every build, and
    /// the stateful-key guard consumes its leaves.
    fn lamport_merkle_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new_from_random_bytes_with_depth(
            multi_codec::Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rand_010::rng(),
        )
        .unwrap()
        .try_build()
        .unwrap();
        let public = MultikeyViewBuilder::new(&secret)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        (secret, public)
    }

    /// the fixed log identifier of the gate tests
    fn fixture_vlad() -> Vlad {
        Vlad::default()
    }

    /// a lock container of the gate tests that installs no root lock
    ///
    /// The fixture is the crate's own test container: a structural container
    /// whose bytes no test needs to verify, distinguished by its comment.
    fn foreign_lock() -> Multiproof {
        crate::container::test_container("foreign-lock")
    }

    /// the root lock container of the gate tests
    fn root_lock() -> Multiproof {
        crate::container::test_container("root-lock")
    }

    /// a current-version entry with the ops, locks, seqno, prev link, and
    /// lipmaa link of the gate tests
    fn fixture_entry(
        ops: &[Op],
        locks: &[Multiproof],
        seqno: SeqNo,
        prev: &Multihash,
        lipmaa: &Multihash,
    ) -> Entry {
        entry::Builder::default()
            .with_vlad(&fixture_vlad())
            .with_seqno(seqno)
            .with_prev(prev)
            .with_lipmaa(lipmaa)
            .with_ops(ops)
            .with_locks(locks)
            .with_unlock(&Multiproof::null())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap()
    }

    /// an entry proof named `name`
    fn with_proof(mut entry: Entry, name: &str, blob: Vec<u8>) -> Entry {
        entry.proofs.insert(name.to_string(), blob);
        entry
    }

    /// the pending entry's position context, composed the way the gate
    /// composes it
    ///
    /// The shared position builder of the gate tests: the evidence builders
    /// bind their statements to one position, and the pipeline verifies
    /// against the composed record's fields, so the fixture composes the
    /// entry's fields exactly as the gate's record composition does.
    fn fixture_position(entry: &Entry, genesis_link: &Multihash) -> multi_proof::PositionContext {
        proposal_position(entry, &entry.vlad(), genesis_link)
            .unwrap()
            .position()
    }

    /// the authorization evidence of a key that names its key path
    ///
    /// The gate test helper replicates the multi-proof prover's
    /// authorization build with one difference: the statement carries the
    /// context attribute of the key path it speaks for instead of the
    /// key-purpose attribute, so the gate routes it to that path's target
    /// record. The proof codec, suite table, and signing steps are the
    /// prover's own, and a stateful key consumes one leaf per built
    /// container.
    ///
    /// The helper does not use `create_authorization_pop` because that entry
    /// point ties the proof role to the statement shape and never builds an
    /// authorization statement with a context attribute.
    fn context_authorization_pop(
        secret_key: &Multikey,
        suite: &str,
        position: &multi_proof::PositionContext,
        path: &str,
    ) -> Multiproof {
        use multi_proof::{registry, transcript, Family, Purpose, Role};
        use multi_sponge::SpongeMode;

        // the registered suite's proof codec and statefulness decide the
        // signing family and the leaf consumption of the build
        let row = registry::suite_for_name(suite)
            .unwrap_or_else(|| panic!("fixture suite {suite} is registered"));
        let _proof_codec = row
            .proof_codec
            .unwrap_or_else(|| panic!("fixture suite {suite} carries a proof codec"));
        let public_key = MultikeyViewBuilder::new(secret_key)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let key_codec = public_key.codec();
        let freshness = position.derive_freshness().unwrap();
        let statement = |proof_data: &[u8]| {
            multi_proof::Builder::new(
                Role::Prover,
                Family::SignedChallenge,
                Purpose::LogEventAuthorization,
            )
            .with_payload(proof_data.to_vec())
            .with_key_algorithm(key_codec)
            .with_public_key(&Vec::from(public_key.clone()))
            .with_subject(&position.subject)
            .with_freshness(&freshness)
            .with_scheme_suite(suite)
            .with_sponge_mode(SpongeMode::ACTIVE)
            .with_context(path)
            .try_build()
            .unwrap()
        };
        // the transcript binds the proof-free statement, so the placeholder
        // and the final statement derive one identical challenge
        let placeholder = statement(&[0u8; 1]);
        let mut ts = transcript::statement_transcript(&placeholder).unwrap();
        let challenge = multi_proof::sign_message_challenge(&placeholder, &mut ts).unwrap();
        let signing_key = MultikeyViewBuilder::new(secret_key).sign().build().unwrap();
        let signed = if row.one_time == registry::OneTimeProperty::OneTime {
            signing_key.sign_advance(&challenge, false, None).unwrap().0
        } else {
            signing_key.sign(&challenge, false, None).unwrap()
        };
        statement(&Vec::from(&signed))
    }

    /// the authorization evidence of the tests' secret key over the entry's
    /// position, bound to the affected path through its context attribute
    fn authorization_pop(
        secret: &Multikey,
        entry: &Entry,
        genesis_link: &Multihash,
        path: &str,
    ) -> Vec<u8> {
        Vec::from(context_authorization_pop(
            secret,
            "ml-dsa-65-v1",
            &fixture_position(entry, genesis_link),
            path,
        ))
    }

    /// the publication evidence of the tests' secret key over the entry's
    /// position, bound to the published path
    fn publication_pop(
        secret: &Multikey,
        entry: &Entry,
        genesis_link: &Multihash,
        path: &str,
    ) -> Vec<u8> {
        let pop = create_key_publication_pop(
            secret,
            "ml-dsa-65-v1",
            path.as_bytes(),
            &fixture_position(entry, genesis_link),
        )
        .unwrap();
        Vec::from(pop.proof)
    }

    /// the declaration book that files the root lock container's
    /// declaration with the root pattern
    fn root_book() -> DeclarationBook {
        let mut book = DeclarationBook::new();
        book.insert(&Vec::from(root_lock()), Declaration::root_pattern());
        book
    }

    /// the gate inputs of the gate tests
    fn fixture_inputs<'a>(
        governing: &'a [Multiproof],
        consumed: &'a [u8],
        book: &'a DeclarationBook,
        genesis_link: &'a Multihash,
    ) -> ProposalInputs<'a> {
        ProposalInputs {
            governing_locks: governing,
            consumed,
            book,
            genesis_link,
        }
    }

    #[test]
    fn test_the_genesis_entry_gates_with_its_duties_covered() {
        // the genesis entry publishes a key and touches a path; its root
        // lock container is filed with the root pattern, and its verified
        // authorization and publication containers cover both duties
        let (secret, public) = ml_dsa_65_keypair();
        let genesis_link = Multihash::default();
        let path = "/unit/published-path";
        let ops = vec![Op::Update(
            Key::try_from(path).unwrap(),
            Value::Data(Vec::from(public.clone())),
        )];
        let locks = vec![root_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::FIRST,
            &Multihash::default(),
            &Multihash::default(),
        );
        let authorization = authorization_pop(&secret, &entry, &genesis_link, path);
        let publication = publication_pop(&secret, &entry, &genesis_link, path);
        let entry = with_proof(
            with_proof(entry, "authorization", authorization),
            "publication",
            publication,
        );
        let book = root_book();
        let governing: Vec<Multiproof> = Vec::new();
        let inputs = fixture_inputs(&governing, &[], &book, &genesis_link);
        let outcome = gate(&entry, &inputs).unwrap();
        assert_eq!(outcome.consumed_one_time, SignStateGuard::new().export());
    }

    #[test]
    fn test_a_lock_installation_without_the_pattern_fails() {
        // a non-genesis entry that installs a root lock container resolves
        // the container's declaration in the book: the empty book rejects it
        let locks = vec![root_lock()];
        let governing = vec![foreign_lock()];
        let entry = fixture_entry(
            &[],
            &locks,
            SeqNo::new(1),
            &Multihash::default(),
            &Multihash::default(),
        );
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&governing, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::RootPattern { .. }))
        ));
    }

    #[test]
    fn test_a_lock_installation_with_the_pattern_passes() {
        // the same installation over a book that files the root lock
        // container's declaration with the root pattern gates clean
        let locks = vec![root_lock()];
        let governing = vec![foreign_lock()];
        let entry = fixture_entry(
            &[],
            &locks,
            SeqNo::new(1),
            &Multihash::default(),
            &Multihash::default(),
        );
        let book = root_book();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&governing, &[], &book, &genesis_link);
        gate(&entry, &inputs).unwrap();
    }

    #[test]
    fn test_an_affected_path_demands_authorization() {
        // an entry that touches a path without a verified authorization
        // container fails the authorization duty
        let locks = vec![foreign_lock()];
        let ops = vec![Op::Noop(Key::try_from("/unit/affected").unwrap())];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::MissingAuthorization { path }))
                if path == "/unit/affected"
        ));
    }

    #[test]
    fn test_a_published_key_demands_a_publication() {
        // an entry that publishes a key with a verified authorization
        // container but no publication container fails the publication duty
        let (secret, public) = ml_dsa_65_keypair();
        let path = "/unit/published-path";
        let ops = vec![Op::Update(
            Key::try_from(path).unwrap(),
            Value::Data(Vec::from(public.clone())),
        )];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let authorization = authorization_pop(&secret, &entry, &Multihash::default(), path);
        let entry = with_proof(entry, "authorization", authorization);
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::MissingKeyPublication { key }))
                if key == path
        ));
    }

    #[test]
    fn test_a_publication_container_without_a_published_key_is_unpublished() {
        // publication evidence while the entry publishes nothing names the
        // unpublished key the container proves
        let (secret, public) = ml_dsa_65_keypair();
        let locks = vec![foreign_lock()];
        let ops = vec![Op::Noop(Key::try_from("/unit/noop").unwrap())];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let blob = publication_pop(
            &secret,
            &entry,
            &Multihash::default(),
            "/unit/published-path",
        );
        let entry = with_proof(entry, "publication", blob);
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        let key = lower_hex(&Vec::from(public.clone()));
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::UnpublishedEvidence { key: named }))
                if named == key
        ));
    }

    #[test]
    fn test_evidence_of_a_foreign_position_is_unverified() {
        // a container bound to a different position fails the freshness
        // check and rejects the proposal with its name
        let (secret, public) = ml_dsa_65_keypair();
        let path = "/unit/published-path";
        let ops = vec![Op::Update(
            Key::try_from(path).unwrap(),
            Value::Data(Vec::from(public.clone())),
        )];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let mut foreign = fixture_position(&entry, &Multihash::default());
        foreign.seqno += 1;
        let pop =
            create_key_publication_pop(&secret, "ml-dsa-65-v1", path.as_bytes(), &foreign).unwrap();
        let blob = Vec::from(pop.proof);
        let entry = with_proof(entry, "publication", blob);
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::UnverifiedEvidence { name, .. }))
                if name == "publication"
        ));
    }

    #[test]
    fn test_a_blob_that_does_not_decode_rides_the_sweep() {
        // a blob that no container decode admits rides the sweep untouched:
        // the verified authorization and publication containers alongside it
        // still cover the entry's duties, and the sweep reports their
        // consumption alone
        let (secret, public) = ml_dsa_65_keypair();
        let path = "/unit/published-path";
        let ops = vec![Op::Update(
            Key::try_from(path).unwrap(),
            Value::Data(Vec::from(public.clone())),
        )];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let script_data = b"not a container".to_vec();
        let authorization = authorization_pop(&secret, &entry, &Multihash::default(), path);
        let publication = publication_pop(&secret, &entry, &Multihash::default(), path);
        let entry = with_proof(
            with_proof(
                with_proof(entry, "free-form-data", script_data),
                "authorization",
                authorization,
            ),
            "publication",
            publication,
        );
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        let outcome = gate(&entry, &inputs).unwrap();
        assert_eq!(outcome.consumed_one_time, SignStateGuard::new().export());
    }

    #[test]
    fn test_the_committed_one_time_record_survives_an_admitted_proposal() {
        // the site's record seeds the run's guard through a real record
        // call, and the merged outcome the gate reports carries the same
        // record back to the site
        let (secret, public) = ml_dsa_65_keypair();
        let mut committed = SignStateGuard::new();
        committed
            .record(b"the-commit-key-bytes".to_vec(), 7)
            .unwrap();
        let consumed = committed.export();
        let path = "/unit/published-path";
        let ops = vec![Op::Update(
            Key::try_from(path).unwrap(),
            Value::Data(Vec::from(public.clone())),
        )];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let authorization = authorization_pop(&secret, &entry, &Multihash::default(), path);
        let publication = publication_pop(&secret, &entry, &Multihash::default(), path);
        let entry = with_proof(
            with_proof(entry, "authorization", authorization),
            "publication",
            publication,
        );
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &consumed, &book, &genesis_link);
        let outcome = gate(&entry, &inputs).unwrap();
        assert_eq!(outcome.consumed_one_time, consumed);
    }

    #[test]
    fn test_an_entry_publishing_two_keys_gates_clean() {
        // update ops on two paths publish two keys, and the verified
        // context-bound authorization and publication containers of each
        // path cover both duties: the entry gates clean
        let (first_secret, first_public) = ml_dsa_65_keypair();
        let (second_secret, second_public) = second_ml_dsa_65_keypair();
        let first = "/unit/one";
        let second = "/unit/two";
        let ops = vec![
            Op::Update(
                Key::try_from(first).unwrap(),
                Value::Data(Vec::from(first_public.clone())),
            ),
            Op::Update(
                Key::try_from(second).unwrap(),
                Value::Data(Vec::from(second_public.clone())),
            ),
        ];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let first_authorization =
            authorization_pop(&first_secret, &entry, &Multihash::default(), first);
        let second_authorization =
            authorization_pop(&second_secret, &entry, &Multihash::default(), second);
        let first_publication =
            publication_pop(&first_secret, &entry, &Multihash::default(), first);
        let second_publication =
            publication_pop(&second_secret, &entry, &Multihash::default(), second);
        let entry = with_proof(
            with_proof(
                with_proof(
                    with_proof(entry, "one-authorization", first_authorization),
                    "two-authorization",
                    second_authorization,
                ),
                "one-publication",
                first_publication,
            ),
            "two-publication",
            second_publication,
        );
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        gate(&entry, &inputs).unwrap();
    }

    #[test]
    fn test_an_entry_publishing_two_keys_with_one_publication_missing_fails() {
        // the same two-key proposal with the second path's publication
        // container absent fails the publication duty at that path
        let (first_secret, first_public) = ml_dsa_65_keypair();
        let (second_secret, second_public) = second_ml_dsa_65_keypair();
        let first = "/unit/one";
        let second = "/unit/two";
        let ops = vec![
            Op::Update(
                Key::try_from(first).unwrap(),
                Value::Data(Vec::from(first_public.clone())),
            ),
            Op::Update(
                Key::try_from(second).unwrap(),
                Value::Data(Vec::from(second_public.clone())),
            ),
        ];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let first_authorization =
            authorization_pop(&first_secret, &entry, &Multihash::default(), first);
        let second_authorization =
            authorization_pop(&second_secret, &entry, &Multihash::default(), second);
        let first_publication =
            publication_pop(&first_secret, &entry, &Multihash::default(), first);
        let entry = with_proof(
            with_proof(
                with_proof(entry, "one-authorization", first_authorization),
                "two-authorization",
                second_authorization,
            ),
            "one-publication",
            first_publication,
        );
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::MissingKeyPublication { key }))
                if key == second
        ));
    }

    #[test]
    fn test_the_position_record_pins_the_entrys_wire_values() {
        // the canonical record targets the first affected path of the entry
        // in sorted order with the material that path's ops store, and pins
        // the subject, the log identifier, the sequence number, the links,
        // the versions, and the canonical ops content: the container
        // regions stay out of the content bytes
        let (_, public) = ml_dsa_65_keypair();
        let vlad = fixture_vlad();
        let genesis_link = Multihash::default();
        let path = "/unit/published-path";
        let ops = vec![
            Op::Update(
                Key::try_from(path).unwrap(),
                Value::Data(Vec::from(public.clone())),
            ),
            Op::Noop(Key::try_from("/unit/noop").unwrap()),
        ];
        let locks = vec![root_lock(), foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(42),
            &Multihash::default(),
            &Multihash::default(),
        );
        let position = proposal_position(&entry, &vlad, &genesis_link).unwrap();
        assert_eq!(position.subject, Vec::from(vlad.clone()));
        assert_eq!(position.log_vlad, Vec::from(vlad));
        assert_eq!(position.seqno, 42);
        assert_eq!(position.prev_link, Multihash::default());
        assert_eq!(position.lipmaa_link, Multihash::default());
        assert_eq!(position.log_genesis_link, genesis_link);
        assert_eq!(position.entry_version, Version::CURRENT.as_u64());
        assert_eq!(position.protocol_version, LOG_VERSION);
        // the first affected path in sorted order: the noop path sorts
        // before the published path, and its ops store no material
        assert_eq!(position.published_path, "/unit/noop");
        assert_eq!(position.published_key, Vec::<u8>::new());
        let mut expected = Vec::new();
        Varuint(ops.len()).encode_into_buffer(&mut expected);
        ops.iter()
            .for_each(|op| op.encode_into_buffer(&mut expected));
        assert_eq!(position.update_content, expected);
    }

    #[test]
    fn test_the_target_records_differ_only_in_their_routing_fields() {
        // the target set carries one record per affected path: every record
        // shares the canonical record's position fields and differs from it
        // in the published path and the key material the path's ops store
        let ops = vec![
            Op::Update(Key::try_from("/unit/one").unwrap(), Value::Data(vec![0x01])),
            Op::Noop(Key::try_from("/unit/noop").unwrap()),
            Op::Update(Key::try_from("/unit/two").unwrap(), Value::Data(vec![0x02])),
        ];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(7),
            &Multihash::default(),
            &Multihash::default(),
        );
        let targets =
            EvidenceTargets::compose(&entry, &fixture_vlad(), &Multihash::default()).unwrap();
        // one target per affected path, and the canonical record targets
        // the first affected path in sorted order
        assert_eq!(targets.targets.len(), 3);
        assert_eq!(targets.canonical.published_path, "/unit/noop");
        assert_eq!(targets.canonical.published_key, Vec::<u8>::new());
        for (path, record) in &targets.targets {
            assert_eq!(record.subject, targets.canonical.subject);
            assert_eq!(record.seqno, targets.canonical.seqno);
            assert_eq!(record.prev_link, targets.canonical.prev_link);
            assert_eq!(record.lipmaa_link, targets.canonical.lipmaa_link);
            assert_eq!(record.log_genesis_link, targets.canonical.log_genesis_link);
            assert_eq!(record.entry_version, targets.canonical.entry_version);
            assert_eq!(record.protocol_version, targets.canonical.protocol_version);
            assert_eq!(record.log_vlad, targets.canonical.log_vlad);
            assert_eq!(record.update_content, targets.canonical.update_content);
            assert_eq!(record.published_path, *path);
            match path.as_str() {
                "/unit/one" => assert_eq!(record.published_key, vec![0x01]),
                "/unit/two" => assert_eq!(record.published_key, vec![0x02]),
                "/unit/noop" => assert_eq!(record.published_key, Vec::<u8>::new()),
                path => panic!("unexpected target path {path}"),
            }
        }
    }

    #[test]
    fn test_a_path_with_two_materials_does_not_compose() {
        // two update ops on one path with distinct values leave the
        // proposal's published key ambiguous
        let ops = vec![
            Op::Update(Key::try_from("/unit/one").unwrap(), Value::Data(vec![0x01])),
            Op::Update(Key::try_from("/unit/one").unwrap(), Value::Data(vec![0x02])),
        ];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(1),
            &Multihash::default(),
            &Multihash::default(),
        );
        assert!(matches!(
            proposal_position(&entry, &fixture_vlad(), &Multihash::default()),
            Err(ProposalError::PositionCompose { .. })
        ));
    }

    #[test]
    fn test_a_reused_one_time_position_fails_the_gate() {
        // a verified stateful container consumes the one-time position the
        // site's committed record already holds: the gate names the key's
        // material and the reused position
        let (secret, _) = lamport_merkle_keypair();
        let ops = vec![Op::Noop(Key::try_from("/unit/affected").unwrap())];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let pop = context_authorization_pop(
            &secret,
            "lamport-merkle-blake3-256-v1",
            &fixture_position(&entry, &Multihash::default()),
            "/unit/affected",
        );
        let entry = with_proof(entry, "authorization", Vec::from(pop));
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();

        // the first run admits the proposal and reports the consumption the
        // stateful container produced: the record carries the leaf the
        // container consumed
        let first = fixture_inputs(&locks, &[], &book, &genesis_link);
        let outcome = gate(&entry, &first).unwrap();
        assert_ne!(outcome.consumed_one_time, Vec::<u8>::new());
        let pairs = guard_pairs(&outcome.consumed_one_time).unwrap();
        assert_eq!(pairs.len(), 1);
        let (key, positions) = pairs[0].clone();
        assert_eq!(positions, vec![0]);

        // the second run over the same container rejects the reuse of the
        // recorded position and names the key's material
        let second = fixture_inputs(&locks, &outcome.consumed_one_time, &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &second),
            Err(Error::Proposal(ProposalError::ReusedOneTimePosition {
                key: named,
                position
            })) if named == lower_hex(&key) && position == 0
        ));
    }

    #[test]
    fn test_each_affected_path_demands_its_own_authorization() {
        // an entry that touches two paths carries one context-bound
        // authorization container per path: both duties cover
        let (secret, _) = ml_dsa_65_keypair();
        let first = "/unit/one";
        let second = "/unit/two";
        let ops = vec![
            Op::Noop(Key::try_from(first).unwrap()),
            Op::Noop(Key::try_from(second).unwrap()),
        ];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let first_authorization = authorization_pop(&secret, &entry, &Multihash::default(), first);
        let second_authorization =
            authorization_pop(&secret, &entry, &Multihash::default(), second);
        let entry = with_proof(
            with_proof(entry, "one-authorization", first_authorization),
            "two-authorization",
            second_authorization,
        );
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        gate(&entry, &inputs).unwrap();
    }

    #[test]
    fn test_a_second_affected_path_without_authorization_fails() {
        // the same two-path entry with only the first path's authorization
        // container fails the authorization duty at the second path
        let (secret, _) = ml_dsa_65_keypair();
        let first = "/unit/one";
        let second = "/unit/two";
        let ops = vec![
            Op::Noop(Key::try_from(first).unwrap()),
            Op::Noop(Key::try_from(second).unwrap()),
        ];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let first_authorization = authorization_pop(&secret, &entry, &Multihash::default(), first);
        let entry = with_proof(entry, "one-authorization", first_authorization);
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::MissingAuthorization { path }))
                if path == second
        ));
    }

    #[test]
    fn test_an_authorization_without_a_context_is_unattributed() {
        // an authorization container that carries no context attribute
        // names no key path: the gate fails closed with the container's
        // proof name
        let (secret, public) = ml_dsa_65_keypair();
        let path = "/unit/published-path";
        let ops = vec![Op::Update(
            Key::try_from(path).unwrap(),
            Value::Data(Vec::from(public.clone())),
        )];
        let locks = vec![foreign_lock()];
        let entry = fixture_entry(
            &ops,
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let pop = build_unlock(
            &secret,
            "ml-dsa-65-v1",
            &fixture_position(&entry, &Multihash::default()),
        )
        .unwrap();
        let entry = with_proof(entry, "authorization", Vec::from(pop.proof));
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&entry, &inputs),
            Err(Error::Proposal(ProposalError::UnattributedEvidence { name }))
                if name == "authorization"
        ));
    }

    #[test]
    fn test_a_foreign_context_container_rides_and_merges() {
        // an authorization container whose context names a path the entry
        // does not affect verifies against the foreign record of the same
        // convention and rides: the first run admits it over an entry that
        // affects nothing, and the consumption its verification performed
        // merges with the site's record; the second run shows the same
        // container covers nothing, so a touched path still misses
        // authorization
        let (secret, _) = lamport_merkle_keypair();
        let locks = vec![foreign_lock()];
        let book = DeclarationBook::new();
        let genesis_link = Multihash::default();
        let rides_entry = fixture_entry(
            &[],
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let rides_pop = context_authorization_pop(
            &secret,
            "lamport-merkle-blake3-256-v1",
            &fixture_position(&rides_entry, &genesis_link),
            "/unit/foreign",
        );
        let rides_entry = with_proof(rides_entry, "foreign-authorization", Vec::from(rides_pop));
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        let outcome = gate(&rides_entry, &inputs).unwrap();
        assert_ne!(outcome.consumed_one_time, Vec::<u8>::new());

        let touched_entry = fixture_entry(
            &[Op::Noop(Key::try_from("/unit/affected").unwrap())],
            &locks,
            SeqNo::new(3),
            &Multihash::default(),
            &Multihash::default(),
        );
        let touched_pop = context_authorization_pop(
            &secret,
            "lamport-merkle-blake3-256-v1",
            &fixture_position(&touched_entry, &genesis_link),
            "/unit/foreign",
        );
        let touched_entry = with_proof(
            touched_entry,
            "foreign-authorization",
            Vec::from(touched_pop),
        );
        let inputs = fixture_inputs(&locks, &[], &book, &genesis_link);
        assert!(matches!(
            gate(&touched_entry, &inputs),
            Err(Error::Proposal(ProposalError::MissingAuthorization { path }))
                if path == "/unit/affected"
        ));
    }

    #[test]
    fn test_the_canonical_lock_seals_and_the_gate_files_it() {
        // the crate's own lock fixture flow: a genesis entry stages, the
        // canonical lock seals over the staged position, the unlock seals
        // over the same position, and the rebuilt entry gates clean over a
        // book that files the lock's declaration with the root pattern
        let (secret, public) = ml_dsa_65_keypair();
        let path = "/unit/published-path";
        let ops = vec![Op::Update(
            Key::try_from(path).unwrap(),
            Value::Data(Vec::from(public.clone())),
        )];
        let staged = entry::Builder::default()
            .with_vlad(&fixture_vlad())
            .with_seqno(SeqNo::FIRST)
            .with_ops(&ops)
            .with_unlock(&Multiproof::null())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let position = proposal_position(&staged, &staged.vlad(), &Multihash::default())
            .unwrap()
            .position();
        let lock = seal_lock(
            &canonical_verifier_program(),
            "ml-dsa-65-v1",
            &position,
            None,
            None,
        )
        .unwrap();
        let unlock = build_unlock(&secret, "ml-dsa-65-v1", &position).unwrap();
        let genesis = entry::Builder::default()
            .with_vlad(&fixture_vlad())
            .with_seqno(SeqNo::FIRST)
            .with_ops(&ops)
            .with_locks(std::slice::from_ref(&lock))
            .with_unlock(&unlock.proof)
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let authorization = authorization_pop(&secret, &genesis, &Multihash::default(), path);
        let publication = publication_pop(&secret, &genesis, &Multihash::default(), path);
        let genesis = with_proof(
            with_proof(genesis, "authorization", authorization),
            "publication",
            publication,
        );
        let mut book = root_book();
        let lock_key = Vec::from(lock.clone());
        book.insert(&lock_key, Declaration::root_pattern());
        let governing: Vec<Multiproof> = Vec::new();
        let genesis_link = Multihash::default();
        let inputs = fixture_inputs(&governing, &[], &book, &genesis_link);
        gate(&genesis, &inputs).unwrap();
    }
}
