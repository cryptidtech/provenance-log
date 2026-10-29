// SPDX-License-Identifier: FSL-1.1

//! The wacc evidence port over the multi-proof verifying pipeline
//!
//! The `check-evidence` operation of the typed wacc host interface runs
//! over the engine of this module. The engine holds the run's declared
//! evidence slots, the host-owned pending-entry position record, and the
//! run's stateful-key consumption guard. The engine reports the outcome of
//! one evidence check, and the host operation applies the outcome's
//! consumption rule to the run's check count. The engine can only reject;
//! it never admits.

use multi_proof::{
    update_position, verify_evidence, Declaration, Multiproof, MultiproofError, SignStateGuard,
    UpdateContext,
};
use std::collections::BTreeMap;
use wacc::ports::{EvidenceCheck, EvidenceOutcome, UpdatePosition};

/// the script reason of evidence bytes that decode to no container
const REASON_NO_DECODE: &str = "the evidence does not decode";

/// the script reason of evidence that no declared slot admits
const REASON_UNDECLARED: &str = "the evidence matches no declared slot";

/// the script reason of a declared slot whose entry carries no blob
const REASON_EMPTY_SLOT: &str = "the declared evidence slot carries no blob";

/// the script reason of a record whose subject differs
const REASON_RECORD_SUBJECT: &str = "the record's subject does not match the host's own";

/// the script reason of a record whose sequence number differs
const REASON_RECORD_SEQ_NO: &str = "the record's sequence number does not match the host's own";

/// the script reason of a record whose predecessor CID differs
const REASON_RECORD_PREV_CID: &str = "the record's previous CID does not match the host's own";

/// the script reason of a record whose lipmaa CID differs
const REASON_RECORD_LIPMAA_CID: &str = "the record's lipmaa CID does not match the host's own";

/// the script reason of a record whose genesis CID differs
const REASON_RECORD_GENESIS_CID: &str = "the record's genesis CID does not match the host's own";

/// the script reason of a record whose entry version differs
const REASON_RECORD_ENTRY_VERSION: &str =
    "the record's entry version does not match the host's own";

/// the script reason of a record whose protocol version differs
const REASON_RECORD_PROTOCOL_VERSION: &str =
    "the record's protocol version does not match the host's own";

/// the script reason of a record whose published key differs
const REASON_RECORD_PUBLISHED_KEY: &str =
    "the record's published key does not match the host's own";

/// the script reason of a record whose published path differs
const REASON_RECORD_PUBLISHED_PATH: &str =
    "the record's published path does not match the host's own";

/// the script reason of a record whose log vlad differs
const REASON_RECORD_LOG_VLAD: &str = "the record's log vlad does not match the host's own";

/// the script reason of a record whose update content differs
const REASON_RECORD_UPDATE_CONTENT: &str =
    "the record's update content does not match the host's own";

/// the script reason of a record that matches neither the canonical record
/// nor a target record
const REASON_RECORD_NO_TARGET: &str =
    "the record matches neither the host's canonical record nor a target record";

/// the per-run engine of the evidence port
///
/// One run owns one engine. The engine composes the host-owned
/// pending-entry record once, at construction, through the multi-proof
/// host composition of the position record: the CID fields decode
/// canonically there. A record that does not compose fails closed: every
/// check reports undeclared evidence and names the composition failure.
///
/// The engine pins the whole record. The composing site derives every
/// field of the record from its pending entry, so a script-supplied record
/// whose copy of any field differs rejects before any check runs and
/// consumes no check.
///
/// A composing site whose entry touches more than one key path supplies
/// target records through [`EvidenceEngine::with_targets`]: one record per
/// affected path, each sharing the canonical record's position fields and
/// differing in its two routing fields. A script-supplied record then
/// field-matches the canonical record or exactly one target, and the check
/// verifies against the matched record; the record matching neither
/// rejects with the no-target reason.
///
/// The engine holds the run's declared evidence slots and feeds every
/// admitted blob through the multi-proof verifying pipeline with the
/// engine's own stateful-key guard. The record and rollback duties of the
/// guard stay with the multi-proof verifier; the engine exposes the
/// consumption query and the export and import of the guard state for the
/// site's reuse check.
#[derive(Debug)]
pub struct EvidenceEngine {
    /// the host-owned pending-entry position record of the run
    position: UpdatePosition,
    /// the native record the position values compose into, or the
    /// fail-closed reason of a failed composition
    composed: Result<UpdateContext, String>,
    /// the target records of the run's affected key paths, each paired
    /// with the native record its values compose into or the reason of a
    /// failed composition, in the order the site supplied them
    targets: Vec<(UpdatePosition, Result<UpdateContext, String>)>,
    /// the declared evidence slots of the run
    declaration: Declaration,
    /// the stateful-key consumption guard of the run
    guard: SignStateGuard,
}

impl EvidenceEngine {
    /// compose the evidence engine of one run
    ///
    /// # Arguments
    ///
    /// * `position` - the host-owned pending-entry position values
    /// * `declaration` - the declared evidence slots of the run
    ///
    /// # Returns
    ///
    /// The engine of the run. A position record whose CID fields do not
    /// decode canonically composes to a fail-closed engine: every check
    /// reports undeclared evidence and names the composition failure.
    #[must_use]
    pub fn new(position: UpdatePosition, declaration: Declaration) -> Self {
        let composed = update_position(
            &position.subject,
            position.seq_no,
            &position.prev_cid,
            &position.lipmaa_cid,
            &position.genesis_cid,
            position.entry_version,
            position.protocol_version,
            &position.published_key,
            &position.published_path,
            &position.log_vlad,
            &position.update_content,
        )
        .map_err(|error| format!("the host's position record does not compose: {error}"));
        Self {
            position,
            composed,
            targets: Vec::new(),
            declaration,
            guard: SignStateGuard::new(),
        }
    }

    /// supply the target records of the run's affected key paths
    ///
    /// The composing site of an entry that touches more than one key path
    /// supplies one record per affected path: every target record shares
    /// the canonical record's position fields and differs from it in its
    /// two routing fields. Each target composes at supply time; a target
    /// record that does not compose fails the checks that route to it.
    /// See the record convention of the proposal module.
    ///
    /// # Arguments
    ///
    /// * `targets` - one pending-entry position record per affected key
    ///   path, in the site's order
    ///
    /// # Returns
    ///
    /// The engine of the run with the target records installed.
    #[must_use]
    pub fn with_targets(mut self, targets: Vec<UpdatePosition>) -> Self {
        self.targets = targets
            .into_iter()
            .map(|target| {
                let composed = update_position(
                    &target.subject,
                    target.seq_no,
                    &target.prev_cid,
                    &target.lipmaa_cid,
                    &target.genesis_cid,
                    target.entry_version,
                    target.protocol_version,
                    &target.published_key,
                    &target.published_path,
                    &target.log_vlad,
                    &target.update_content,
                )
                .map_err(|error| format!("the target record does not compose: {error}"));
                (target, composed)
            })
            .collect();
        self
    }

    /// whether the key's material carries a consumed one-time position
    ///
    /// The site applies the query before any winner comparison runs: a
    /// declared key whose material already carries the consumed one-time
    /// state position is a reuse, and a reuse rejects.
    #[must_use]
    pub fn consumed_position(&self, key: &[u8], position: u64) -> bool {
        self.guard.consumed_position(key, position)
    }

    /// serialize the consumed positions of the run's guard
    #[must_use]
    pub fn export_guard(&self) -> Vec<u8> {
        self.guard.export()
    }

    /// merge a serialized consumption record into the run's guard
    ///
    /// # Errors
    ///
    /// Reports the multi-proof guard-state error for any framing failure of
    /// the serialized record. A rejected import leaves the guard unchanged.
    pub fn import_guard(&mut self, state: &[u8]) -> Result<(), MultiproofError> {
        self.guard.import(state)
    }

    /// the fail-closed classification of one evidence check
    ///
    /// The `Err` carries an undeclared-evidence reason: the check fails
    /// closed and consumes no check. The `Ok` carries the outcome itself, a
    /// backed verdict or a failed check.
    fn check_outcome(
        &mut self,
        evidence: &[u8],
        position: &UpdatePosition,
    ) -> Result<EvidenceOutcome, String> {
        // the composed record gate: a position record the site could not
        // compose fails closed, before any check runs
        let canonical = self.composed.as_ref().map_err(Clone::clone)?;
        // the record guard: a script-supplied record whose copy of any
        // field differs rejects before any check runs. With target records
        // supplied, the record routes to the one target record it
        // field-matches, and the verify runs against the matched record's
        // composition; a record that matches neither rejects with the
        // no-target reason. Without target records the mismatch names its
        // first differing field. Both rejections consume no check.
        let routed: &UpdateContext = match record_field_mismatch(position, &self.position) {
            None => canonical,
            Some(reason) => {
                let matched = if self.targets.is_empty() {
                    return Err(reason.to_string());
                } else {
                    self.targets
                        .iter()
                        .find(|(target, _)| record_field_mismatch(position, target).is_none())
                        .ok_or_else(|| REASON_RECORD_NO_TARGET.to_string())?
                };
                matched.1.as_ref().map_err(Clone::clone)?
            }
        };
        // the declared slot whose entry carries no blob is a failed check,
        // and it consumes one; a declaration with no slot makes the empty
        // feed undeclared, which fails closed without a count
        if evidence.is_empty() {
            return if self.declaration.is_empty() {
                Err(REASON_UNDECLARED.to_string())
            } else {
                Ok(EvidenceOutcome::Failed(REASON_EMPTY_SLOT.to_string()))
            };
        }
        // a blob that decodes to no container is undeclared evidence
        let Ok(multiproof) = Multiproof::try_from(evidence) else {
            return Err(REASON_NO_DECODE.to_string());
        };
        // a decoded container that no declared slot admits is undeclared
        // evidence
        if self
            .declaration
            .matched_evidence_slot(&multiproof)
            .is_none()
        {
            return Err(REASON_UNDECLARED.to_string());
        }
        // the admitted blob rides the verifying pipeline with the run's
        // guard against the record it routed to: a false verdict is a
        // failed check, and it consumes one
        Ok(
            match verify_evidence(&multiproof, routed, Some(&mut self.guard)) {
                Ok(()) => EvidenceOutcome::Valid,
                Err(error) => EvidenceOutcome::Failed(error.to_string()),
            },
        )
    }
}

impl EvidenceCheck for EvidenceEngine {
    fn check_evidence(&mut self, evidence: &[u8], position: &UpdatePosition) -> EvidenceOutcome {
        // an Err reason is undeclared evidence: fail closed without a count
        self.check_outcome(evidence, position)
            .unwrap_or_else(EvidenceOutcome::Undeclared)
    }
}

/// the first field of the pending-entry record whose script copy differs
///
/// The comparison walks the record's fields in their record order and
/// names the first field whose values differ.
fn record_field_mismatch(script: &UpdatePosition, host: &UpdatePosition) -> Option<&'static str> {
    if script.subject != host.subject {
        return Some(REASON_RECORD_SUBJECT);
    }
    if script.seq_no != host.seq_no {
        return Some(REASON_RECORD_SEQ_NO);
    }
    if script.prev_cid != host.prev_cid {
        return Some(REASON_RECORD_PREV_CID);
    }
    if script.lipmaa_cid != host.lipmaa_cid {
        return Some(REASON_RECORD_LIPMAA_CID);
    }
    if script.genesis_cid != host.genesis_cid {
        return Some(REASON_RECORD_GENESIS_CID);
    }
    if script.entry_version != host.entry_version {
        return Some(REASON_RECORD_ENTRY_VERSION);
    }
    if script.protocol_version != host.protocol_version {
        return Some(REASON_RECORD_PROTOCOL_VERSION);
    }
    if script.published_key != host.published_key {
        return Some(REASON_RECORD_PUBLISHED_KEY);
    }
    if script.published_path != host.published_path {
        return Some(REASON_RECORD_PUBLISHED_PATH);
    }
    if script.log_vlad != host.log_vlad {
        return Some(REASON_RECORD_LOG_VLAD);
    }
    if script.update_content != host.update_content {
        return Some(REASON_RECORD_UPDATE_CONTENT);
    }
    None
}

/// the site-level registry of declared evidence slots, keyed by script
/// bytes
///
/// A site files the declaration of each script under the script's bytes
/// and resolves the declaration of the script it runs. The per-run engine
/// holds its own declaration; the book is the registry the site resolves
/// the run's declaration from.
#[derive(Clone, Debug, Default)]
pub struct DeclarationBook {
    /// the declarations keyed by the script bytes they carry
    book: BTreeMap<Vec<u8>, Declaration>,
}

impl DeclarationBook {
    /// an empty book
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// file a declaration under the script bytes
    ///
    /// # Returns
    ///
    /// The declaration the script bytes carried before, if any.
    pub fn insert(&mut self, script: &[u8], declaration: Declaration) -> Option<Declaration> {
        self.book.insert(script.to_vec(), declaration)
    }

    /// the declaration of the script bytes, if the book files them
    #[must_use]
    pub fn get(&self, script: &[u8]) -> Option<&Declaration> {
        self.book.get(script)
    }

    /// walk the book in ascending script-byte order
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &Declaration)> + '_ {
        self.book
            .iter()
            .map(|(script, declaration)| (script.as_slice(), declaration))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_cid::Cid;
    use multi_codec::Codec;
    use multi_key::{Multikey, ViewBuilder as MultikeyViewBuilder};
    use multi_proof::{
        create_authorization_pop, create_key_publication_pop, ProofKind, SchemeClass, Slot,
    };
    use multi_trait::{EncodeInto as _, Null as _};

    /// the fixed ml-dsa-65 secret key and its public key
    ///
    /// The seed is a fixed fixture: ml-dsa expands the 32-byte seed
    /// deterministically, so the keypair is the same in every build, and
    /// the codec is post-quantum, so the gate admits it in every build.
    fn ml_dsa_65_keypair() -> (Multikey, Multikey) {
        let secret = multi_key::Builder::new(Codec::MlDsa65Priv)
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

    /// the fixed position context of the engine tests
    ///
    /// The position values match the record fixture: every field the
    /// freshness derivation folds carries the same value on both sides.
    fn position_context() -> multi_proof::freshness::PositionContext {
        multi_proof::freshness::PositionContext {
            log_genesis_cid: Cid::null(),
            prev_cid: Cid::null(),
            seqno: 42,
            lipmaa_cid: Cid::null(),
            entry_version: 1,
            protocol_version: 1,
            subject: b"verifier-test-subject".to_vec(),
            log_vlad: b"verifier-test log vlad".to_vec(),
            update_content: b"verifier-test proposal content".to_vec(),
        }
    }

    /// the pending-entry position record of the engine tests
    ///
    /// The record carries the fixture position values: the CID fields ride
    /// the canonical bytes of the null CID, and the published key is the
    /// fixture public key's wire form.
    fn position_record(public: &Multikey) -> UpdatePosition {
        UpdatePosition {
            subject: b"verifier-test-subject".to_vec(),
            seq_no: 42,
            prev_cid: Cid::null().encode_into(),
            lipmaa_cid: Cid::null().encode_into(),
            genesis_cid: Cid::null().encode_into(),
            entry_version: 1,
            protocol_version: 1,
            published_key: Vec::from(public.clone()),
            published_path: "verifier-unit/published-path".to_string(),
            log_vlad: b"verifier-test log vlad".to_vec(),
            update_content: b"verifier-test proposal content".to_vec(),
        }
    }

    /// a declaration that admits the authorization kind over the fixture
    /// suite's single-signer class, reusable codecs included, the same
    /// extended slot the multi-proof verifier tests admit evidence through
    fn authorization_declaration() -> Declaration {
        Declaration::from_slots([Slot::admitting(
            [ProofKind::Authorization.id()],
            [SchemeClass::SingleSigner],
            false,
        )
        .unwrap()])
        .unwrap()
    }

    /// a declaration that admits the key-publication kind over the same
    /// class, and no other kind
    fn key_publication_declaration() -> Declaration {
        Declaration::from_slots([Slot::admitting(
            [ProofKind::ProofOfPossession.id()],
            [SchemeClass::SingleSigner],
            false,
        )
        .unwrap()])
        .unwrap()
    }

    #[test]
    fn test_valid_evidence_reports_a_backed_verdict() {
        // a declared authorization evidence rides the full pipeline: kind
        // and attribute rules, the codec allowlist, freshness, the binding
        // checks, and the signature check all run
        let (secret, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record.clone(), authorization_declaration());
        let pop = create_authorization_pop(&secret, "ml-dsa-65-v1", &position_context()).unwrap();
        let evidence = Vec::from(pop.proof);
        assert_eq!(
            engine.check_evidence(&evidence, &record),
            EvidenceOutcome::Valid
        );
    }

    #[test]
    fn test_empty_feed_fails_the_declared_slot() {
        // an empty feed over a declared slot is the slot whose entry
        // carries no blob: a failed check
        let (_, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record.clone(), authorization_declaration());
        assert_eq!(
            engine.check_evidence(b"", &record),
            EvidenceOutcome::Failed(REASON_EMPTY_SLOT.to_string())
        );
    }

    #[test]
    fn test_empty_feed_and_unknown_blobs_fail_closed_without_a_slot() {
        // a declaration with no slot declares nothing: the empty feed and
        // the undecodable blob are both undeclared evidence
        let (_, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record.clone(), Declaration::new());
        assert_eq!(
            engine.check_evidence(b"", &record),
            EvidenceOutcome::Undeclared(REASON_UNDECLARED.to_string())
        );
        assert_eq!(
            engine.check_evidence(b"junk", &record),
            EvidenceOutcome::Undeclared(REASON_NO_DECODE.to_string())
        );
    }

    #[test]
    fn test_garbage_blob_does_not_decode() {
        // a blob that decodes to no container is undeclared evidence, over
        // a declaration with declared slots too
        let (_, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record.clone(), authorization_declaration());
        assert_eq!(
            engine.check_evidence(b"junk", &record),
            EvidenceOutcome::Undeclared(REASON_NO_DECODE.to_string())
        );
    }

    #[test]
    fn test_foreign_record_values_reject_field_wise() {
        // the record guard names the first differing field, and a rejected
        // record consumes no check and leaves the guard's state untouched
        let (_, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record.clone(), authorization_declaration());
        let untouched = engine.export_guard();

        let mut foreign = record.clone();
        foreign.subject = b"another-subject".to_vec();
        assert_eq!(
            engine.check_evidence(b"junk", &foreign),
            EvidenceOutcome::Undeclared(REASON_RECORD_SUBJECT.to_string())
        );

        let mut foreign = record.clone();
        foreign.log_vlad = b"another vlad".to_vec();
        assert_eq!(
            engine.check_evidence(b"junk", &foreign),
            EvidenceOutcome::Undeclared(REASON_RECORD_LOG_VLAD.to_string())
        );

        assert_eq!(engine.export_guard(), untouched);
        assert!(!engine.consumed_position(&record.published_key, 0));
    }

    #[test]
    fn test_unadmitted_kind_is_undeclared() {
        // a decoded container that the declaration admits no slot for is
        // undeclared evidence: the authorization evidence stays undeclared
        // behind a key-publication-only declaration
        let (secret, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record.clone(), key_publication_declaration());
        let pop = create_authorization_pop(&secret, "ml-dsa-65-v1", &position_context()).unwrap();
        let evidence = Vec::from(pop.proof);
        assert_eq!(
            engine.check_evidence(&evidence, &record),
            EvidenceOutcome::Undeclared(REASON_UNDECLARED.to_string())
        );
    }

    #[test]
    fn test_false_verdict_fails_with_the_pipeline_reason() {
        // a declared blob whose verdict is false is a failed check: the
        // engine surfaces the pipeline's own message, the same failure the
        // native pipeline reports for the same inputs
        let (secret, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record.clone(), key_publication_declaration());
        let pop = create_key_publication_pop(
            &secret,
            "ml-dsa-65-v1",
            b"another/path",
            &position_context(),
        )
        .unwrap();
        let evidence = Vec::from(pop.proof);

        let composed = update_position(
            &record.subject,
            record.seq_no,
            &record.prev_cid,
            &record.lipmaa_cid,
            &record.genesis_cid,
            record.entry_version,
            record.protocol_version,
            &record.published_key,
            &record.published_path,
            &record.log_vlad,
            &record.update_content,
        )
        .unwrap();
        let multiproof = Multiproof::try_from(evidence.as_ref()).unwrap();
        let expected = verify_evidence(&multiproof, &composed, None)
            .unwrap_err()
            .to_string();

        assert_eq!(
            engine.check_evidence(&evidence, &record),
            EvidenceOutcome::Failed(expected)
        );
    }

    #[test]
    fn test_uncomposed_record_fails_closed() {
        // a position record whose CID field does not decode composes to a
        // fail-closed engine: every check reports undeclared evidence and
        // names the composition failure, whatever the script feeds
        let (_, public) = ml_dsa_65_keypair();
        let mut record = position_record(&public);
        record.genesis_cid = b"junk".to_vec();
        let mut engine = EvidenceEngine::new(record.clone(), authorization_declaration());

        let outcome = engine.check_evidence(b"", &record);
        let EvidenceOutcome::Undeclared(reason) = outcome else {
            panic!("the uncomposed record fails closed, got {outcome:?}");
        };
        assert!(reason.contains("does not compose"), "{reason}");

        let mut foreign = record.clone();
        foreign.subject.clear();
        let outcome = engine.check_evidence(b"junk", &foreign);
        let EvidenceOutcome::Undeclared(reason) = outcome else {
            panic!("the uncomposed record fails closed, got {outcome:?}");
        };
        assert!(reason.contains("does not compose"), "{reason}");
    }

    #[test]
    fn test_declaration_book_files_and_recovers_by_script_bytes() {
        let mut book = DeclarationBook::new();
        assert!(book.get(b"script-a").is_none());

        // a filing the bytes carry no declaration yet returns none
        assert_eq!(book.insert(b"script-a", authorization_declaration()), None);
        assert!(book.get(b"script-a").is_some());

        // a refiling of the same bytes returns the replaced declaration
        assert!(book.insert(b"script-a", Declaration::new()).is_some());

        // unfiled bytes carry nothing
        assert!(book.get(b"script-b").is_none());

        // the walk reports the ascending script-byte order
        book.insert(b"script-c", key_publication_declaration());
        assert_eq!(book.get(b"script-c"), Some(&key_publication_declaration()));
        let scripts: Vec<&[u8]> = book.iter().map(|(script, _)| script).collect();
        assert_eq!(
            scripts,
            vec![b"script-a".as_slice(), b"script-c".as_slice()]
        );
    }

    #[test]
    fn test_guard_accessors_query_export_and_import_state() {
        // the engine's guard starts empty: the export roundtrips, and a
        // malformed import rejects without a change
        let (_, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let mut engine = EvidenceEngine::new(record, Declaration::new());
        assert!(!engine.consumed_position(b"key-wire", 7));
        let empty = engine.export_guard();
        engine.import_guard(&empty).unwrap();
        assert!(engine.import_guard(b"junk").is_err());
        assert_eq!(engine.export_guard(), empty);
        assert!(!engine.consumed_position(b"key-wire", 7));

        // the state the multi-proof guard records carries across: the same
        // recorded position reports consumed through the engine's query
        let mut origin = SignStateGuard::new();
        origin.record(b"key-wire".to_vec(), 7).unwrap();
        let recorded = origin.export();
        engine.import_guard(&recorded).unwrap();
        assert!(engine.consumed_position(b"key-wire", 7));
    }

    /// a target record of the engine tests: the canonical record's shared
    /// position fields carrying one affected path's routing fields
    ///
    /// The target's published path carries no update op, so its key
    /// material is empty; every other field rides the canonical record.
    fn target_record(record: &UpdatePosition, path: &str) -> UpdatePosition {
        UpdatePosition {
            published_key: Vec::new(),
            published_path: path.to_string(),
            ..record.clone()
        }
    }

    #[test]
    fn test_a_target_record_verifies_its_bound_evidence() {
        // an engine with target records routes a script record that
        // field-matches a target: the context-bound evidence, built the way
        // the gate's context-bound authorization containers are, verifies
        // against the matched target record
        let (secret, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let target = target_record(&record, "/unit/affected");
        let mut engine =
            EvidenceEngine::new(record, authorization_declaration()).with_targets(vec![target]);
        let pop = crate::proposal::context_authorization_pop(
            &secret,
            "ml-dsa-65-v1",
            &position_context(),
            "/unit/affected",
        );
        let script_record = target_record(&position_record(&public), "/unit/affected");
        assert_eq!(
            engine.check_evidence(&Vec::from(pop), &script_record),
            EvidenceOutcome::Valid
        );
    }

    #[test]
    fn test_evidence_bound_to_another_path_fails_the_matched_record() {
        // the matched target record's published path binds the evidence: a
        // container whose context names another path fails the pipeline's
        // path binding over the matched record as a failed check
        let (secret, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let target = target_record(&record, "/unit/affected");
        let mut engine =
            EvidenceEngine::new(record, authorization_declaration()).with_targets(vec![target]);
        // the container names a path the matched record does not publish
        let pop = crate::proposal::context_authorization_pop(
            &secret,
            "ml-dsa-65-v1",
            &position_context(),
            "/unit/other",
        );
        let script_record = target_record(&position_record(&public), "/unit/affected");
        let EvidenceOutcome::Failed(reason) =
            engine.check_evidence(&Vec::from(pop), &script_record)
        else {
            panic!("the path binding must fail the verdict");
        };
        assert_eq!(
            reason,
            "the evidence's context does not bind the key path of the proposed update event"
        );
    }

    #[test]
    fn test_a_record_matching_no_target_is_undeclared() {
        // with target records supplied, a script record that field-matches
        // neither the canonical record nor any target is undeclared
        // evidence: it fails closed with the no-target reason, consumes no
        // check, and runs no signature work
        let (secret, public) = ml_dsa_65_keypair();
        let record = position_record(&public);
        let target = target_record(&record, "/unit/affected");
        let mut engine =
            EvidenceEngine::new(record, authorization_declaration()).with_targets(vec![target]);
        let pop = crate::proposal::context_authorization_pop(
            &secret,
            "ml-dsa-65-v1",
            &position_context(),
            "/unit/affected",
        );
        let script_record = target_record(&position_record(&public), "/unit/foreign");
        assert_eq!(
            engine.check_evidence(&Vec::from(pop), &script_record),
            EvidenceOutcome::Undeclared(REASON_RECORD_NO_TARGET.to_string())
        );
    }
}
