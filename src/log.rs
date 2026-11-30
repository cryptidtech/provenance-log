// SPDX-License-Identifier: Apache-2.0

//! # Container Authorization and the Two-Stage Pairing
//!
//! The log replays every entry's authorization through the multi-proof
//! statement protocol:
//!
//! 1. the entry's unlock container is an explicit prover multiproof, and
//!    its statement binds the author's public key, the position-derived
//!    freshness, and the subject identity the event's actor claims;
//! 2. each lock container of the governing set is a verifier multiproof
//!    whose family payload frames the verifier program the executor runs;
//! 3. the carrier of [`crate::container`] runs one pairing per (unlock,
//!    lock) pair: the executor derives the prover counterpart of the lock's
//!    framed program, runs it over the unlock to seal the run state under
//!    [`crate::container::RUN_NAMESPACE`], then runs the framed verifier
//!    program over the same unlock, and closes the pairing with the family
//!    verification over the recorded `sign-message` squeeze;
//! 4. the first lock whose pairing verifies wins, and only the winning
//!    run's one-time-state consumption merges into the entry's report;
//! 5. the winning entry's locks become the governing set of the next
//!    entry.
//!
//! Every pairing runs in a fresh [`ScriptContext`], so each pair's
//! namespace binding starts empty, and in a fresh stateful-key guard
//! seeded from the pass's committed consumption record, so a one-time
//! position an earlier entry consumed rejects the pairing's own family
//! verification.
//!
//! # Security
//!
//! - **Program Bounds**: the two-stage executor rejects an unresolvable
//!   data id, a fail-closed open of a deposit table the run did not
//!   record, and a program whose steps exceed the host caps; the
//!   multi-transcript caps bound every program.
//! - **Resource Limits**: per-entry operation, lock, and proof limits still
//!   apply, and the entry decode enforces them.
//! - **Input Validation**: entry links recompute from the entries' canonical
//!   bytes at admission, and each pairing revalidates both containers
//!   through the statement rules.
//!
//! See the [`limits`](crate::limits) module of the crate root for specific
//! resource constraints.

use crate::{
    container, entry, entry::ENTRY_FIELDS, error::EntryError, error::LogError,
    error::ProposalError, pairs::Kvp, pairs::OneTimePairs, proposal::gate,
    proposal::proposal_position, proposal::ProposalInputs, Entry, Error, Key, Version,
};
use core::fmt;
use multi_base::Base;
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_proof::{AttrId, KvpValue, Multiproof, ScriptContext, SignStateGuard};
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null as _, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varuint};
use multi_vlad::Vlad;
use std::collections::BTreeMap;

/// the multicodec provenance log codec
pub const SIGIL: Codec = Codec::ProvenanceLog;

/// the current version of provenance entries this supports
pub const LOG_VERSION: u64 = 2;

/// a base encoded provenance log
pub type EncodedLog = BaseEncoded<Log>;

/// the log entries type
///
/// The entries are keyed by the canonical multihash encoding of the
/// entry's content address: the map key is the target every other entry's
/// links name. The decode paths stay permissive and insert keys unchecked,
/// so verification is the enforcement gate for the key-vs-content rule.
pub type Entries = BTreeMap<Multihash, Entry>;

/// A cryptographically verifiable provenance log
///
/// A `Log` is a tamper-evident, append-only data structure composed of linked [`Entry`] objects.
/// Each entry represents a state transition whose authorization the entry's
/// lock containers run over the entry's unlock container.
///
/// # Structure
///
/// - **VLAD**: Verifiable Log Address - a stable identifier for the log
/// - **Entries**: Content-addressed entry objects stored in a `BTreeMap<Multihash, Entry>`
/// - **Head/Foot**: entry links of the most recent and first entries
/// - **First Lock**: the verifier container that authorizes the first entry
///
/// # Linking
///
/// Entries are linked via:
/// - **Prev links**: Each entry points to its immediate predecessor
/// - **Lipmaa links**: Skip-list style links providing O(log n) traversal
///
/// # Verification Process
///
/// Call [`verify()`](Self::verify) to validate the entire log:
///
/// 1. For each entry, confirm the entry against its alleged link
/// 2. For each entry, run the pairing of its unlock container with each
///    governing lock container through the two-stage executor
/// 3. The first verifying lock wins; the entry's operations apply to the
///    virtual key-value store
/// 4. Continue with the next entry
///
/// ```rust,no_run
/// # use provenance_log::Log;
/// # let log = Log::default();
/// for result in log.verify() {
///     match result {
///         Ok((run_count, entry, kvp)) => {
///             println!("Entry {} verified", entry.seqno());
///         }
///         Err(e) => {
///             eprintln!("Verification failed: {}", e);
///             break;
///         }
///     }
/// }
/// ```
///
/// # Builder Pattern
///
/// Use [`Builder`] to construct logs. The build seeds the log's first
/// lock from the VLAD's message: the container the VLAD signs is the
/// container the pairing runs for the log's first entry.
///
/// ```rust,no_run
/// use multi_vlad::Vlad;
/// use provenance_log::{log, Entry};
///
/// # let vlad = Vlad::default();
/// # let entry = Entry::default();
/// let log = log::Builder::new()
///     .with_vlad(&vlad)
///     .append_entry(&entry)
///     .try_build()
///     .unwrap();
/// ```
///
/// # Thread Safety
///
/// `Log` is `Send + Sync` as all fields are thread-safe.
#[derive(Clone, Default)]
pub struct Log {
    /// The version of this log format
    pub version: Version,
    /// Every log has a vlad identifier
    pub vlad: Vlad,
    /// The verifier container for the first entry
    pub first_lock: Multiproof,
    /// The first entry in the log
    pub foot: Multihash,
    /// The latest entry in the log
    pub head: Multihash,
    /// Entry objects are stored in a map indexed by their content address
    pub entries: Entries,
    /// The committed one-time-key consumption record of the log, in the
    /// canonical guard export form; the acceptance gate seeds its reuse
    /// checks with this record, and the consumption an admitted proposal's
    /// verified containers produced merges into it
    pub consumed_one_time: Vec<u8>,
}

impl PartialEq for Log {
    /// Equality compares the log's encoded content alone: the one-time-state
    /// record is site metadata, and carrying it in the comparison would
    /// break content equality
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.vlad == other.vlad
            && self.first_lock == other.first_lock
            && self.foot == other.foot
            && self.head == other.head
            && self.entries == other.entries
    }
}

impl Eq for Log {}

impl CodecInfo for Log {
    /// Return that we are a Log object
    fn preferred_codec() -> Codec {
        entry::SIGIL
    }

    /// Return that we are a Log
    fn codec(&self) -> Codec {
        Self::preferred_codec()
    }
}

impl EncodingInfo for Log {
    fn preferred_encoding() -> Base {
        Base::Base16Lower
    }

    fn encoding(&self) -> Base {
        Self::preferred_encoding()
    }
}

impl From<Log> for Vec<u8> {
    fn from(val: Log) -> Self {
        let mut v = Vec::default();
        val.encode_into_buffer(&mut v);
        v
    }
}

impl EncodeIntoBuffer for Log {
    fn encode_into_buffer(&self, v: &mut Vec<u8>) {
        // add in the provenance log sigil
        u64::from(SIGIL).encode_into_buffer(v);
        // add in the version
        Varuint(self.version.as_u64()).encode_into_buffer(v);
        // add in the vlad
        self.vlad.encode_into_buffer(v);
        // add in the verifier container for the first entry,
        // the canonical multiproof encoding
        v.extend_from_slice(&Vec::from(self.first_lock.clone()));
        // add in the foot link, the canonical multihash encoding
        v.extend_from_slice(&Vec::from(&self.foot));
        // add in the head link, the canonical multihash encoding
        v.extend_from_slice(&Vec::from(&self.head));
        // add in the entry count
        Varuint(self.entries.len()).encode_into_buffer(v);
        // add in the entries
        self.entries.iter().for_each(|(link, entry)| {
            v.extend_from_slice(&Vec::from(link));
            entry.encode_into_buffer(v);
        });
    }
}

impl EncodeInto for Log {
    fn encode_into(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        self.encode_into_buffer(&mut buffer);
        buffer
    }
}

impl<'a> TryFrom<&'a [u8]> for Log {
    type Error = Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (pl, _) = Self::try_decode_from(bytes)?;
        Ok(pl)
    }
}

impl<'a> TryDecodeFrom<'a> for Log {
    type Error = Error;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        // decode the sigil
        let (sigil, ptr) = Codec::try_decode_from(bytes)?;
        if sigil != SIGIL {
            return Err(LogError::MissingSigil.into());
        }
        // decode the version
        let (version, ptr) = Varuint::<u64>::try_decode_from(ptr)?;
        let version = Version::new(version.to_inner());
        if !version.is_supported() {
            return Err(LogError::InvalidVersion(version.as_u64() as usize).into());
        }
        // decode the vlad
        let (vlad, ptr) = Vlad::try_decode_from(ptr)?;
        // decode the verifier container for the first entry
        let (first_lock, ptr) = Multiproof::try_decode_from(ptr)?;
        // decode the foot link
        let (foot, ptr) = Multihash::try_decode_from(ptr)?;
        // decode the head link
        let (head, ptr) = Multihash::try_decode_from(ptr)?;
        // decode the number of entries
        let (num_entries, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        if *num_entries > crate::limits::MAX_ENTRIES_PER_LOG {
            return Err(
                LogError::TooManyEntries(*num_entries, crate::limits::MAX_ENTRIES_PER_LOG).into(),
            );
        }
        // decode the entries
        let (entries, ptr) = if *num_entries == 0 {
            (Entries::default(), ptr)
        } else {
            let mut entries = Entries::new();
            let mut p = ptr;
            for _ in 0..*num_entries {
                let (link, ptr) = Multihash::try_decode_from(p)?;
                let (entry, ptr) = Entry::try_decode_from(ptr)?;
                if entries.insert(link.clone(), entry).is_some() {
                    return Err(LogError::DuplicateEntry(link).into());
                }
                p = ptr;
            }
            (entries, p)
        };
        Ok((
            Self {
                version,
                vlad,
                first_lock,
                foot,
                head,
                entries,
                consumed_one_time: Vec::new(),
            },
            ptr,
        ))
    }
}

impl fmt::Debug for Log {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{:?} - {:?} - {:?} - {:?} - {:?} - Entries: {}",
            self.codec(),
            self.version,
            self.vlad,
            self.head,
            self.foot,
            self.entries.len()
        )
    }
}

struct EntryIter<'a> {
    entries: Vec<&'a Entry>,
    current: usize,
}

impl<'a> Iterator for EntryIter<'a> {
    type Item = &'a Entry;

    fn next(&mut self) -> Option<Self::Item> {
        match self.entries.get(self.current) {
            Some(e) => {
                self.current += 1;
                Some(e)
            }
            None => None,
        }
    }
}

/// the current and proposed key-value pair maps of one pairing run
///
/// the current map carries the replay state the key-value data ids read,
/// and the proposed map carries the entry field view of the pending entry:
/// the entry's own fields, its locks, and its proofs, with no entry op
/// applied before acceptance. Both maps key on the full key path strings
/// the executor resolves under its context path.
pub(crate) fn pair_maps(
    kvp: &Kvp<'_>,
    entry: &Entry,
) -> (BTreeMap<String, KvpValue>, BTreeMap<String, KvpValue>) {
    let mut current = BTreeMap::new();
    for (key, value) in kvp.iter() {
        current.insert(key.to_string(), pair_value(value));
    }
    let mut proposed = current.clone();
    // the pending entry's own ops publish ahead of the replay apply: the
    // pairing's state checks resolve the keys the entry publishes, and the
    // replay state folds the same ops alone after the entry verifies
    for op in entry.ops() {
        match op {
            crate::Op::Update(path, value) => {
                proposed.insert(path.to_string(), pair_value(value));
            }
            crate::Op::Delete(path) => {
                proposed.remove(path.as_str());
            }
            crate::Op::Noop(_) => {}
        }
    }
    // the entry's own field paths, locks, and named proofs resolve over
    // the pending entry's view: the container regions the entry carries
    // resolve before any replay apply reads them
    let field_paths = ENTRY_FIELDS
        .iter()
        .map(|path| (*path).to_string())
        .chain((0..entry.locks.len()).map(|index| format!("/locks/{index}")))
        .chain(entry.proofs.keys().map(|name| format!("/proofs/{name}")));
    for path in field_paths {
        let field = Key::try_from(path.as_str()).expect("the entry field paths parse as key paths");
        if let Some(value) = entry.get_value(&field) {
            proposed.insert(path, pair_value(&value));
        }
    }
    (current, proposed)
}

/// the key-value pair value of a store value
fn pair_value(value: &crate::Value) -> KvpValue {
    match value {
        crate::Value::Nil => KvpValue::Bin(Vec::new()),
        crate::Value::Str(text) => KvpValue::Str(text.clone()),
        crate::Value::Data(bytes) => KvpValue::Bin(bytes.clone()),
    }
}

/// the stateful-key guard of one pairing run
///
/// The guard carries the pass's committed consumption record, so a
/// one-time position an earlier entry consumed rejects this pairing's own
/// family verification. A fresh guard per pair keeps a failed pair's
/// consumption out of the committed record.
fn pair_guard(record: &[u8]) -> Result<SignStateGuard, Error> {
    let mut guard = SignStateGuard::new();
    if !record.is_empty() {
        guard
            .import(record)
            .map_err(|error| LogError::ProgramRejected {
                msg: format!("the committed one-time-state record does not import: {error}"),
            })?;
    }
    Ok(guard)
}

struct VerifyIter<'a> {
    /// each entry paired with its alleged link (the map key it is stored
    /// under). `next` confirms every entry against its alleged link before
    /// the chain checks run.
    entries: Vec<(Multihash, &'a Entry)>,
    seqno: usize,
    prev_seqno: usize,
    /// link of the previously-validated entry (null for the genesis check).
    /// The current entry's prev link must match this exactly — a null prev
    /// link mid-chain is a splice and must fail verification.
    prev_link: Multihash,
    kvp: Kvp<'a>,
    locks: Vec<Multiproof>,
    error: Option<Error>,
    /// The log identifier of the verified log, which composes into every
    /// entry's position record
    vlad: &'a Vlad,
    /// The genesis entry link of the verified log, which composes into the
    /// position records of the entries after the genesis one
    genesis_link: &'a Multihash,
    /// the committed one-time-state record of the pass, seeded from the
    /// log's record and grown by every admitted entry's consumption
    one_time_record: Vec<u8>,
}

impl<'a> VerifyIter<'a> {
    /// the fail-closed advance of the iterator: a rejected entry ends the
    /// pass and the error returns once
    fn reject(&mut self, error: Error) -> Option<Result<(usize, Entry, Kvp<'a>), Error>> {
        self.seqno = self.entries.len();
        self.error = Some(error);
        Some(Err(self
            .error
            .take()
            .expect("error should be Some as it was just set above")))
    }
}

impl<'a> Iterator for VerifyIter<'a> {
    type Item = Result<(usize, Entry, Kvp<'a>), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        // the per-entry one-time-state record resets: the report of this
        // entry's winning run must not carry the consumed positions of
        // any earlier entry
        self.kvp.reset_one_time();
        let (alleged_link, entry) = self.entries.get(self.seqno)?;
        let entry = *entry;

        // confirm the entry against its alleged link, the map key it is
        // stored under. Entry::address() recomputes the multihash link from
        // the serialized entry content, so a mismatch means the stored key
        // is not the content address of the entry. The decode paths stay
        // permissive and insert keys unchecked, so verification is the
        // enforcement gate for this invariant.
        if entry.address() != *alleged_link {
            return self.reject(LogError::EntryLinkMismatch.into());
        }

        // the first entry processed MUST be a true
        // genesis — sequence number 0 with a null prev link. The iterator
        // walks entries sorted by seqno and seeds `first_lock`; without this
        // guard, a log whose real genesis was stripped (truncation/splice)
        // would verify against `first_lock` as if a later surviving entry
        // were the genesis. A valid genesis always satisfies this, so honest
        // logs are unaffected.
        if self.seqno == 0 && (entry.seqno.as_u64() != 0 || !entry.prev().is_null()) {
            return self.reject(
                LogError::VerifyFailed {
                    msg: "first entry is not a valid genesis (seqno != 0 or prev not null)"
                        .to_string(),
                    seqno: Some(entry.seqno.as_u64()),
                    entry_link: Some(entry.address()),
                }
                .into(),
            );
        }

        // check the seqno meet the criteria
        if self.seqno > 0 && self.seqno != self.prev_seqno + 1 {
            return self.reject(LogError::InvalidSeqno.into());
        }

        // Validate prev link points to actual previous entry's link.
        // `prev_link` is seeded null: at seqno 0 the genesis guard already
        // required a null prev (matching the seed), and at seqno > 0 a null
        // prev link mid-chain is a splice that must fail verification.
        if entry.prev() != self.prev_link {
            return self.reject(
                LogError::VerifyFailed {
                    msg: format!(
                        "Entry prev link does not match previous entry link (seqno {})",
                        entry.seqno
                    ),
                    seqno: Some(entry.seqno.as_u64()),
                    entry_link: Some(entry.address()),
                }
                .into(),
            );
        }

        // Validate Lipmaa link if this entry should have one
        if entry.seqno.is_lipmaa() {
            let expected_lipmaa_seqno = entry.seqno.lipmaa();

            // Find the entry at the expected Lipmaa target sequence number
            let lipmaa_target_entry = self
                .entries
                .iter()
                .find(|(_, e)| e.seqno == expected_lipmaa_seqno);

            if let Some((_, target_entry)) = lipmaa_target_entry {
                // Verify the Lipmaa link points to the correct entry's link
                if entry.lipmaa != target_entry.address() {
                    return self.reject(
                        LogError::InvalidLipmaaLink {
                            seqno: entry.seqno.as_u64(),
                            expected_target: expected_lipmaa_seqno.as_u64(),
                            actual_link: None,
                        }
                        .into(),
                    );
                }
            } else {
                // Lipmaa target entry doesn't exist in log
                return self.reject(
                    LogError::VerifyFailed {
                        msg: format!(
                            "Lipmaa target entry at seqno {} not found in log",
                            expected_lipmaa_seqno
                        ),
                        seqno: Some(entry.seqno.as_u64()),
                        entry_link: Some(entry.address()),
                    }
                    .into(),
                );
            }
        }

        // the pairing run's composition: the pending entry's canonical
        // position record composes once per entry, and every pair of this
        // entry binds it. A seqno-0 entry composes with the null genesis
        // link: the log's foot does not exist before the log's own first
        // entry, so the rule every seqno-0 composition follows binds the
        // unlock to the pre-log state.
        let genesis_link = if entry.seqno.as_u64() == 0 {
            Multihash::default()
        } else {
            self.genesis_link.clone()
        };
        let update = match proposal_position(entry, self.vlad, &genesis_link) {
            Ok(update) => update,
            Err(error) => {
                return self.reject(
                    LogError::VerifyFailed {
                        msg: error.to_string(),
                        seqno: Some(entry.seqno.as_u64()),
                        entry_link: Some(entry.address()),
                    }
                    .into(),
                );
            }
        };
        // the pairing resolves its state ids against the log's root
        // branch: the lock programs frame their key paths without the
        // root separator, and the same absolute state path serves every
        // entry the log replays
        let context_path = String::from("/");
        let log_vlad: Vec<u8> = Vec::from(self.vlad.clone());
        let update_content = update.update_content.clone();
        // the VLAD's own combined commit: the genesis program's
        // identity checks read the commit as the pushed material the
        // `push-vlad-signature` step serves, so the seed installs the bare
        // Multisig the VLAD carries
        let vlad_signature = Vec::from(self.vlad.multisig());
        let (current, proposed) = pair_maps(&self.kvp, entry);
        // the committed one-time-state record at entry start seeds every
        // pair of this entry, so a failed pair's consumption never merges
        let entry_seed = self.one_time_record.clone();

        // run one pairing per governing lock container; the first verifying
        // lock wins, and only the winning run's consumption merges
        let mut won: Option<Vec<u8>> = None;
        let mut count = 0;
        let mut lock_fail_reason: Option<String> = None;
        for lock in &self.locks {
            let mut host = ScriptContext::new(
                current.clone(),
                proposed.clone(),
                context_path.clone(),
                log_vlad.clone(),
                update_content.clone(),
            );
            host.with_vlad_signature(vlad_signature.clone());
            let mut guard = match pair_guard(&entry_seed) {
                Ok(guard) => guard,
                Err(error) => {
                    return self.reject(error);
                }
            };
            count += 1;
            match container::run_two_stage(
                entry.unlock(),
                lock,
                &update,
                &mut host,
                Some(&mut guard),
            ) {
                Ok(outcome) => {
                    won = Some(outcome.consumed);
                    break;
                }
                Err(error) => {
                    lock_fail_reason = Some(error.to_string());
                }
            }
        }

        if let Some(exported) = won {
            // the winning run's consumption commit: the export carries the
            // committed record the pair seeded plus the positions this run
            // consumed, so only the new positions merge into the entry's
            // report
            let winner_pairs = match OneTimePairs::parse(&exported) {
                Ok(pairs) => pairs,
                Err(error) => {
                    return self.reject(
                        LogError::VerifyFailed {
                            msg: format!(
                                "the winning run's one-time-state record does not parse: {error}"
                            ),
                            seqno: Some(entry.seqno.as_u64()),
                            entry_link: Some(entry.address()),
                        }
                        .into(),
                    );
                }
            };
            let seed_pairs = if entry_seed.is_empty() {
                // the empty seed record and the fresh guard's export are
                // the same no-consumption state: the pair flow's own
                // import skips the empty record the same way
                OneTimePairs::new()
            } else {
                OneTimePairs::parse(&entry_seed).expect("the committed record parses")
            };
            let mut report = OneTimePairs::new();
            for (key, positions) in winner_pairs.pairs() {
                let seeded = seed_pairs.positions(key);
                for position in positions {
                    if !seeded.is_some_and(|consumed| consumed.contains(position)) {
                        report.insert(key, *position);
                    }
                }
            }
            // the entry report carries one entry's consumption alone
            self.kvp.merge_one_time(&report);
            // the committed record grows with the winning run's export, so
            // a one-time position this entry consumed rejects every later
            // entry's pairing
            self.one_time_record = exported;

            // the entry validated: apply its mutations to the kvp, so the
            // state the next entry's pairing reads carries this entry's
            // publishes. The pending entry's own ops ride the proposed map
            // only; the replay state sees them through this apply alone.
            if let Some(e) = self.kvp.apply_entry_ops(entry).err() {
                return self.reject(
                    LogError::UpdateKvpFailed {
                        msg: e.to_string(),
                        seqno: Some(entry.seqno.as_u64()),
                        entry_link: Some(entry.address()),
                    }
                    .into(),
                );
            }
            // update the locks to validate the next entry
            self.locks.clone_from(&entry.locks);
            // update the seqno and the expected prev link for the next entry
            self.prev_seqno = self.seqno;
            self.prev_link = entry.address();
            self.seqno += 1;
        } else {
            return self.reject(
                LogError::VerifyFailed {
                    msg: lock_fail_reason.map_or_else(
                        || "no lock container verified the entry".to_string(),
                        |r| format!("no lock container verified the entry: {r}"),
                    ),
                    seqno: Some(entry.seqno.as_u64()),
                    entry_link: Some(entry.address()),
                }
                .into(),
            );
        }

        // return the run count, validated entry, and kvp state
        Some(Ok((count, entry.clone(), self.kvp.clone())))
    }
}

impl Log {
    /// get an iterator over the entries in from head to foot
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        // get a list of Entry references, sort them by seqno
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort();
        EntryIter {
            entries,
            current: 0,
        }
    }

    /// Verifies all entries in the log
    ///
    /// The returned items carry the entry's run count: the pairing runs the
    /// entry's unlock container went through until a lock container's
    /// pairing verified, including the failed ones.
    pub fn verify(&self) -> impl Iterator<Item = Result<(usize, Entry, Kvp<'_>), Error>> {
        // get a list of the entries with their alleged links, sort by seqno
        let mut entries: Vec<(Multihash, &Entry)> = self
            .entries
            .iter()
            .map(|(link, entry)| (link.clone(), entry))
            .collect();
        entries.sort_by(|a, b| a.1.cmp(b.1));
        VerifyIter {
            entries,
            seqno: 0,
            prev_seqno: 0,
            prev_link: Multihash::default(),
            kvp: Kvp::default(),
            locks: vec![self.first_lock.clone()],
            error: None,
            vlad: &self.vlad,
            genesis_link: &self.foot,
            one_time_record: self.consumed_one_time.clone(),
        }
    }

    /// Try to add an entry to the p.log
    ///
    /// The structural acceptance gate runs over the appended entry before
    /// it joins the replay. A version-differing entry rejects before the
    /// gate: the log plays only its own current entry version. The
    /// one-time-state record the gate reports commits only after the
    /// replay succeeds.
    pub fn try_append(&mut self, entry: &Entry) -> Result<(), Error> {
        // a version-differing entry rejects before the gate: the log plays
        // only its own current entry version
        if entry.version != Version::CURRENT {
            return Err(EntryError::InvalidVersion(entry.version.as_u64() as usize).into());
        }
        // installation detection: the entry's root lock either re-carries
        // the standing root's framed program or frames a new one. The
        // standing root is the root lock the entry's locks replace: the
        // head entry's root lock, or the log's first lock while the head
        // entry carries no locks. The comparison reads the framed
        // programs' instruction lists: the lock containers re-seal per
        // authorized entry over the position block, so the instruction
        // list is the value that stays stable across the entries. A root
        // lock whose framed instruction list differs from the standing
        // one rejects: no in-place migration entry exists, and a root
        // installs its own structure through a genesis class only. A
        // root lock that frames no decodable program rejects with the
        // named root-pattern error.
        let entry_root = entry.locks.iter().find(|lock| {
            lock.attributes
                .get(&AttrId::Context)
                .is_none_or(|value| value.as_slice() == b"/")
        });
        if let Some(entry_root) = entry_root {
            let entry_program =
                container::decode_verifier_payload(entry_root.payload()).map_err(|error| {
                    ProposalError::RootPattern {
                        msg: format!(
                            "the entry's root lock container frames no decodable \
                        verifier program: {error}"
                        ),
                    }
                })?;
            let standing_lock = self
                .entries
                .get(&self.head)
                .and_then(|head| {
                    head.locks.iter().find(|lock| {
                        lock.attributes
                            .get(&AttrId::Context)
                            .is_none_or(|value| value.as_slice() == b"/")
                    })
                })
                .unwrap_or(&self.first_lock);
            let standing_program = container::decode_verifier_payload(standing_lock.payload())
                .map_err(|error| ProposalError::RootPattern {
                    msg: format!(
                        "the standing root lock container frames no decodable \
                        verifier program: {error}"
                    ),
                })?;
            if entry_program.instructions() != standing_program.instructions() {
                return Err(ProposalError::RootPattern {
                    msg: "the entry's root lock container frames a program the standing root \
                          does not carry: the root installs its own structure through a genesis \
                          class only"
                        .to_string(),
                }
                .into());
            }
        }
        // the gate runs over the pending current-version entry and reports
        // the merged one-time-state record of its verified containers
        let outcome = gate(
            entry,
            &ProposalInputs {
                consumed: &self.consumed_one_time,
                genesis_link: &self.foot,
            },
        )?;
        let link = entry.address();
        let mut plog = self.clone();
        plog.entries.insert(link.clone(), entry.clone());
        let vi = plog.verify();
        for ret in vi {
            if let Some(e) = ret.err() {
                return Err(LogError::VerifyFailed {
                    msg: e.to_string(),
                    seqno: None,
                    entry_link: Some(link.clone()),
                }
                .into());
            }
        }
        self.entries.insert(link.clone(), entry.clone());
        self.head = link;
        // the admitted proposal's consumption commits with the entry: a
        // failed replay leaves the site's record untouched
        self.consumed_one_time = outcome.consumed_one_time;
        // the log version derives from the entry versions: the maximum of the
        // carried entries; appending never lowers the version
        self.version = self
            .entries
            .values()
            .map(|entry| entry.version.as_u64())
            .max()
            .map_or(self.version, Version::new);
        Ok(())
    }
}

/// Builder for Log objects
#[derive(Clone)]
pub struct Builder {
    version: Version,
    vlad: Option<Vlad>,
    first_lock: Option<Multiproof>,
    foot: Option<Multihash>,
    head: Option<Multihash>,
    entries: Entries,
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            version: Version::CURRENT,
            vlad: None,
            first_lock: None,
            foot: None,
            head: None,
            entries: Entries::default(),
        }
    }
}

impl Builder {
    /// build new with version
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the Vlad
    pub fn with_vlad(mut self, vlad: &Vlad) -> Self {
        self.vlad = Some(vlad.clone());
        self
    }

    /// Set the verifier container for the first Entry
    pub fn with_first_lock(mut self, lock: &Multiproof) -> Self {
        self.first_lock = Some(lock.clone());
        self
    }

    /// Set the foot link
    pub fn with_foot(mut self, foot: &Multihash) -> Self {
        self.foot = Some(foot.clone());
        self
    }

    /// Set the head link
    pub fn with_head(mut self, head: &Multihash) -> Self {
        self.head = Some(head.clone());
        self
    }

    /// Set the passed in entries to the existing entries
    pub fn with_entries(mut self, entries: &Entries) -> Self {
        self.entries.append(&mut entries.clone());
        self
    }

    /// Add an entry at the head of the log and adjust the head and possibly
    /// the foot if this is the only entry
    pub fn append_entry(mut self, entry: &Entry) -> Self {
        let link = entry.address();
        self.head = Some(link.clone());
        // update the foot if this is the first entry
        if self.entries.is_empty() {
            self.foot = Some(link.clone());
        }
        self.entries.insert(link.clone(), entry.clone());
        self
    }

    /// Try to build the Log
    ///
    /// The log's first lock is the verifier container the VLAD signs: when
    /// the builder carries no explicit first lock, the build seeds it from
    /// the VLAD's message, so the container the pairing runs for the log's
    /// first entry is the container the VLAD signed, byte for byte.
    pub fn try_build(&self) -> Result<Log, Error> {
        let vlad = self.vlad.clone().ok_or(LogError::MissingVlad)?;
        let first_lock = match self.first_lock.clone() {
            Some(lock) => lock,
            None => container::first_lock(&vlad)?,
        };
        let foot = self.foot.clone().ok_or(LogError::MissingFoot)?;
        let head = self.head.clone().ok_or(LogError::MissingHead)?;
        let entries = self.entries.clone();
        if entries.is_empty() {
            return Err(LogError::MissingEntries.into());
        } else {
            // start at the head and walk the prev links to the foot to ensure
            // they are all connected
            let mut c = head.clone();
            let f = foot.clone();
            while c != f {
                if let Some(entry) = entries.get(&c) {
                    if c != entry.address() {
                        return Err(LogError::EntryLinkMismatch.into());
                    }
                    c = entry.prev();
                    if c.is_null() {
                        return Err(LogError::BrokenEntryLinks.into());
                    }
                } else {
                    return Err(LogError::BrokenPrevLink.into());
                }
            }
        }
        // the log version is the builder's version: every carried entry plays
        // the single supported entry version
        let version = self.version;
        Ok(Log {
            version,
            vlad,
            first_lock,
            foot,
            head,
            entries,
            consumed_one_time: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{container, Key, Op, SeqNo, Value};
    use multi_hash::mh;
    use multi_key::{Multikey, ViewBuilder};
    use multi_proof::SuppliedValues;
    use multi_vlad::Vlad as VladType;
    use std::collections::BTreeMap;

    /// the scheme suite the structural tests sign with: the fixed
    /// ml-dsa-65 suite, post-quantum and reusable, so the one-time guard
    /// stays out of the structural flows
    const SUITE: &str = "ml-dsa-65-v1";

    fn get_key_update_op(k: &str, key: &Multikey) -> Op {
        let kcv = ViewBuilder::new(key).conv().build().unwrap();
        let pk = kcv.to_public_key().unwrap();
        Op::Update(k.try_into().unwrap(), Value::Data(pk.into()))
    }

    fn get_hash_update_op(k: &str, preimage: &str) -> Op {
        let mut hash_builder = mh::Builder::new(Codec::Sha3512)
            .expect("SHA3-512 is a hashing codec, a builder for it should always be created");
        hash_builder.update(preimage.as_bytes());
        let mh = hash_builder.try_build().unwrap();
        Op::Update(k.try_into().unwrap(), Value::Data(mh.into()))
    }

    /// a fixed ml-dsa-65 keypair for the test flows
    fn ml_dsa_key(seed: u8) -> Multikey {
        multi_key::Builder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[seed; 32])
            .try_build()
            .unwrap()
    }

    /// mint a vlad identity and its first-lock container of the test flows
    ///
    /// A throwaway seqno-0 position composes over the null vlad, the
    /// canonical root lock seals over it, and the vlad mint signs the
    /// container as its identity commit: the container the pairing runs
    /// for the log's first entry is the container the vlad signed. The
    /// flow's real entries stage under the returned vlad, whose bytes the
    /// real positions bind, and the lock's own freshness stays out of
    /// every pairing the lock governs.
    fn mint_vlad(secret: &Multikey, suite: &str, message: Option<&str>) -> (VladType, Multiproof) {
        let staged = entry::Builder::default()
            .with_vlad(&VladType::default())
            .with_seqno(SeqNo::FIRST)
            .with_ops(&[])
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update =
            proposal_position(&staged, &VladType::default(), &Multihash::default()).unwrap();
        let lock = container::seal_lock(
            &container::canonical_verifier_program(),
            suite,
            &update.position(),
            None,
            message,
        )
        .unwrap();
        let vlad = multi_vlad::vlad::Builder::default()
            .with_signing_key(secret)
            .with_message(&Vec::from(lock.clone()))
            .try_build()
            .unwrap();
        (vlad, lock)
    }

    /// the proofs-map value of the test flows
    ///
    /// The entry's own authorization material at the canonical
    /// `/proofs/entry/` name: the map name carries the trailing slash the
    /// resolved path serves, so the pairing's push steps and the entry's
    /// proofs map resolve the same id.
    fn entry_proofs(material: &[u8]) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([(String::from("entry/"), Vec::from(material))])
    }

    /// one staged entry of the test flows
    ///
    /// The staged build composes the entry's position over a placeholder
    /// unlock, mints the unlock container over the entry's governing lock,
    /// and rebuilds the entry around the real unlock with the mint's
    /// authorization material at the `/proofs/entry/` name. The build-time
    /// composition and the replay composition agree because both exclude
    /// the unlock region from the position's content bytes.
    fn build_entry(
        vlad: &VladType,
        seqno: SeqNo,
        prev: Option<&Multihash>,
        genesis_link: &Multihash,
        ops: &[Op],
        locks: &[Multiproof],
        secret: &Multikey,
    ) -> Entry {
        let mut staged = entry::Builder::default()
            .with_vlad(vlad)
            .with_seqno(seqno)
            .with_ops(ops)
            .with_locks(locks)
            .with_unlock(&Multiproof::default());
        if let Some(prev) = prev {
            staged = staged.with_prev(prev);
        }
        let staged = staged.try_build(|_| Ok(BTreeMap::new())).unwrap();
        let update = proposal_position(&staged, vlad, genesis_link).unwrap();
        let unlock =
            container::build_unlock(secret, &locks[0], &update, &SuppliedValues::new()).unwrap();

        let mut builder = entry::Builder::default()
            .with_vlad(vlad)
            .with_seqno(seqno)
            .with_ops(ops)
            .with_locks(locks)
            .with_unlock(&unlock.unlock);
        if let Some(prev) = prev {
            builder = builder.with_prev(prev);
        }
        builder
            .try_build(|_| Ok(entry_proofs(&unlock.material)))
            .unwrap()
    }

    #[test]
    fn test_default() {
        let log = Log::default();
        assert_eq!(VladType::default(), log.vlad);
        assert_eq!(log.iter().next(), None);
    }

    #[test]
    fn test_builder() {
        let (secret, primary) = (ml_dsa_key(0x11), ml_dsa_key(0x12));
        let (vlad, first_lock) = mint_vlad(&secret, SUITE, None);

        let vlad_key_op = get_key_update_op("/vlad/key", &secret);
        let pubkey_op = get_key_update_op("/keys/primary", &primary);

        let staged = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_locks(&[Multiproof::default()])
            .with_ops(&[vlad_key_op.clone(), pubkey_op.clone()])
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        // the genesis entry composes its position with the null genesis
        // link: the rule every seqno-0 composition follows
        let update = proposal_position(&staged, &vlad, &Multihash::default()).unwrap();
        // the unlock's signer is the key the canonical state path
        // publishes: the pairing's program resolution binds the state key
        // material to the evidence's key material
        let unlock =
            container::build_unlock(&primary, &first_lock, &update, &SuppliedValues::new())
                .unwrap();

        let entry_first = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_locks(std::slice::from_ref(&first_lock))
            .with_ops(&[vlad_key_op, pubkey_op])
            .with_unlock(&unlock.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock.material)))
            .unwrap();
        let foot = entry_first.address();

        let log = Builder::new()
            .with_vlad(&vlad)
            .append_entry(&entry_first)
            .try_build()
            .unwrap();

        assert_eq!(vlad, log.vlad);
        assert!(!log.foot.is_null());
        assert!(!log.head.is_null());
        assert_eq!(log.foot, log.head);
        assert_eq!(log.foot, foot);
        assert_eq!(Some(&entry_first), log.iter().next());
        for ret in log.verify() {
            if let Some(e) = ret.err() {
                panic!("verify failed: {e}");
            }
        }
    }

    #[test]
    fn test_entry_chain() {
        // a four-entry chain of stateless-container flows: each entry's
        // unlock container binds the entry's position, the governing locks
        // carry over entry to entry, and the log replay verifies clean
        let author = ml_dsa_key(0x21);
        let secondary = ml_dsa_key(0x22);
        let (vlad, first_lock) = mint_vlad(&author, SUITE, None);

        let staged_first = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_ops(&[
                get_key_update_op("/vlad/key", &author),
                get_key_update_op("/keys/primary", &author),
            ])
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update_first = proposal_position(&staged_first, &vlad, &Multihash::default()).unwrap();
        let unlock_first =
            container::build_unlock(&author, &first_lock, &update_first, &SuppliedValues::new())
                .unwrap();
        let ops_first = staged_first.ops.clone();
        let e_first = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_locks(std::slice::from_ref(&first_lock))
            .with_ops(&[
                get_key_update_op("/vlad/key", &author),
                get_key_update_op("/keys/primary", &author),
            ])
            .with_unlock(&unlock_first.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock_first.material)))
            .unwrap();
        let link_first = e_first.address();
        assert_eq!(ops_first.len(), 2);

        // the later entries: the governing locks are the previous entry's,
        // and each entry publishes the next author key or publishes none
        let governing = vec![first_lock];
        let e_second = build_entry(
            &vlad,
            SeqNo::new(1),
            Some(&link_first),
            &link_first,
            &[
                get_key_update_op("/keys/primary", &secondary),
                get_hash_update_op("/hash", "for great justice"),
            ],
            &governing,
            &author,
        );
        let link_second = e_second.address();
        let e_third = build_entry(
            &vlad,
            SeqNo::new(2),
            Some(&link_second),
            &link_first,
            &[Op::Noop(Key::try_from("/keys/primary").unwrap())],
            &e_second.locks.clone(),
            &secondary,
        );
        let link_third = e_third.address();
        let e_fourth = build_entry(
            &vlad,
            SeqNo::new(3),
            Some(&link_third),
            &link_first,
            &[Op::Delete(Key::try_from("/hash").unwrap())],
            &e_third.locks.clone(),
            &secondary,
        );

        let log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&e_first.locks[0])
            .append_entry(&e_first)
            .append_entry(&e_second)
            .append_entry(&e_third)
            .append_entry(&e_fourth)
            .try_build()
            .unwrap();

        assert_eq!(4, log.entries.len());
        let mut iter = log.iter();
        assert_eq!(Some(&e_first), iter.next());
        assert_eq!(Some(&e_second), iter.next());
        assert_eq!(Some(&e_third), iter.next());
        assert_eq!(Some(&e_fourth), iter.next());
        assert_eq!(None, iter.next());
        let results: Vec<_> = log.verify().collect();
        for ret in &results {
            if let Some(e) = ret.as_ref().err() {
                panic!("verify failed: {e}");
            }
        }
        assert_eq!(results.len(), 4);
        // every entry's winning pairing is its first lock attempt
        assert!(results.iter().all(Result::is_ok));
    }

    #[test]
    fn test_lipmaa_link_position_verified() {
        // seqno 4 names the lipmaa position whose target is seqno 1: the
        // entry carries the seqno-1 entry's link, and the replay verifies
        // the link against the target entry's content address
        let author = ml_dsa_key(0x31);
        let (vlad, first_lock) = mint_vlad(&author, SUITE, None);
        let ops = vec![get_key_update_op("/keys/primary", &author)];

        let staged = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_ops(&ops)
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update = proposal_position(&staged, &vlad, &Multihash::default()).unwrap();
        let unlock =
            container::build_unlock(&author, &first_lock, &update, &SuppliedValues::new()).unwrap();
        let e_first = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_locks(std::slice::from_ref(&first_lock))
            .with_ops(&ops)
            .with_unlock(&unlock.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock.material)))
            .unwrap();
        let link_first = e_first.address();
        assert_eq!(SeqNo::new(4).lipmaa().as_u64(), 1);

        // seqnos 1, 2, 3: the plain predecessor entries the lipmaa
        // position links over
        let e_second = build_entry(
            &vlad,
            SeqNo::new(1),
            Some(&link_first),
            &link_first,
            &[],
            std::slice::from_ref(&first_lock),
            &author,
        );
        let e_third = build_entry(
            &vlad,
            SeqNo::new(2),
            Some(&e_second.address()),
            &link_first,
            &[],
            std::slice::from_ref(&first_lock),
            &author,
        );
        let e_fourth = build_entry(
            &vlad,
            SeqNo::new(3),
            Some(&e_third.address()),
            &link_first,
            &[],
            std::slice::from_ref(&first_lock),
            &author,
        );

        // the lipmaa position: the staged builder and the final build both
        // set the lipmaa link, so the unlock's bound position and the
        // entry's carried position agree
        let staged_lipmaa = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(4))
            .with_prev(&e_fourth.address())
            .with_lipmaa(&e_second.address())
            .with_ops(&[])
            .with_locks(std::slice::from_ref(&first_lock))
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update_lipmaa = proposal_position(&staged_lipmaa, &vlad, &link_first).unwrap();
        let unlock_lipmaa =
            container::build_unlock(&author, &first_lock, &update_lipmaa, &SuppliedValues::new())
                .unwrap();
        let e_lipmaa = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(4))
            .with_prev(&e_fourth.address())
            .with_lipmaa(&e_second.address())
            .with_ops(&[])
            .with_locks(std::slice::from_ref(&first_lock))
            .with_unlock(&unlock_lipmaa.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock_lipmaa.material)))
            .unwrap();

        let log = Builder::new()
            .with_vlad(&vlad)
            .append_entry(&e_first)
            .append_entry(&e_second)
            .append_entry(&e_third)
            .append_entry(&e_fourth)
            .append_entry(&e_lipmaa)
            .try_build()
            .unwrap();
        for ret in log.verify() {
            if let Some(e) = ret.as_ref().err() {
                panic!("the lipmaa-position log verifies: {e}");
            }
        }

        // a lipmaa link to the wrong entry rejects
        let staged_wrong = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(4))
            .with_prev(&e_fourth.address())
            .with_lipmaa(&e_fourth.address())
            .with_ops(&[])
            .with_locks(std::slice::from_ref(&first_lock))
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update_wrong = proposal_position(&staged_wrong, &vlad, &link_first).unwrap();
        let unlock_wrong =
            container::build_unlock(&author, &first_lock, &update_wrong, &SuppliedValues::new())
                .unwrap();
        let e_wrong = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(4))
            .with_prev(&e_fourth.address())
            .with_lipmaa(&e_fourth.address())
            .with_ops(&[])
            .with_locks(std::slice::from_ref(&first_lock))
            .with_unlock(&unlock_wrong.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock_wrong.material)))
            .unwrap();
        let bad = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&e_first.locks().next().unwrap().clone())
            .append_entry(&e_first)
            .append_entry(&e_second)
            .append_entry(&e_third)
            .append_entry(&e_fourth)
            .append_entry(&e_wrong)
            .try_build()
            .unwrap();
        let results: Vec<_> = bad.verify().collect();
        assert!(results
            .iter()
            .any(|r| matches!(r, Err(Error::Log(LogError::InvalidLipmaaLink { .. })))));
    }

    #[test]
    fn test_mid_log_null_prev_link_rejected() {
        // a mid-log entry whose prev link stays null is a spliced chain the
        // replay rejects before any pairing runs
        let author = ml_dsa_key(0x41);
        let (vlad, first_lock) = mint_vlad(&author, SUITE, None);
        let ops = vec![get_key_update_op("/keys/primary", &author)];

        let staged = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_ops(&ops)
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update = proposal_position(&staged, &vlad, &Multihash::default()).unwrap();
        let unlock =
            container::build_unlock(&author, &first_lock, &update, &SuppliedValues::new()).unwrap();
        let e_first = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_locks(std::slice::from_ref(&first_lock))
            .with_ops(&ops)
            .with_unlock(&unlock.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock.material)))
            .unwrap();

        // the spliced entry: no prev link, its own unlock carries nothing,
        // and the entry's fields are otherwise well-formed
        let e_spliced = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .with_ops(&[])
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        // build the Log directly (fields are public) so Log::try_build's
        // prev-chain walk does not reject it first; this models an
        // attacker-supplied serialized log
        let log = Log {
            version: Version::CURRENT,
            vlad: vlad.clone(),
            first_lock,
            foot: e_first.address(),
            head: e_spliced.address(),
            entries: BTreeMap::from([
                (e_first.address(), e_first.clone()),
                (e_spliced.address(), e_spliced.clone()),
            ]),
            ..Default::default()
        };

        let results: Vec<_> = log.verify().collect();
        let err = results
            .iter()
            .find_map(|r| r.as_ref().err())
            .expect("a mid-log entry with a null prev link must fail verification");
        assert!(
            err.to_string().contains("prev link does not match"),
            "expected a prev-link error, got: {err}"
        );
    }

    #[test]
    fn test_try_append_gates_a_current_entry_on_the_root_pattern() {
        use crate::error::ProposalError;

        let author = ml_dsa_key(0x51);
        let (vlad, first_lock) = mint_vlad(&author, SUITE, None);
        let ops = vec![get_key_update_op("/keys/primary", &author)];

        let staged = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_ops(&ops)
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update = proposal_position(&staged, &vlad, &Multihash::default()).unwrap();
        let unlock =
            container::build_unlock(&author, &first_lock, &update, &SuppliedValues::new()).unwrap();
        let e_first = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_locks(std::slice::from_ref(&first_lock))
            .with_ops(&ops)
            .with_unlock(&unlock.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock.material)))
            .unwrap();

        let mut log = Builder::new()
            .with_vlad(&vlad)
            .append_entry(&e_first)
            .try_build()
            .unwrap();

        // the entry installs a new lock container: the entry's root lock
        // frames the state-key program of another key path, whose framed
        // bytes the standing root does not carry, so the installation
        // detection rejects the append before the gate and the replay run,
        // naming the root pattern duty
        let new_lock = container::seal_lock(
            &container::state_key_program(
                &Key::try_from("/keys/rotation")
                    .expect("the rotation key path parses as a key path"),
            ),
            SUITE,
            &update.position(),
            None,
            None,
        )
        .unwrap();
        assert_ne!(new_lock, first_lock);
        let e_second = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .with_prev(&e_first.address())
            .with_locks(&[new_lock])
            .with_ops(&[])
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        assert!(matches!(
            log.try_append(&e_second),
            Err(Error::Proposal(ProposalError::RootPattern { .. }))
        ));
        // the rejected proposal leaves the log untouched
        assert!(!log.entries.contains_key(&e_second.address()));
        assert_eq!(log.head, e_first.address());
    }

    #[test]
    fn test_try_append_rejects_a_version_differing_entry() {
        use crate::error::EntryError;

        // a version-1 entry cannot come off the entry builder or the entry
        // decode: the log's wire-facing append path rejects it with the
        // named version error before the gate and the replay run
        let entry = entry::Builder::default()
            .with_vlad(&VladType::default())
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let mut log = Builder::new()
            .with_vlad(&VladType::default())
            .with_first_lock(&Multiproof::default())
            .append_entry(&entry)
            .try_build()
            .unwrap();

        let mut version_one = entry.clone();
        version_one.version = Version::new(1);
        assert!(matches!(
            log.try_append(&version_one),
            Err(Error::Entry(EntryError::InvalidVersion(1)))
        ));
        // the rejected append leaves the log untouched: the log holds only
        // the entry it was created with
        assert_eq!(log.entries.len(), 1);
    }

    #[test]
    fn test_stateful_one_time_reuse_rejected() {
        // the stateful suite's unlock container consumes one leaf through
        // the pairing's guard: the first entry's consumption seeds the
        // guard of every later pairing, so a second entry whose unlock
        // signs from the stale original state — leaf 0 again — rejects
        const XMSS_SUITE: &str = "xmss-2-10-256-v1";
        let mut rng = rand_010::rng();
        let xmss = multi_key::Builder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let author = ml_dsa_key(0x61);
        let (vlad, first_lock) = mint_vlad(&author, XMSS_SUITE, Some("reuse"));
        // the xmss stateful key is the log's authorization key at
        // /keys/primary, and the author key rides /vlad/key as the log
        // identity
        let ops = vec![
            get_key_update_op("/vlad/key", &author),
            get_key_update_op("/keys/primary", &xmss),
        ];

        let staged = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_ops(&ops)
            .with_unlock(&Multiproof::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        let update = proposal_position(&staged, &vlad, &Multihash::default()).unwrap();
        let unlock_valid =
            container::build_unlock(&xmss, &first_lock, &update, &SuppliedValues::new()).unwrap();
        let e_first = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_locks(std::slice::from_ref(&first_lock))
            .with_ops(&ops)
            .with_unlock(&unlock_valid.unlock)
            .try_build(|_| Ok(entry_proofs(&unlock_valid.material)))
            .unwrap();
        let link_first = e_first.address();

        // the valid pair verifies and reports the consumption it recorded
        let good = Builder::new()
            .with_vlad(&vlad)
            .append_entry(&e_first)
            .try_build()
            .unwrap();
        let results: Vec<_> = good.verify().collect();
        for ret in &results {
            assert!(
                ret.as_ref().is_ok(),
                "the leaf-0 log verifies: {:?}",
                ret.as_ref().err()
            );
        }
        // the pairing consumed one leaf: the entry report carries it. The
        // guard's consumption record keys by the public key's raw key
        // material bytes, the same keying the pairing's verifier run
        // records through, not the canonical wire encoding.
        let reported = results
            .iter()
            .find_map(|ret| ret.as_ref().ok())
            .expect("the all-ok pass above finds the report");
        let xmss_public = ViewBuilder::new(&xmss)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let xmss_material = ViewBuilder::new(&xmss_public)
            .data()
            .build()
            .unwrap()
            .key_bytes()
            .unwrap()
            .to_vec();
        assert!(reported
            .2
            .consumed_one_time()
            .positions(&xmss_material)
            .is_some());

        // seqno 1: the unlock container signs from the stale original
        // state, which produces the leaf-0 signature again — a reuse
        let stale_update = proposal_position(
            &entry::Builder::default()
                .with_vlad(&vlad)
                .with_seqno(SeqNo::new(1))
                .with_prev(&link_first)
                .with_ops(&[
                    get_key_update_op("/vlad/key", &author),
                    get_key_update_op("/keys/primary", &xmss),
                ])
                .with_locks(std::slice::from_ref(&first_lock))
                .with_unlock(&Multiproof::default())
                .try_build(|_| Ok(BTreeMap::new()))
                .unwrap(),
            &vlad,
            &link_first,
        )
        .unwrap();
        let stale_unlock =
            container::build_unlock(&xmss, &first_lock, &stale_update, &SuppliedValues::new())
                .unwrap();
        let e_reuse = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .with_prev(&link_first)
            .with_locks(std::slice::from_ref(&first_lock))
            .with_ops(&[
                get_key_update_op("/vlad/key", &author),
                get_key_update_op("/keys/primary", &xmss),
            ])
            .with_unlock(&stale_unlock.unlock)
            .try_build(|_| Ok(entry_proofs(&stale_unlock.material)))
            .unwrap();

        let reuse_log = Builder::new()
            .with_vlad(&vlad)
            .append_entry(&e_first)
            .append_entry(&e_reuse)
            .try_build()
            .unwrap();
        let results: Vec<_> = reuse_log.verify().collect();
        let err = results
            .iter()
            .find_map(|r| r.as_ref().err())
            .expect("the stale-leaf signature must be rejected by plog verification");
        assert!(
            err.to_string().contains("already consumed"),
            "expected a one-time reuse error, got: {err}"
        );
    }
}
