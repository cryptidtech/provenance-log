// SPDX-License-Identifier: Apache-2.0

//! The log and the verification of an entry
//!
//! A log is one content-addressed chain of entries: the version, the
//! VLAD the log identifies by, the foot link, the head link, and the
//! entry map. The site's one-time consumption record rides the log as
//! site state: the equality and the wire form of the log compare and
//! carry the chain alone, and the record is the data the admission rules
//! grow.
//!
//! The verification of an entry runs in the order the provenance-log
//! specification fixes:
//!
//! 1. the entry-authorization lock: the committed `/entry` lock of a
//!    normal entry, or the genesis lock of the VLAD for a genesis entry
//! 2. the leaf lock of each key-publishing op, over the proposed state
//! 3. the locks rule: `Entry.locks` carries exactly the evaluated locks
//! 4. the ops of the entry, which the replay state applies
//!
//! Each lock run evaluates as a verifier over an empty stack, with a
//! fresh sponge and a check count of zero. One provider run serves one
//! lock run, and its one-time ledger seeds from the ledger the pass
//! threads. A failed step rejects the entry, and a failed append leaves
//! the log unchanged.
//!
//! The append re-verifies the whole log: the append builds the pending
//! log as a copy with the entry inserted, replays the copy, and commits
//! the entry, the head link, and the grown one-time record only after
//! every step of the replay passes. The structural acceptance gate runs
//! once more over the committed state the entry lands on, because a
//! well-formed log plays by the gate's duties alone.
//!
//! # The one-time ledger of a replay
//!
//! A replay starts with an empty ledger: every entry re-owns the leaves
//! its own runs consumed, so a second replay over a consumed log
//! verifies the same way the first one did. The ledger of the replay
//! grows entry by entry, and the seed the runs of one entry read is the
//! ledger the replay holds when the entry starts. A leaf position the
//! seed carries rejects the entry, so a log cannot consume one one-time
//! leaf twice.
//!
//! The site's committed record joins the seed of the appended entry
//! alone, so the admission of one entry rejects every leaf position the
//! site's record already holds, and keeps the positions of the earlier
//! entries out of the reuse check of their own replay.

use crate::entry::{Entry, SIGIL};
use crate::error::{EntryError, LogError, ProposalError};
use crate::pairs::{Kvp, OneTimePairs};
use crate::proof::Purpose;
use crate::provider::PlogProvider;
use crate::transcripts::{verify_genesis_lock, verify_lock};
use crate::types::{CheckCount, Version};
use multi_base::Base;
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo as CodecInfoTrait, EncodingInfo, Varuint};
use multi_vlad::Vlad;
use std::collections::BTreeMap;
use std::fmt as core_fmt;

/// the entry count a log wire may carry, from the crate limits
const MAX_ENTRIES_PER_LOG: usize = crate::limits::MAX_ENTRIES_PER_LOG;

/// The entry map of a log
pub type Entries = BTreeMap<Multihash, Entry>;

/// the validation outcome of one entry of a replay
///
/// The items of a verification pass carry the check count of the
/// entry-authorization run, the entry, the state the entry's ops leave,
/// and the one-time positions the entry's runs consumed against the keys
/// the runs declared. The state is a snapshot the item owns alone: the
/// pass does not share it with later entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedEntry {
    /// the check count of the entry-authorization run
    pub count: CheckCount,
    /// the entry the pass validated
    pub entry: Entry,
    /// the state the entry's ops leave behind
    pub state: Kvp,
    /// the one-time positions the entry's runs consumed in this pass
    pub consumed: OneTimePairs,
}

/// The provenance log object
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
    /// The first entry in the log
    pub foot: Multihash,
    /// The latest entry in the log
    pub head: Multihash,
    /// Entry objects are stored in a map indexed by their content address
    pub entries: Entries,
    /// The committed one-time-key consumption record of the site, in the
    /// canonical ledger export form the append rules seed the appended
    /// entry's runs from
    pub consumed_one_time: Vec<u8>,
}

impl PartialEq for Log {
    /// Equality compares the log's encoded content alone: the one-time
    /// record is site state, and carrying it in the comparison would
    /// break content equality
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.vlad == other.vlad
            && self.foot == other.foot
            && self.head == other.head
            && self.entries == other.entries
    }
}

impl Eq for Log {}

impl CodecInfoTrait for Log {
    /// Return that we are a Log object
    fn preferred_codec() -> Codec {
        SIGIL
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

/// The base-encoded form of a log
pub type EncodedLog = BaseEncoded<Log>;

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
        // add in the foot link, the canonical multihash encoding
        v.extend_from_slice(&Vec::from(&self.foot));
        // add in the head link, the canonical multihash encoding
        v.extend_from_slice(&Vec::from(&self.head));
        // add in the entry count
        Varuint(self.entries.len()).encode_into_buffer(v);
        // add in the entries, in the ascending link order of the map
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
    type Error = crate::Error;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (pl, _) = Self::try_decode_from(bytes)?;
        Ok(pl)
    }
}

impl<'a> TryDecodeFrom<'a> for Log {
    type Error = crate::Error;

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
        // decode the vlad, which the log rules hold to a real identifier
        let (vlad, ptr) = Vlad::try_decode_from(ptr)?;
        if vlad.is_null() {
            return Err(LogError::MissingVlad.into());
        }
        // decode the foot link
        let (foot, ptr) = Multihash::try_decode_from(ptr)?;
        // decode the head link
        let (head, ptr) = Multihash::try_decode_from(ptr)?;
        // decode the number of entries
        let (num_entries, ptr) = Varuint::<usize>::try_decode_from(ptr)?;
        if *num_entries > MAX_ENTRIES_PER_LOG {
            return Err(LogError::TooManyEntries(*num_entries, MAX_ENTRIES_PER_LOG).into());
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
                foot,
                head,
                entries,
                consumed_one_time: Vec::new(),
            },
            ptr,
        ))
    }
}

impl core_fmt::Debug for Log {
    fn fmt(&self, f: &mut core_fmt::Formatter) -> core_fmt::Result {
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

/// get an iterator over the entries in sequence number order
///
/// The map carries the entry links, whose order is content order, so
/// the iterator sorts the entries by their sequence numbers.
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

/// the verification pass over the entries of one log
///
/// The pass walks the entries in sequence-number order. Every entry
/// pairs with its alleged link, the map key it is stored under, and the
/// pass confirms the entry against its link before the chain checks
/// run, because the decode paths insert the keys unchecked.
struct VerifyIter<'a> {
    /// the entries of the pass with their alleged links, in entry order
    entries: Vec<(Multihash, &'a Entry)>,
    /// the number of entries the pass validated
    count: usize,
    /// the sequence number of the last validated entry
    previous: u64,
    /// the address of the last validated entry, null for the genesis
    previous_link: Multihash,
    /// the replay state, the ops of every validated entry applied
    state: Kvp,
    /// the canonical VLAD bytes every entry of the pass identifies
    vlad_bytes: Vec<u8>,
    /// the committed record the appended entry seeds from in addition
    committed_seed: Option<OneTimePairs>,
    /// the position of the appended entry in the pass
    appended: Option<usize>,
    /// the record the pass threads across the entries
    record: OneTimePairs,
}

impl<'a> Iterator for VerifyIter<'a> {
    type Item = Result<ReportedEntry, crate::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        // the next entry of the pass, with its alleged link
        let (alleged_link, entry) = self.entries.get(self.count)?;
        let alleged_link = alleged_link.clone();
        let entry = *entry;

        // the fail-closed wrap of one entry: every rejection below ends
        // the pass with the error, and the pass returns no further item
        match self.validate(&alleged_link, entry) {
            Ok(item) => Some(Ok(item)),
            Err(error) => {
                self.count = self.entries.len();
                Some(Err(error))
            }
        }
    }
}

impl<'a> VerifyIter<'a> {
    /// the fail-closed validation of one entry, in specification order
    fn validate(
        &mut self,
        alleged_link: &Multihash,
        entry: &'a Entry,
    ) -> Result<ReportedEntry, crate::Error> {
        // the log identity: every entry of the pass identifies the log's
        // own VLAD, in the canonical byte form of the VLAD
        if entry.vlad_bytes() != self.vlad_bytes {
            return Err(LogError::VerifyFailed {
                msg: "the entry does not identify the VLAD of the log".to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            }
            .into());
        }

        // the alleged link is the content address of the entry. The
        // verify is the enforcement point of the invariant the decode
        // paths leave unchecked.
        if entry.address() != alleged_link {
            return Err(LogError::EntryLinkMismatch.into());
        }

        // the first entry processed must be a true genesis, so a log
        // whose real genesis was stripped refuses every replay that
        // would treat a surviving entry as the genesis
        if self.count == 0 && !entry.is_genesis() {
            return Err(LogError::VerifyFailed {
                msg: "the first entry is not a genesis entry: the entry carries a \
                      sequence number above the first or a previous link that is \
                      not the null link"
                    .to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            }
            .into());
        }

        // the sequence number of the entry is the sequence number of the
        // last validated entry plus one, so a gap and a duplicate
        // sequence number reject alike
        if self.count > 0 && entry.seqno().as_u64() != self.previous + 1 {
            return Err(LogError::InvalidSeqno.into());
        }

        // the previous link is the exact address of the previous entry,
        // and the null link at the genesis entry
        if entry.prev_bytes() != Vec::from(&self.previous_link).as_slice() {
            return Err(LogError::VerifyFailed {
                msg: format!(
                    "the previous link of the entry does not match the address of \
                     the previous entry at seqno {}",
                    entry.seqno()
                ),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            }
            .into());
        }

        // the lipmaa link of an entry at a lipmaa position names the
        // exact address of its target
        if entry.seqno().is_lipmaa() {
            let expected = entry.seqno().lipmaa();
            let target = self
                .entries
                .iter()
                .find(|(_, target)| target.seqno().as_u64() == expected.as_u64())
                .map(|(_, target)| *target);
            match target {
                Some(target) => {
                    if entry.lipmaa_bytes() != Vec::from(target.address()).as_slice() {
                        return Err(LogError::InvalidLipmaaLink {
                            seqno: entry.seqno().as_u64(),
                            expected_target: expected.as_u64(),
                            actual_link: None,
                        }
                        .into());
                    }
                }
                None => {
                    return Err(LogError::VerifyFailed {
                        msg: format!(
                            "the lipmaa target entry at seqno {} is not in the log",
                            expected.as_u64()
                        ),
                        seqno: Some(entry.seqno().as_u64()),
                        entry_link: Some(entry.address().clone()),
                    }
                    .into());
                }
            }
        }

        // the proposed state: a copy of the replay state with the ops of
        // the entry applied, which the state rules of the store enforce
        let mut proposed = self.state.clone();
        proposed
            .apply_entry_ops(entry)
            .map_err(|why| LogError::UpdateKvpFailed {
                msg: why.to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        let committed = self.state.clone();

        // the seed the entry's runs read. The appended entry seeds from
        // the site's committed record in addition, so every leaf
        // position the record holds rejects the entry's runs.
        let record_seed = self.record.clone();
        let mut seed = record_seed.clone();
        if self.appended == Some(self.count) {
            if let Some(committed) = &self.committed_seed {
                seed.merge(committed);
            }
        }

        // the runs, the rules of the locks, and the applied replay state
        let run = Self::run_entry(entry, &committed, &proposed, &seed, &record_seed)?;

        // the replay state applies the ops of the validated entry, and
        // the pass advances over the entry
        self.state
            .apply_entry_ops(entry)
            .map_err(|why| LogError::UpdateKvpFailed {
                msg: why.to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        self.record = run.record;
        self.previous = entry.seqno().as_u64();
        self.previous_link = entry.address().clone();
        self.count += 1;
        Ok(ReportedEntry {
            count: run.count,
            entry: entry.clone(),
            state: proposed,
            consumed: run.consumed,
        })
    }

    /// run the locks of one entry, in specification order
    ///
    /// The entry-authorization run goes first, then one leaf run per
    /// key-publishing op, then the locks rule over the carried container
    /// list. One provider run serves one lock run, and the ledger
    /// threads across them, so a leaf position one run consumed rejects
    /// every later run of the same entry.
    fn run_entry(
        entry: &'a Entry,
        committed: &Kvp,
        proposed: &Kvp,
        seed: &OneTimePairs,
        record_seed: &OneTimePairs,
    ) -> Result<EntryRun, crate::Error> {
        // the resolved runs of the entry, with the rules of the locks
        // applied over them
        let runs = crate::proposal::resolve_runs(entry, committed, proposed)?;

        // the ledger the runs thread, grown from the seed of the entry
        let mut ledger = seed.clone();

        // the entry-authorization run
        let counted = match &runs.authorization {
            crate::proposal::RunAuthority::Authorization(lock) => {
                let provider = run_provider(Purpose::EventAuthorization, &ledger);
                let counted = verify_lock(lock, committed, proposed, entry, &provider, None)?;
                ledger = provider.consumed_snapshot();
                counted
            }
            crate::proposal::RunAuthority::Genesis(lock, vlad_multisig) => {
                let provider = run_provider(Purpose::EventAuthorization, &ledger);
                let counted = verify_genesis_lock(
                    lock,
                    vlad_multisig,
                    committed,
                    proposed,
                    entry,
                    &provider,
                )?;
                ledger = provider.consumed_snapshot();
                counted
            }
        };
        let count = pass_of(counted, "the entry-authorization lock", entry)?;

        // one leaf run per key-publishing op, over the lock the proposed
        // state binds at the path of the op
        for leaf in &runs.leaves {
            let provider = run_provider(Purpose::KeyPublication, &ledger);
            let counted = verify_lock(
                &leaf.lock,
                committed,
                proposed,
                entry,
                &provider,
                Some(leaf.path.as_str()),
            )?;
            ledger = provider.consumed_snapshot();
            pass_of(
                counted,
                &format!("the leaf lock of the publication at {}", leaf.path.as_str()),
                entry,
            )
            .map(|_| ())?;
        }

        // the exact-set rule over the carried container list
        crate::proposal::check_carried(entry, &runs)?;

        let consumed = consume_delta(&ledger, record_seed);
        Ok(EntryRun {
            count,
            record: ledger,
            consumed,
        })
    }
}

/// the run outcome of one entry
struct EntryRun {
    /// the check count of the entry-authorization run
    count: CheckCount,
    /// the record the pass holds after the entry
    record: OneTimePairs,
    /// the positions the entry's runs consumed over the seed
    consumed: OneTimePairs,
}

/// one provider for one lock run, seeded on the threaded ledger
fn run_provider(purpose: Purpose, seed: &OneTimePairs) -> PlogProvider {
    PlogProvider::new(purpose, Vec::new()).with_seed(seed)
}

/// the failure of a lock run that ends without a success
///
/// # Errors
///
/// Reports [`LogError::VerifyFailed`] when the run returned no count.
fn pass_of(
    counted: Option<CheckCount>,
    why: &str,
    entry: &Entry,
) -> Result<CheckCount, crate::Error> {
    counted.ok_or_else(|| {
        LogError::VerifyFailed {
            msg: format!("{why} ended without a success"),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        }
        .into()
    })
}

/// the positions one entry's runs consumed over the seed of the entry
fn consume_delta(after: &OneTimePairs, before: &OneTimePairs) -> OneTimePairs {
    let mut delta = OneTimePairs::new();
    for (key, positions) in after.pairs() {
        let carried = before.positions(key);
        for position in positions {
            if !carried.is_some_and(|set| set.contains(position)) {
                delta.insert(key, *position);
            }
        }
    }
    delta
}

/// build the verification pass over the entries of one log
///
/// The entries sort by sequence number under a stable sort, so equal
/// sequence numbers keep the ascending link order of the map and every
/// sequence-number competition rejects in the continuity checks before
/// any run reads it.
fn build_pass<'a>(
    log: &'a Log,
    committed_seed: Option<&OneTimePairs>,
    appended: Option<&Entry>,
) -> VerifyIter<'a> {
    let mut entries: Vec<(Multihash, &Entry)> = log
        .entries
        .iter()
        .map(|(link, entry)| (link.clone(), entry))
        .collect();
    entries.sort_by_key(|(_, entry)| entry.seqno().as_u64());
    let appended = appended.and_then(|appended| {
        entries
            .iter()
            .position(|(link, _)| link == appended.address())
    });
    VerifyIter {
        entries,
        count: 0,
        previous: 0,
        previous_link: Multihash::default(),
        state: Kvp::new(),
        vlad_bytes: log.vlad.encode_into(),
        committed_seed: committed_seed.cloned(),
        appended,
        record: OneTimePairs::new(),
    }
}

impl Log {
    /// get an iterator over the entries in sequence number order
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort_by_key(|entry| entry.seqno().as_u64());
        EntryIter {
            entries,
            current: 0,
        }
    }

    /// verify every entry of the log, in sequence number order
    ///
    /// The pass replays from an empty state and an empty ledger, and the
    /// site's committed record plays no role: every entry re-owns the
    /// leaves its own runs consumed. Each item carries the check count
    /// of the entry-authorization run, the entry, the state the entry's
    /// ops leave, and the one-time positions the entry's runs consumed.
    /// The first failure ends the pass.
    pub fn verify(&self) -> impl Iterator<Item = Result<ReportedEntry, crate::Error>> + '_ {
        build_pass(self, None, None)
    }

    /// try to add one entry to the log
    ///
    /// The append re-verifies the whole log over a copy with the entry
    /// inserted: the replay seeds the appended entry's runs from the
    /// threaded ledger and the site's committed record, so every leaf
    /// position the site already holds rejects the entry. The structural
    /// acceptance gate runs once more over the committed state the entry
    /// lands on. The entry, the head link, and the grown one-time record
    /// commit only after every step passes, so a rejected append leaves
    /// the log unchanged.
    ///
    /// # Errors
    ///
    /// Reports [`EntryError::InvalidVersion`] for an entry whose version
    /// differs from the current entry version, the import failure
    /// [`ProposalError::ConsumedState`] for a malformed committed
    /// record, the replay failure of the log, and the gate rejections of
    /// [`crate::proposal::gate`].
    pub fn try_append(&mut self, entry: &Entry) -> Result<(), crate::Error> {
        // the log plays only its own current entry version
        if entry.version() != Version::CURRENT {
            return Err(EntryError::InvalidVersion(entry.version().as_u64() as usize).into());
        }
        // the site's committed record, which seeds the appended entry
        let committed_seed = OneTimePairs::parse(&self.consumed_one_time).map_err(|why| {
            ProposalError::ConsumedState {
                msg: why.to_string(),
            }
        })?;
        // the fail-closed replay of the proposed log
        let link = entry.address().clone();
        let mut pending = self.clone();
        pending.entries.insert(link.clone(), entry.clone());
        let (mut record, committed_state) = replay(&pending, Some(&committed_seed), entry)?;

        // the gate re-checks the structural duties over the state the
        // entry lands on: the well-formed log plays by them
        crate::proposal::gate(entry, &committed_state)?;

        // the commit: the entry joins the map, the links advance, and
        // the record grows in the pass record over the committed seed
        if self.entries.is_empty() {
            self.foot = link.clone();
        }
        self.entries.insert(link.clone(), entry.clone());
        self.head = link;
        record.merge(&committed_seed);
        self.consumed_one_time = record.export();
        Ok(())
    }
}

/// replay one log to its end, and report the threaded record and the
/// committed state that precedes the appended entry
///
/// # Errors
///
/// Reports the first replay failure of the log.
fn replay(
    log: &Log,
    committed_seed: Option<&OneTimePairs>,
    appended: &Entry,
) -> Result<(OneTimePairs, Kvp), crate::Error> {
    let mut pass = build_pass(log, committed_seed, Some(appended));
    let appended_index = pass.appended;
    let mut state_before: Option<Kvp> = None;
    let mut previous_state: Option<Kvp> = None;
    for (consumed, item) in (&mut pass).enumerate() {
        let item = item?;
        if Some(consumed) == appended_index {
            state_before.clone_from(&previous_state);
        }
        previous_state = Some(item.state.clone());
    }
    let record = pass.record.clone();
    Ok((record, state_before.unwrap_or_default()))
}

/// Builder for Log objects
///
/// The builder carries the fields of the log. The build fills the foot
/// and the head from the entries the builder carries when the caller
/// leaves them unset, and the build rejects a log whose VLAD is missing
/// or null.
#[derive(Clone, Debug, Default)]
pub struct Builder {
    version: Version,
    vlad: Option<Vlad>,
    foot: Option<Multihash>,
    head: Option<Multihash>,
    entries: Entries,
}

impl Builder {
    /// build new with version
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// set the vlad identifier
    #[must_use]
    pub fn with_vlad(mut self, vlad: &Vlad) -> Self {
        self.vlad = Some(vlad.clone());
        self
    }

    /// set the foot link
    #[must_use]
    pub fn with_foot(mut self, foot: &Multihash) -> Self {
        self.foot = Some(foot.clone());
        self
    }

    /// set the head link
    #[must_use]
    pub fn with_head(mut self, head: &Multihash) -> Self {
        self.head = Some(head.clone());
        self
    }

    /// set the entries
    #[must_use]
    pub fn with_entries(mut self, entries: &Entries) -> Self {
        self.entries = entries.clone();
        self
    }

    /// add one entry to the map, and advance the links over it
    #[must_use]
    pub fn append_entry(mut self, entry: &Entry) -> Self {
        let link = entry.address().clone();
        if self.entries.is_empty() && self.foot.is_none() {
            self.foot = Some(link.clone());
        }
        if self.head.is_none() {
            self.head = Some(link.clone());
        }
        self.entries.insert(link, entry.clone());
        self
    }

    /// build a complete log
    ///
    /// The build rejects a log whose VLAD is missing or null, and fills
    /// the foot and the head from the entries in sequence-number order
    /// when the caller leaves them unset.
    ///
    /// # Errors
    ///
    /// Reports [`LogError::MissingVlad`] for a missing or a null VLAD.
    pub fn try_build(self) -> Result<Log, crate::Error> {
        let vlad = self.vlad.ok_or(LogError::MissingVlad)?;
        if vlad.is_null() {
            return Err(LogError::MissingVlad.into());
        }
        // the entry links fill from the entries in entry order
        let entries = self.entries;
        let (foot, head) = if entries.is_empty() {
            (self.foot.unwrap_or_default(), self.head.unwrap_or_default())
        } else {
            let mut list: Vec<&Entry> = entries.values().collect();
            list.sort_by_key(|entry| entry.seqno().as_u64());
            (
                self.foot.unwrap_or_else(|| list[0].address().clone()),
                self.head
                    .unwrap_or_else(|| list[list.len() - 1].address().clone()),
            )
        };
        Ok(Log {
            version: self.version,
            vlad,
            foot,
            head,
            entries,
            consumed_one_time: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Builder, Log};
    use crate::types::Version;
    use multi_trait::TryDecodeFrom;

    /// the builder rejects a log whose VLAD is missing
    #[test]
    fn test_build_rejects_a_missing_vlad() {
        let built = Builder::new().try_build();
        assert!(built.is_err());
    }

    /// an empty default log reports no items, and its wire decodes to a
    /// rejection because the wire carries no vlad
    #[test]
    fn test_an_empty_log_reports_no_items() {
        let empty = Log::default();
        assert_eq!(empty.verify().count(), 0, "an empty log reports no items");
        let wire = Vec::from(empty.clone());
        assert!(
            Log::try_decode_from(wire.as_slice()).is_err(),
            "a log whose wire carries no vlad rejects at decode"
        );
    }

    /// the current version is the version the builder carries
    #[test]
    fn test_the_builder_carries_the_current_version() {
        assert_eq!(Builder::new().version, Version::CURRENT);
    }
}
