// SPDX-License-Identifier: Apache-2.0

//! The log and the verification of an entry
//!
//! A log is one content-addressed chain of entries: the version, the
//! VLAD the log identifies by, the foot link, the head link, and the
//! entry map. The site's one-time consumption record rides the log as
//! site state: the equality of the log compares and carries the chain
//! alone, and the record is the data the admission rules grow.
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
//! fresh transcript and a check count of zero. One provider run serves
//! one lock run, and its one-time ledger seeds from the ledger the pass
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
use crate::key::Key;
use crate::ladder::{Candidate, LadderError, select_winner};
use crate::limits::MAX_PROOFS_PER_ENTRY;
use crate::lock::LockBinding;
use crate::lock::ProofName;
use crate::op::Op;
use crate::pairs::{Kvp, OneTimePairs};
use crate::proof::Purpose;
use crate::provider::{PlogProviders, ProviderFactory};
use crate::types::{CheckCount, Pass, Version};
use crate::value::Value;
use multi_base::Base;
use multi_cid::Cid;
use multi_codec::Codec;
use multi_proof::Context;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo as CodecInfoTrait, EncodingInfo};
use multi_vlad::Vlad;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt as core_fmt;
use std::sync::Arc;

/// The entry map of a log
pub type Entries = BTreeMap<Cid, Entry>;

/// the validated run of one binding of the collection of one target
///
/// The verification report lists, for one target of the entry, the runs
/// of the target's collection each with its proof name and its pass, in
/// the order the rule fixes: the target's own binding first, then each
/// folder above it, up to the binding at `/`, whose single run is the
/// entry-authorization pass of the item itself. The targets sit in their
/// canonical (proof-name) order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedRun {
    /// the proof name the run carried
    pub name: ProofName,
    /// the pass of the run over its target
    pub pass: Pass,
}

/// the validation outcome of one entry of a replay
///
/// The items of a verification pass carry the pass of the
/// entry-authorization run, the entry, the state the entry's ops leave,
/// and the one-time positions the entry's runs consumed against the keys
/// the runs declared. The state is a snapshot the item owns alone: the
/// pass does not share it with later entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedEntry {
    /// the check count of the entry-authorization run
    pub count: CheckCount,
    /// the pass of the entry-authorization run: the count and the detail
    /// of the check that passed
    pub pass: Pass,
    /// the entry the pass validated
    pub entry: Entry,
    /// the state the entry's ops leave behind
    pub state: Kvp,
    /// the one-time positions the entry's runs consumed in this pass
    pub consumed: OneTimePairs,
    /// the per-target runs of the entry, each from the target to `/`
    pub runs: Vec<ReportedRun>,
}

/// The provenance log object
///
/// # Thread Safety
///
/// `Log` is `Send + Sync` as all fields are thread-safe.
#[derive(Clone)]
pub struct Log {
    /// The version of this log format
    pub version: Version,
    /// Every log has a vlad identifier
    pub vlad: Vlad,
    /// The CID of the first entry in the log
    pub foot: Cid,
    /// The CID of the latest entry in the log
    pub head: Cid,
    /// Entry objects are stored in a map indexed by their content address
    pub entries: Entries,
    /// The committed one-time-key consumption record of the site, in the
    /// canonical ledger export form the append rules seed the appended
    /// entry's runs from
    pub consumed_one_time: Vec<u8>,
    /// the verified chain facts the append fast path reads: the replay
    /// state, the threaded record, the governing list, and the seqno
    /// links of the last fully verified head chain, and nothing while
    /// the facts are absent. The crate's own append, replace, fork, and
    /// rebuild paths keep the facts; the fields the caller drives
    /// directly give no such promise, and a log whose caller mutates
    /// the entry map by hand must call `rebuild_one_time_record` to
    /// restore the facts
    pub(crate) verified_chain: Option<VerifiedChain>,
}

/// the verified chain facts the append fast path reads
///
/// The facts of one fully verified head chain: the replay state after
/// the head entry, whose undo stack the quiet applies leave empty, the
/// threaded one-time record, the governing binding list the next entry's
/// runs read, the seqno-indexed links the lipmaa check reads, and the
/// retired key bytes. The append fast path checks a follow-up entry
/// against these facts alone, and every fast path success renews them.
#[derive(Clone)]
pub(crate) struct VerifiedChain {
    /// the replay state the entries the chain carried leave
    pub(crate) committed: Kvp,
    /// the one-time record the entries and their runs threaded, whose
    /// share the appended entries' runs read beside the site's
    /// committed record
    pub(crate) record: Arc<OneTimePairs>,
    /// the governing binding list the next entry's runs read
    pub(crate) governing: Vec<LockBinding>,
    /// the seqno-addressed links of the chain, the index the lipmaa
    /// check reads
    pub(crate) links: BTreeMap<u64, Cid>,
    /// the retired key bytes the entries of the chain left
    pub(crate) retired: BTreeSet<Vec<u8>>,
    /// the sequence number of the head entry
    pub(crate) previous: u64,
    /// the address the head entry carries, the link the next entry's
    /// previous link rides
    pub(crate) previous_link: Cid,
}

impl Default for Log {
    /// The default log carries the null links, which a complete log
    /// always replaces
    fn default() -> Self {
        Self {
            version: Version::default(),
            vlad: Vlad::default(),
            foot: Cid::null(),
            head: Cid::null(),
            entries: Entries::default(),
            consumed_one_time: Vec::new(),
            verified_chain: None,
        }
    }
}

impl PartialEq for Log {
    /// Equality compares the log's encoded content alone: the one-time
    /// record is site state, so carrying it in the comparison would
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
        crate::serde::multiformats::log::encode_into_buffer(self, v);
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

    /// The decoder reads the canonical multiformats sigil frame, whose
    /// sigil varuint opens the frame, and the complete form rejects
    /// the bytes after the log: the log decodes as one whole frame,
    /// so two byte forms of one log never decode.
    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (log, rest) = crate::serde::multiformats::log::parse(bytes)?;
        if !rest.is_empty() {
            return Err(LogError::TrailingOctets(rest.len()).into());
        }
        Ok((log, rest))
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
/// run, because the decode paths insert the keys unchecked. The pass
/// owns the factory every run's provider comes from, and the type is
/// shared by the wrapper and the `_with` entry points of the log.
struct VerifyIter<'a, F> {
    /// the entries of the pass with their alleged links, in entry order
    entries: Vec<(Cid, &'a Entry)>,
    /// the anchor rejection the pass carries before any entry, when the
    /// foot and the head links sit outside the chain
    anchor: Option<crate::Error>,
    /// the number of entries the pass validated
    count: usize,
    /// the sequence number of the last validated entry
    previous: u64,
    /// the address of the last validated entry, null for the genesis
    previous_link: Cid,
    /// the replay state, the ops of every validated entry applied
    state: Kvp,
    /// the governing binding list, the locks list of the last validated
    /// entry, which the runs of the next entry read
    governing: Vec<LockBinding>,
    /// the CID of the log VLAD every entry of the pass identifies, in
    /// the rule form the entry-address digest mints. The null VLAD of
    /// the log carries no CID, whose absence no entry CID equals
    vlad_cid: Option<Cid>,
    /// the committed record the appended entry seeds from in addition
    committed_seed: Option<OneTimePairs>,
    /// the position of the appended entry in the pass
    appended: Option<usize>,
    /// the record the pass threads across the entries, which the
    /// entries' runs share by reference count alone
    record: Arc<OneTimePairs>,
    /// the factory the pass builds each run's provider from
    factory: F,
    /// the shared pairs of the map's contested positions, one list per
    /// duplicated sequence number, and empty when the pass collects
    /// none
    contested_pairs: BTreeMap<u64, Vec<(Vec<u8>, u64)>>,
    /// the unresolved contested positions the log's committed record
    /// keeps, one pair list per position
    record_contested: BTreeMap<u64, Vec<(Vec<u8>, u64)>>,
    /// the sequence number the pass stops before
    limit: Option<u64>,
    /// the retired key bytes the pass threads: the bytes of every key
    /// publication a validated entry replaced or deleted at a `/keys/`
    /// path, which no later entry of the pass may put back under the
    /// tree
    retired: BTreeSet<Vec<u8>>,
    /// the seqno-addressed links of the pass, the index the lipmaa
    /// check reads
    links: BTreeMap<u64, Cid>,
}

impl<'a, F: ProviderFactory> Iterator for VerifyIter<'a, F> {
    type Item = Result<ReportedEntry, crate::Error>;

    fn next(&mut self) -> Option<Self::Item> {
        // the anchor rules of the pass run before any entry: the foot
        // and the head links name the chain the log carries, and a
        // link outside the chain ends the pass at its first item
        if let Some(anchor) = self.anchor.take() {
            self.count = self.entries.len();
            return Some(Err(anchor));
        }
        // the limit the pass stops before: the entries at and above the
        // limit are the caller's subject past the pass, and no item
        // after the last one below the limit carries them
        if let Some(limit) = self.limit
            && let Some((_, entry)) = self.entries.get(self.count)
            && entry.seqno().as_u64() >= limit
        {
            self.count = self.entries.len();
            return None;
        }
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

impl<'a, F: ProviderFactory> VerifyIter<'a, F> {
    /// the fail-closed validation of one entry, in specification order
    fn validate(
        &mut self,
        alleged_link: &Cid,
        entry: &'a Entry,
    ) -> Result<ReportedEntry, crate::Error> {
        // the log identity: every entry of the pass identifies the
        // log's own VLAD, so the entry's slot carries the CID the rule
        // form mints over the VLAD, and the absence the null VLAD of
        // the log leaves names no entry identity
        let carried = crate::entry::check_entry_vlad_cid(entry)?;
        if Some(carried) != self.vlad_cid {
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
            // the duplicated position is the contested position the map
            // carries: two entries at one position hold the contest no
            // winner rule can settle, and the shared pairs the isolated
            // validations collected name it
            let seqno = entry.seqno().as_u64();
            if seqno <= self.previous
                && let Some(pairs) = self.contested_pairs.get(&seqno)
            {
                return Err(LogError::Contested {
                    position: seqno,
                    pairs: pairs.clone(),
                }
                .into());
            }
            return Err(LogError::InvalidSeqno.into());
        }

        // the frozen position the site's committed record keeps. The
        // resubmission the freeze lets through replaces the position in
        // the append the contested map rejects every other time, and
        // for every other entry of the log the position ends the pass
        // at the contest's report.
        if let Some(pairs) = self.record_contested.get(&entry.seqno().as_u64()) {
            return Err(LogError::Contested {
                position: entry.seqno().as_u64(),
                pairs: pairs.clone(),
            }
            .into());
        }

        // the previous link is the exact address of the previous entry,
        // and the null link at the genesis entry
        if entry.prev() != &self.previous_link {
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

        // the lipmaa rules of the chain: a link at a lipmaa position
        // names the exact address of its target, and a link at a
        // position that is not a lipmaa position is the null form
        check_lipmaa_indexed(entry, &self.links)?;

        // the proposed state: a copy of the replay state with the ops of
        // the entry applied, which the state rules of the store enforce.
        // The quiet applies record no undo batch, so no copy the pass
        // makes of its state carries the undo history the batch stack of
        // every entry grown
        let mut proposed = self.state.clone();
        proposed
            .apply_entry_ops_quiet(entry)
            .map_err(|why| LogError::UpdateKvpFailed {
                msg: why.to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;

        // the seed the entry's runs read. The appended entry seeds from
        // the site's committed record in addition, so every leaf
        // position the record holds rejects the entry's runs: the
        // committed merge rides the appended seed alone, whose copy the
        // appended entry of the pass pays, and every other entry of the
        // pass shares the threaded record by reference count alone
        let merged: Option<Arc<OneTimePairs>> = if self.appended == Some(self.count)
            && let Some(committed) = &self.committed_seed
        {
            let mut seed = (*self.record).clone();
            seed.merge(committed);
            Some(Arc::new(seed))
        } else {
            None
        };

        // the runs, the rules of the locks, and the applied replay state.
        // The seed leaves this block when the runs end, so the record
        // below is the Arc the pass holds alone, and the entry's own
        // additions join it in place
        let run = {
            let seed = merged.clone().unwrap_or_else(|| Arc::clone(&self.record));
            Self::run_entry(
                entry,
                &self.state,
                &proposed,
                &self.governing,
                &seed,
                &self.record,
                &self.retired,
                &self.factory,
            )?
        };

        // the replay state applies the ops of the validated entry, and
        // the pass advances over the entry
        self.state
            .apply_entry_ops_quiet(entry)
            .map_err(|why| LogError::UpdateKvpFailed {
                msg: why.to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        // the record the entry's runs grew joins the threaded record in
        // place: the runs' providers dropped with the seed above, so
        // this Arc holds the record alone, and the join pays the
        // entry's own additions alone
        if let Some(record) = Arc::get_mut(&mut self.record) {
            record.merge(&run.consumed);
        } else {
            // a holder outside the pass kept the record: the join pays
            // one copy of the threaded record where the shared form
            // paid none
            let mut record = (*self.record).clone();
            record.merge(&run.consumed);
            self.record = Arc::new(record);
        }
        self.retired.extend(run.retired);
        self.previous = entry.seqno().as_u64();
        self.previous_link = entry.address().clone();
        self.governing = entry.locks().to_vec();
        self.count += 1;
        Ok(ReportedEntry {
            count: run.pass.count,
            pass: run.pass,
            entry: entry.clone(),
            state: proposed,
            consumed: run.consumed,
            runs: run.runs,
        })
    }

    /// resolve the schedule of the decision rule and run it
    ///
    /// The resolution fixes the entry-authorization run, and the op and
    /// binding run schedule that [`Self::run_scheduled`] runs in the
    /// order the schedule carries. The schedule is canonical by
    /// construction: `required_runs` orders it over the op targets in
    /// entry order, the binding changes in list order, and per target
    /// the covering bindings root first, and the governing list ascends
    /// by path, the order `LockBinding::canonical` and the entry decoder
    /// enforce, so the schedule order, the report order, and the
    /// decision stand on the canonical forms alone.
    fn run_entry(
        entry: &'a Entry,
        committed: &Kvp,
        proposed: &Kvp,
        governing: &[LockBinding],
        seed: &Arc<OneTimePairs>,
        record_seed: &Arc<OneTimePairs>,
        retired: &BTreeSet<Vec<u8>>,
        factory: &F,
    ) -> Result<EntryRun, crate::Error> {
        // the governing list the runs index into: a genesis entry
        // governs itself, so its runs index the binding list it stages
        // beside the schedule
        let resolved = crate::proposal::schedule_governing(entry, governing);
        // the resolved runs of the entry over the governing list
        let runs = crate::proposal::resolve_runs(entry, governing)?;
        // the gate rules run after the resolve, one call over every
        // verification path: the genesis branch of the resolve rejects
        // its container forms ahead of the binding checks, which keeps
        // the rejection order the tampered-genesis fixtures pin, and no
        // scheduled run reads a rule verdict the resolve has not staged
        crate::proposal::check_gate_rules(entry, governing)?;
        // the key-return rule runs after the gate rules and before the
        // first run opens: the state rule reads committed bytes alone,
        // whose values no run writes, so the check is leaf-safe, and
        // the retired set it returns threads across the pass only
        // after the entry's runs pass
        let retired = key_return_rule(entry, committed, retired)?;
        let mut run = Self::run_scheduled(
            entry,
            committed,
            proposed,
            resolved,
            seed,
            record_seed,
            &runs.authorization,
            &runs.bindings,
            factory,
        )?;
        run.retired = retired;
        Ok(run)
    }

    /// run the locks of one entry over one resolved schedule
    ///
    /// The entry-authorization run goes first, then the op and binding
    /// runs in the schedule order the caller passes: the op targets in
    /// op order, then the binding changes in their list order, and per
    /// target the covering bindings root first, then by binding
    /// position. The first failed run rejects the entry with the run
    /// name. One provider run serves one run, and the ledger threads
    /// across them, so a leaf position one run consumed rejects every
    /// later run of the same entry. The entry-authorization pass carries
    /// the detail of the check that passed, and a pass every other run
    /// records carries the detail of the grant check that passed them,
    /// whose verdict a passed grant check of the set answers: a run
    /// whose grant check answers with no detail rejects the entry.
    ///
    /// The schedule is the only part of the evaluation whose order a
    /// caller may choose, and the choice is canonical: every run reads
    /// the state and the bindings the entry replaces, whose bytes are
    /// fixed before any run opens, and no run writes them. The schedule
    /// itself is a pure function of the entry and the governing list,
    /// and the governing list carries the canonical ascending binding
    /// order the lock binding constructor and the decoder enforce. The
    /// one-time ledger, whose record threads across
    /// the runs per entry, cannot flip a decision: it grows its consumed
    /// sets and no run reads it except to consult the leaf positions the
    /// seed and the earlier runs consumed, so a decision flip would need
    /// two runs of one entry to demand the same leaf position of one key.
    /// A well formed log cannot carry one, because the build threads its
    /// own ledger across the same runs and rejects a double assignment,
    /// and a log that carries one rejects under every order: one run
    /// consumes the position first and the other fails after it, so the
    /// failing run differs and the decision does not. A competition of
    /// one position whose candidates consumed one leaf alike contests
    /// the position altogether, which the fork rules and the verify
    /// report instead of ranking, and the call order names no winner
    /// the report depends on.
    ///
    /// The governing list is the locks list of the previous entry, and a
    /// genesis entry governs itself: its schedule runs over the binding
    /// list the entry stages, whose binding at `/` is the genesis lock
    /// of its VLAD. The caller resolves the list through
    /// [`crate::proposal::schedule_governing`], so the schedule and the
    /// runs index the same bindings.
    fn run_scheduled(
        entry: &'a Entry,
        committed: &Kvp,
        proposed: &Kvp,
        governing: &[LockBinding],
        seed: &Arc<OneTimePairs>,
        record_seed: &Arc<OneTimePairs>,
        authorization: &crate::proposal::RunAuthority,
        schedule: &[crate::proposal::RequiredRun],
        factory: &F,
    ) -> Result<EntryRun, crate::Error> {
        // the proof cap rejects a schedule above the cap of the named
        // proof counts before the first run: one proof per scheduled
        // run, plus the entry authorization
        let required = schedule.len().checked_add(1);
        match required {
            Some(count) if count > MAX_PROOFS_PER_ENTRY => {
                return Err(EntryError::TooManyProofs(count, MAX_PROOFS_PER_ENTRY).into());
            }
            None => {
                return Err(EntryError::TooManyProofs(usize::MAX, MAX_PROOFS_PER_ENTRY).into());
            }
            Some(_) => {}
        }
        // the schedule is the sole authority for the order of the op and
        // binding runs of the target, and the entry-authorization run
        // goes first. The ledger the runs thread starts empty, and each
        // run's own record replaces it wholesale, so the next run's
        // carry joins the shared seed the runs read: the pass copies no
        // threaded record over the runs, and the ledger stays as small
        // as the entry's own consumption
        let mut ledger = OneTimePairs::new();

        // the entry-authorization run, whose pass must carry the detail
        // of the check that passed
        let pass = match authorization {
            crate::proposal::RunAuthority::Authorization(lock) => {
                let provider = factory.for_run(*lock.purpose(), Arc::clone(seed), &ledger);
                let mut stack = multi_proof::Stack::new();
                let outcome = crate::context::EntryContext::new(
                    &mut stack,
                    committed,
                    proposed,
                    entry,
                    lock,
                    &provider,
                    multi_transcript::TranscriptRole::Verifier,
                    None,
                )
                .map_err(|error| run_failed(entry, "the entry-authorization run", &error))?
                .evaluate();
                ledger = F::consumed(&provider);
                let pass = run_pass_of(outcome, "the entry-authorization run", entry)?;
                let pass = authorization_pass(pass, entry)?;
                if let Some(detail) = pass.detail.as_ref()
                    && let Some(leaf) = detail.leaf
                    && seed
                        .positions(&detail.key)
                        .is_some_and(|spent| spent.contains(&leaf))
                {
                    return Err(LogError::StaleLeafSpent {
                        msg: format!(
                            "the pass detail of the entry re-runs the leaf {} the seed carries",
                            leaf
                        ),
                        seqno: Some(entry.seqno().as_u64()),
                        entry_link: Some(entry.address().clone()),
                        key: detail.key.clone(),
                        leaf,
                    }
                    .into());
                }
                recovery_rotation_rule(committed, &pass, entry)?;
                primary_rotation_rule(committed, &pass, entry)?;
                pass
            }
            crate::proposal::RunAuthority::Genesis(lock, ephemeral) => {
                // the leaf the identity commit spent is spent: the run's
                // own ledger carries the commit's leaf 0 ahead of any
                // run, so the detached genesis proof whose one-time
                // signature re-runs the commit's leaf rejects at the
                // run's own ledger, and the two-leaf pool of the
                // identity key leaves leaf 1 the pass spends alone
                ledger.insert(ephemeral, 0);
                let provider =
                    factory.for_run(Purpose::EventAuthorization, Arc::clone(seed), &ledger);
                let mut stack = multi_proof::Stack::new();
                let outcome = crate::context::GenesisContext::new(
                    &mut stack,
                    committed,
                    proposed,
                    entry,
                    lock,
                    &provider,
                    multi_transcript::TranscriptRole::Verifier,
                    None,
                )
                .map_err(|error| run_failed(entry, "the entry-authorization run", &error))?
                .evaluate();
                ledger = F::consumed(&provider);
                let pass = run_pass_of(outcome, "the entry-authorization run", entry)?;
                let pass = authorization_pass(pass, entry)?;
                if let Some(detail) = pass.detail.as_ref()
                    && let Some(leaf) = detail.leaf
                    && (seed
                        .positions(&detail.key)
                        .is_some_and(|spent| spent.contains(&leaf))
                        || (detail.key.as_slice() == ephemeral && leaf == 0))
                {
                    return Err(LogError::StaleLeafSpent {
                        msg: format!(
                            "the pass detail of the entry re-runs the leaf {} the seed carries",
                            leaf
                        ),
                        seqno: Some(entry.seqno().as_u64()),
                        entry_link: Some(entry.address().clone()),
                        key: detail.key.clone(),
                        leaf,
                    }
                    .into());
                }
                // the leaf-1 rule of the genesis pass: the depth-one pool of
                // the identity key rides one leaf per signature, the commit's
                // leaf 0 rode the seeds, and the pass whose detail names the
                // identity key names leaf 1 alone
                if let Some(detail) = pass.detail.as_ref()
                    && detail.key.as_slice() == ephemeral
                    && let Some(leaf) = detail.leaf
                    && leaf != 1
                {
                    return Err(LogError::StaleLeafSpent {
                        msg: format!(
                            "the genesis pass of the entry rides leaf {leaf}, the \
                             leaf the identity commit spent"
                        ),
                        seqno: Some(entry.seqno().as_u64()),
                        entry_link: Some(entry.address().clone()),
                        key: detail.key.clone(),
                        leaf,
                    }
                    .into());
                }
                recovery_rotation_rule(committed, &pass, entry)?;
                pass
            }
        };

        // the op and binding runs of the governing bindings, one run per
        // target, in the schedule order the caller passes: the
        // publication runs of the binding at /keys prove the possession
        // of the keys the entry publishes, through the lock's own
        // program. A run that ends without a success rejects the entry,
        // and every passing run carries its record in the report
        let mut reported: Vec<(&str, usize, ReportedRun)> = Vec::with_capacity(schedule.len());
        for run in schedule {
            let lock = governing[run.binding].lock();
            let provider = factory.for_run(*lock.purpose(), Arc::clone(seed), &ledger);
            let mut stack = multi_proof::Stack::new();
            let op = run.op.and_then(|index| entry.ops().get(index));
            let seat = run.seat(governing, entry.locks());
            let outcome = crate::context::BindingContext::new(
                &mut stack,
                committed,
                proposed,
                entry,
                lock,
                run.name.clone(),
                op,
                seat,
                &provider,
                multi_transcript::TranscriptRole::Verifier,
                None,
            )
            .map_err(|error| run_failed(entry, format!("the binding run {}", run.name), &error))?
            .evaluate();
            ledger = F::consumed(&provider);
            let pass = run_pass_of(outcome, format!("the binding run {}", run.name), entry)?;
            let Some(pass) = pass else {
                return Err(LogError::VerifyFailed {
                    msg: format!("the binding run {} ended without a success", run.name),
                    seqno: Some(entry.seqno().as_u64()),
                    entry_link: Some(entry.address().clone()),
                }
                .into());
            };
            // the record carries the proof name of the run, and the
            // target name and the binding position order the record in
            // the canonical report order after the schedule loop ends
            reported.push((
                target_of(run.name.as_str()),
                run.binding,
                ReportedRun {
                    name: run.name.clone(),
                    pass,
                },
            ));
        }

        // the canonical report order of the target runs, the order the
        // schedule order cannot move: one target's runs from its own
        // binding up to the binding above it, and the targets in
        // proof-name order. The governing list ascends by path, so the
        // greater binding position evaluates the deeper binding, and the
        // descending position order walks the target toward the root
        reported.sort_by(|one, other| one.0.cmp(other.0).then_with(|| other.1.cmp(&one.1)));
        let targets = reported.into_iter().map(|(_, _, run)| run).collect();

        // the exact-proofs rule over the carried proof names
        crate::proposal::check_exact_proofs(entry, governing)?;

        // the positions the entry's runs consumed over the record the
        // pass threads. The runs whose seed reads over the record — the
        // appended entry's merged seed — add the positions their seed
        // carries beside the record, whose walk the entry of the pass
        // pays once
        let mut consumed = consume_delta(&ledger, record_seed);
        if !Arc::ptr_eq(seed, record_seed) {
            consumed.merge(&consume_delta(seed, record_seed));
        }
        Ok(EntryRun {
            pass,
            runs: targets,
            consumed,
            // the newly retired key bytes the key-return rule of the
            // entry leaves, which the pass extends its threaded set
            // with after the entry passes
            retired: BTreeSet::new(),
        })
    }

    /// run the pass over the entries before one position
    ///
    /// The method drives `validate` over the prefix, and leaves the
    /// replay state and the record the prefix holds for the fork rules:
    /// the seed of the fork candidates carries none of the leaves the
    /// entries at and after the fork position consumed. A failed entry
    /// ends the call with the error.
    ///
    /// # Errors
    ///
    /// Reports the first replay failure of the prefix.
    fn replay_to(&mut self, position: usize) -> Result<(), crate::Error> {
        while self.count < position {
            let (alleged_link, entry) = match self.entries.get(self.count) {
                Some((alleged_link, entry)) => (alleged_link.clone(), *entry),
                // the position is a count over the entries list, and a
                // list the call grew past is the rejection of the call
                None => return Err(LogError::InvalidSeqno.into()),
            };
            self.validate(&alleged_link, entry)?;
        }
        Ok(())
    }
}

/// the run outcome of one entry
struct EntryRun {
    /// the pass of the entry-authorization run
    pass: Pass,
    /// the target runs of the pass, in the canonical report order
    runs: Vec<ReportedRun>,
    /// the positions the entry's runs consumed over the record the
    /// pass threads
    consumed: OneTimePairs,
    /// the newly retired key bytes the entry's key-return rule leaves,
    /// which the pass extends its threaded set with after the entry
    /// passes
    retired: BTreeSet<Vec<u8>>,
}

/// the pass of one entry-authorization run, with the detail rule
///
/// A run that ends without a success rejects the entry, and a pass
/// whose detail is none rejects the entry: the authorization of an
/// entry must pass on a signature check or a threshold check, and the
/// detail of the passed check names the key, the scheme class, and the
/// one-time leaf the run spoke for.
///
/// # Errors
///
/// Reports [`LogError::VerifyFailed`] when the run ended without a
/// success, and [`LogError::AuthorizationDetailMissing`] when the pass
/// carried no check detail.
fn authorization_pass(pass: Option<Pass>, entry: &Entry) -> Result<Pass, crate::Error> {
    let pass = pass.ok_or_else(|| LogError::VerifyFailed {
        msg: "the entry-authorization run ended without a success".to_string(),
        seqno: Some(entry.seqno().as_u64()),
        entry_link: Some(entry.address().clone()),
    })?;
    if pass.detail.is_none() {
        return Err(LogError::AuthorizationDetailMissing {
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        }
        .into());
    }
    Ok(pass)
}

/// the reserved path of the standing recovery key the rotation rule reads
const RECOVERY_KEY_PATH: &str = "/keys/recovery";

/// the reserved path of the standing primary key the rotation rule reads
const PRIMARY_KEY_PATH: &str = "/keys/primary";

/// the public key codec of the ceremony suite the rotation rules hold
/// every fresh recovery key and every fresh primary key to
///
/// The suite mapping follows the ceremony: in the standard build the
/// ceremony mints its standing keys over the BLAKE3-512 pair codec,
/// whose public form is the codec the derived public key carries, and
/// the `fips` build mints the SHA-2-512 row, so the rule's mapping runs
/// the same feature switch the ceremony keys and the suite constant
/// run.
#[cfg(not(feature = "fips"))]
const SUITE_PUBLIC_KEY_CODEC: Codec = Codec::LamportMerkleBlake3512Pub;

/// the public key codec of the ceremony suite in the `fips` build: the
/// public form of the SHA-2-512 pair codec the ceremony mints over
#[cfg(feature = "fips")]
const SUITE_PUBLIC_KEY_CODEC: Codec = Codec::LamportMerkleSha2512Pub;

/// the rotation rule of a recovery-authorized entry
///
/// The entry whose entry-authorization pass speaks for the committed
/// recovery key re-opens the log through the tier the shares back: the
/// recovery rule binds that pass to fresh key management, so an entry
/// the tier authorizes must publish a new recovery key and a new
/// primary key, whose possession proofs ride the entry's
/// key-publication runs. The fresh keys republish the reserved paths,
/// and a published value that carries no change to the path rejects
/// like an entry that republishes nothing: the shares the tier spends
/// buy the fresh standing set, never a second pass over the standing
/// one.
///
/// The fresh recovery key of the rotation must decode as one multikey.
/// The committed recovery key names the tier the shares serve: a key of
/// the ceremony suite carries the threshold split the holders hold, so
/// its fresh replacement must name the same public codec, the codec
/// whose leaf-one state the threshold split rides, and a standing key
/// outside the ceremony suite carries no threshold tier, so its fresh
/// replacement needs the multikey decode alone. A published value that
/// is no multikey, or a ceremony replacement in another codec, is no
/// fresh recovery key and rejects: the append never commits a recovery
/// key the next round, whatever it rides, cannot serve. A committed
/// recovery key that decodes as no multikey rejects closed, for the
/// rule reads no tier shape it cannot name.
///
/// The rule fails closed on its own preconditions. A pass with no check
/// detail is the pass that names no passing check: no check spoke for
/// the committed recovery key, and the entry rejects instead of
/// skipping the rule, because the replay may not admit a recovery pass
/// whose key the rule cannot read.
///
/// The schedule the append runs and the schedule the fork resolution
/// runs share one rule: both run the entry-authorization pass through
/// this rule, so a candidate the tier authorizes plays by it in either
/// walk.
///
/// An entry whose passing check speaks for any other key — the primary
/// key, which the primary rule holds to its own rotation over the
/// ceremony tier, or the ephemeral key of a genesis entry — carries no
/// recovery rule, and no committed recovery key carries one.
///
/// # Errors
///
/// Reports [`LogError::RecoveryWithoutRotation`] when the passing check
/// spoke for the committed recovery key and the entry publishes no
/// fresh value for each of the two standing paths, a fresh recovery key
/// that fails the multikey decode, a fresh recovery key whose codec is
/// outside the ceremony suite over a ceremony-tier standing key, or a
/// pass with no check detail. The decode failure and the codec
/// mismatch share the rejection: the rule reports every no-rotation
/// shape as one rejection. It reports [`LogError::VerifyFailed`]
/// when a standing path constant no longer parses, which is the
/// internal failure the rule cannot recover from and rejects closed on.
fn recovery_rotation_rule(committed: &Kvp, pass: &Pass, entry: &Entry) -> Result<(), crate::Error> {
    let without_rotation = || LogError::RecoveryWithoutRotation {
        seqno: Some(entry.seqno().as_u64()),
        entry_link: Some(entry.address().clone()),
    };
    // the reserved paths of the standing keys parse under the log's own
    // key rules. The paths are crate constants whose parse cannot fail,
    // and the branch is the rule's last line of defense: a parse that
    // stopped would leave the rule unable to read the standing keys, so
    // the entry rejects on the internal rejection instead of skipping
    // the rule
    let (Ok(recovery), Ok(primary)) = (
        Key::try_from(RECOVERY_KEY_PATH),
        Key::try_from(PRIMARY_KEY_PATH),
    ) else {
        return Err(LogError::VerifyFailed {
            msg: "the standing recovery and primary key paths no longer parse as key paths"
                .to_string(),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        }
        .into());
    };
    // a pass with no detail names no check that passed, so it speaks for
    // no recovery key: the entry rejects closed instead of skipping the
    // rule, and the semantic choice is that a detail-less pass is no
    // recovery authorization, never a pass the rule walks past. The
    // authorization gate rejects a detail-less pass before this rule
    // runs, so the branch carries the fail-closed defense the rule owns
    // alone
    let Some(detail) = pass.detail.as_ref() else {
        return Err(without_rotation().into());
    };
    // the committed recovery key the passing check spoke for
    let Some(old_recovery) = committed_value(committed, &recovery) else {
        return Ok(());
    };
    if detail.key != old_recovery {
        return Ok(());
    }
    // the published recovery key of the entry: the last update op at the
    // path, whose data value must be a fresh key of the suite's public
    // codec
    let (new_recovery, new_primary) = published_keys(entry, &recovery, &primary);
    let Some(new_recovery) = new_recovery else {
        return Err(without_rotation().into());
    };
    if new_recovery == old_recovery {
        return Err(without_rotation().into());
    }
    // the committed recovery key names the tier the shares serve: a
    // key of the ceremony suite carries the threshold split the holders
    // hold, so its fresh replacement must carry the same public codec
    // and admit a fresh split of the same shape, and a standing key
    // outside the ceremony suite carries no threshold tier, so its
    // fresh replacement needs the multikey decode alone. Both branches
    // reject: a published value that decodes as no multikey is no
    // recovery key in either flow, and a ceremony replacement in
    // another codec leaves the shares a tier their next split cannot
    // ride
    match crate::serde::decode_multikey(&old_recovery) {
        Ok(committed) if committed.codec() == SUITE_PUBLIC_KEY_CODEC => {
            match crate::serde::decode_multikey(new_recovery.as_slice()) {
                Ok(published) if published.codec() == SUITE_PUBLIC_KEY_CODEC => {}
                _ => return Err(without_rotation().into()),
            }
        }
        Ok(_) => {
            if crate::serde::decode_multikey(new_recovery.as_slice()).is_err() {
                return Err(without_rotation().into());
            }
        }
        Err(_) => return Err(without_rotation().into()),
    }
    let Some(new_primary) = new_primary else {
        return Err(without_rotation().into());
    };
    // the published primary key of the entry: fresh against the
    // committed value, whose absence leaves the publication free
    if committed_value(committed, &primary).is_some_and(|old| new_primary == old) {
        return Err(without_rotation().into());
    }
    Ok(())
}

/// the rotation rule of a primary-authorized entry
///
/// The entry whose entry-authorization pass speaks for the committed
/// primary key rides the key the pass reads, so the rule binds that
/// pass to the key management the key's tier carries. A ceremony-tier
/// primary key lives on the leaf ladder: each pass consumes one leaf
/// of the tree, and the entry must publish a fresh primary key of the
/// same public codec, whose possession proof rides the entry's
/// key-publication runs. An entry that passes on a ceremony-tier
/// primary key and republishes nothing, or republishes the committed
/// value, keeps the log open to the key the pass spent and rejects.
///
/// The published primary key of the rotation must decode as one public
/// multikey. The rule holds the published primary key to the tier the
/// recovery rule holds the fresh recovery key to: a primary key of the
/// ceremony suite names the suite's public codec, so its fresh
/// replacement must name the same codec, the codec the next round's
/// checks and a fresh leaf tree ride. A ceremony replacement in
/// another codec is no fresh primary key and rejects.
///
/// A standing primary key outside the ceremony suite carries no leaf
/// budget, so its pass owes no publication: the entry rides free, and
/// a replacement the entry does publish needs the multikey decode
/// alone, fresh against the committed value. A committed primary key
/// whose bytes decode as no multikey is a tier the rule cannot read,
/// and the entry rejects closed.
///
/// The rule fails closed on its own preconditions. A pass with no check
/// detail is the pass that names no passing check: no check spoke for
/// the committed primary key, and the entry rejects instead of skipping
/// the rule, because the replay may not admit a primary pass whose key
/// the rule cannot read.
///
/// The schedule the append runs and the schedule the fork resolution
/// runs share one rule: both run the entry-authorization pass through
/// this rule, so a candidate the primary key authorizes plays by it in
/// either walk. A recovery entry is no shape the rule owes a second
/// rejection: its pass speaks for the committed recovery key, which the
/// recovery rule already binds to a rotation of both standing keys.
///
/// # Errors
///
/// Reports [`LogError::PrimaryWithoutRotation`] when the passing check
/// spoke for a ceremony-tier committed primary key and the entry
/// publishes no `Update` of `/keys/primary` at all, or a published
/// primary key equal to the committed value, or a fresh primary key
/// whose codec is outside the ceremony suite. It reports the same
/// rejection when the passing check spoke for a committed primary key
/// outside the ceremony suite and the entry publishes a replacement
/// equal to the committed value or a value that decodes as no
/// multikey, and when the committed primary key's bytes fail the
/// multikey decode, or the pass carries no check detail. The decode
/// failure and the codec mismatch share the rejection: the rule
/// reports every no-rotation shape as one rejection. It reports
/// [`LogError::VerifyFailed`] when the standing primary path constant
/// no longer parses, which is the internal failure the rule cannot
/// recover from and rejects closed on.
fn primary_rotation_rule(committed: &Kvp, pass: &Pass, entry: &Entry) -> Result<(), crate::Error> {
    let without_rotation = || LogError::PrimaryWithoutRotation {
        seqno: Some(entry.seqno().as_u64()),
        entry_link: Some(entry.address().clone()),
    };
    // the reserved path of the primary key parses under the log's own key
    // rules. The path is a crate constant whose parse cannot fail, and
    // the branch is the rule's last line of defense: a parse that
    // stopped would leave the rule unable to read the committed primary
    // key, so the entry rejects on the internal rejection instead of
    // skipping the rule
    let Ok(primary) = Key::try_from(PRIMARY_KEY_PATH) else {
        return Err(LogError::VerifyFailed {
            msg: "the standing primary key path no longer parses as a key path".to_string(),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        }
        .into());
    };
    // a pass with no detail names no check that passed, so it speaks for
    // no primary key: the entry rejects closed instead of skipping the
    // rule, and the semantic choice is that a detail-less pass is no
    // primary authorization, never a pass the rule walks past. The
    // authorization gate rejects a detail-less pass before this rule
    // runs, so the branch carries the fail-closed defense the rule owns
    // alone
    let Some(detail) = pass.detail.as_ref() else {
        return Err(without_rotation().into());
    };
    // the committed primary key the passing check spoke for
    let Some(old_primary) = committed_value(committed, &primary) else {
        return Ok(());
    };
    if detail.key != old_primary {
        return Ok(());
    }
    // the tier the committed primary names decides the budget the pass
    // spends. A ceremony-tier primary key rides the leaf ladder: each
    // pass consumes one leaf of the tree, and the pass must publish its
    // fresh successor of the same public codec, whose possession proof
    // rides the entry's key-publication runs. A standing primary
    // outside the ceremony suite carries no leaf budget, so the entry
    // owes no publication, and a replacement the entry does publish
    // needs the multikey decode alone, fresh against the committed
    // value. A committed primary key whose bytes decode as no multikey
    // is a tier the rule cannot read, and the entry rejects closed
    match crate::serde::decode_multikey(&old_primary) {
        Ok(committed) if committed.codec() == SUITE_PUBLIC_KEY_CODEC => {
            // the ceremony-tier budget: the entry publishes the fresh
            // primary key, the last update op at the path
            let Some(new_primary) = published_key(entry, &primary) else {
                return Err(without_rotation().into());
            };
            if new_primary == old_primary {
                return Err(without_rotation().into());
            }
            match crate::serde::decode_multikey(new_primary.as_slice()) {
                Ok(published) if published.codec() == SUITE_PUBLIC_KEY_CODEC => {}
                _ => return Err(without_rotation().into()),
            }
        }
        Ok(_) => {
            if let Some(new_primary) = published_key(entry, &primary) {
                if new_primary == old_primary {
                    return Err(without_rotation().into());
                }
                if crate::serde::decode_multikey(new_primary.as_slice()).is_err() {
                    return Err(without_rotation().into());
                }
            }
        }
        Err(_) => return Err(without_rotation().into()),
    }
    Ok(())
}

/// the key-return rule of the key management
///
/// A key publication a former entry replaces at a `/keys/` or `/kem/`
/// path retires its bytes, and a key publication a former entry deletes
/// retires its bytes: every later entry of the walk carries the retired
/// bytes out of both trees, and an op of one whose bytes were put back
/// at one `/keys/` or `/kem/` path, at the path the key retired from or
/// at any other, rejects on [`LogError::KeyReturned`]. A retired KEM key
/// is held out the same way: a leaked old encryption key must not be
/// reinstated. A key that returns
/// at a fresh publication reruns the key management decision the
/// retired key would still have to answer for, whose proofs the walk
/// cannot re-open, so the walk holds the retired bytes out of the tree
/// instead of ranking them.
///
/// The rule holds the retired set per op of the entry in order: an
/// entry whose op replaces a key and whose later op puts the replaced
/// bytes back under the tree rejects on its own ops, with no second
/// entry to blame. A publication whose value is the committed value of
/// its path retires nothing and returns nothing, which keeps the
/// rotation entries whose ops re-publish a standing key alongside the
/// fresh one, and a publication at a path the committed state carries
/// no value at retires nothing. A delete op under a tree retires the
/// bytes it removes: the gate rejects a delete at a `/keys/` path
/// before the walk, so there the branch is the walk's own defense,
/// while a delete under `/kem/` passes the gate and retires the KEM
/// key it removes.
///
/// The rule reads the committed state alone, whose key values no run
/// writes, and it opens no run: the check is leaf-safe, and the newly
/// retired bytes it returns join the set the walk threads across the
/// entries after the entry, whose threaded set the rule reads without
/// a copy. The pass builds the set
/// deterministically in every replay of the log, so the record rides
/// the walk and not the log, and the genesis entries seed the set
/// clean, because a genesis state carries no key value.
///
/// The sets hold the key material of a publication, not its full wire:
/// the codec and the key-data attribute of the decoded `Multikey`, with
/// the free-form comment and every other attribute stripped, so a
/// retired key republished under another comment is the same key and
/// rejects. A value the gate admitted that decodes to no `Multikey`
/// keys on its raw bytes.
///
/// # Errors
///
/// Reports [`LogError::KeyReturned`] when an op of the entry puts
/// bytes back under `/keys/` or `/kem/` that a former entry of the
/// walk retired.
fn key_return_rule(
    entry: &Entry,
    committed: &Kvp,
    retired: &BTreeSet<Vec<u8>>,
) -> Result<BTreeSet<Vec<u8>>, crate::Error> {
    let returned = |path: &Key| LogError::KeyReturned {
        path: path.to_string(),
        seqno: Some(entry.seqno().as_u64()),
        entry_link: Some(entry.address().clone()),
    };
    // the keys the entry retires itself: the ops of the entry read the
    // committed bytes alone, whose values no run writes, so one local
    // set beside the threaded set answers the return checks of the
    // entry's own ops without a copy of the threaded set
    let mut fresh: BTreeSet<Vec<u8>> = BTreeSet::new();
    for op in entry.ops() {
        match op {
            Op::Update(path, Value::Data(bytes)) if crate::proposal::under_key_tree(path) => {
                let material = key_material(bytes);
                if retired.contains(&material) || fresh.contains(&material) {
                    return Err(returned(path).into());
                }
                match committed.get_value(path) {
                    Some(Value::Data(past)) if key_material(past) != material => {
                        fresh.insert(key_material(past));
                    }
                    _ => {}
                }
            }
            Op::Delete(path) if crate::proposal::under_key_tree(path) => {
                if let Some(Value::Data(past)) = committed.get_value(path) {
                    fresh.insert(key_material(past));
                }
            }
            _ => {}
        }
    }
    Ok(fresh)
}

/// the key material one published key value names: the codec and the
/// key-data attribute of the decoded `Multikey`, with the comment and
/// every other attribute stripped
///
/// The key-return rule keys its retired set on this form, so two wires
/// of one key that differ in their comment alone name one retired key.
/// A value that decodes to no `Multikey`, or one that carries no
/// key-data attribute, keys on its raw bytes.
fn key_material(bytes: &[u8]) -> Vec<u8> {
    let Ok(key) = crate::serde::decode_multikey(bytes) else {
        return bytes.to_vec();
    };
    let Some(data) = key.attributes.get(&multi_key::AttrId::KeyData) else {
        return bytes.to_vec();
    };
    let mut material = key.codec().code().to_be_bytes().to_vec();
    material.extend_from_slice(data);
    material
}

/// the data bytes of one key value of the committed state, if it reads
fn committed_value(committed: &Kvp, path: &Key) -> Option<Vec<u8>> {
    match committed.get_value(path) {
        Some(Value::Data(bytes)) => Some(bytes.clone()),
        _ => None,
    }
}

/// the last published data value of one path of one entry
///
/// The ops of the entry carry the publications in order, and the last
/// update op at the path is the published value the entry leaves.
fn published_key(entry: &Entry, path: &Key) -> Option<Vec<u8>> {
    entry.ops().iter().rev().find_map(|op| match op {
        Op::Update(at, Value::Data(bytes)) if at == path => Some(bytes.clone()),
        _ => None,
    })
}

/// the last published data values of the two standing paths of one entry
///
/// The ops of the entry carry the publications in order, and the last
/// update op at a path is the published value the entry leaves.
fn published_keys(
    entry: &Entry,
    recovery: &Key,
    primary: &Key,
) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        published_key(entry, recovery),
        published_key(entry, primary),
    )
}

/// the run-failure wrap of one context construction
///
/// The message carries the run name, so a run that cannot start stops
/// the entry with the run name in the error, the way a failed run does.
/// A construction rejection maps into
/// [`LogError::VerifyFailed`], because the construction carries only
/// the run-independent rejections the caller stack and the hash codec
/// name, and one pass run owns an empty stack.
///
/// # Errors
///
/// Always reports [`LogError::VerifyFailed`] over the construction
/// error the run start reported.
fn run_failed(
    entry: &Entry,
    run: impl AsRef<str>,
    error: &crate::context::EvalError,
) -> crate::Error {
    LogError::VerifyFailed {
        msg: format!("{} could not start: {error}", run.as_ref()),
        seqno: Some(entry.seqno().as_u64()),
        entry_link: Some(entry.address().clone()),
    }
    .into()
}

/// the pass of one verifier run
///
/// A verifier run yields the pass of its first passing plain check, or
/// `None` when it ended without one, and one run that yields proof data
/// or an evaluation error rejects the entry.
///
/// # Errors
///
/// Reports [`LogError::VerifyFailed`] when the run ended without a
/// success, and for an evaluation error or a proof-data outcome of a
/// verifier run.
fn run_pass_of(
    outcome: Result<crate::context::EvalOutcome, crate::context::EvalError>,
    name: impl AsRef<str>,
    entry: &Entry,
) -> Result<Option<Pass>, crate::Error> {
    let name = name.as_ref();
    match outcome {
        Ok(crate::context::EvalOutcome::Verified(pass)) => Ok(pass),
        Ok(crate::context::EvalOutcome::Proof(_)) => Err(LogError::VerifyFailed {
            msg: format!("{name} ended as a prover run"),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        }
        .into()),
        Err(error) => Err(LogError::VerifyFailed {
            msg: format!("{name} stopped with {error}"),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        }
        .into()),
    }
}

/// the target name of one run name: the name before its `/lock` mark,
/// so the name `op/2/lock/1` carries the target of op 2
fn target_of(name: &str) -> &str {
    match name.find("/lock/") {
        Some(at) => &name[..at],
        None => name,
    }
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

/// the lipmaa rules of one entry of a chain, shared by the pass and the
/// fork candidates
///
/// At a lipmaa position, which the lipmaa hop computation of the crate
/// alone names, the link names the exact address of its target, and at
/// a position that is not a lipmaa position the link is the null form.
///
/// # Errors
///
/// Reports [`LogError::InvalidLipmaaLink`] for a link that names
/// another target, [`LogError::VerifyFailed`] for a target the chain
/// carries no entry of, and [`LogError::UnexpectedLipmaaLink`] for a
/// link at a position that is not a lipmaa position.
fn check_lipmaa(entry: &Entry, entries: &[(Cid, &Entry)]) -> Result<(), crate::Error> {
    // the checked arithmetic of the backlink: a sequence number whose
    // certificate walk leaves the u64 range rejects before any lipmaa
    // computation runs
    let raw_seqno = entry.seqno().as_u64();
    if crate::lipmaa::checked_lipmaa(raw_seqno).is_none() {
        return Err(LogError::SeqnoBeyondLipmaa { seqno: raw_seqno }.into());
    }
    if entry.seqno().is_lipmaa() {
        let expected = entry.seqno().lipmaa();
        let target = entries
            .iter()
            .find(|(_, target)| target.seqno().as_u64() == expected.as_u64())
            .map(|(_, target)| *target);
        match target {
            Some(target) => {
                if entry.lipmaa() != target.address() {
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
    } else if !entry.lipmaa().is_null() {
        return Err(LogError::UnexpectedLipmaaLink {
            seqno: entry.seqno().as_u64(),
        }
        .into());
    }
    Ok(())
}

/// the indexed lipmaa rules of the chain
///
/// The check reads its target from the seqno-indexed links the pass
/// built once, whose lookup the lipmaa positions carry one log-n time
/// over the whole pass: a link at a lipmaa position names the exact
/// address of its target, and a link at a position that is not a lipmaa
/// position is the null form.
///
/// # Errors
///
/// Reports [`LogError::InvalidLipmaaLink`] for a link that names
/// another target, [`LogError::VerifyFailed`] for a target the chain
/// carries no entry of, and [`LogError::UnexpectedLipmaaLink`] for a
/// link at a position that is not a lipmaa position.
fn check_lipmaa_indexed(entry: &Entry, links: &BTreeMap<u64, Cid>) -> Result<(), crate::Error> {
    // the checked arithmetic of the backlink: a sequence number whose
    // certificate walk leaves the u64 range rejects before any lipmaa
    // computation runs
    let raw_seqno = entry.seqno().as_u64();
    if crate::lipmaa::checked_lipmaa(raw_seqno).is_none() {
        return Err(LogError::SeqnoBeyondLipmaa { seqno: raw_seqno }.into());
    }
    if entry.seqno().is_lipmaa() {
        let expected = entry.seqno().lipmaa();
        match links.get(&expected.as_u64()) {
            Some(target) => {
                if entry.lipmaa() != target {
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
    } else if !entry.lipmaa().is_null() {
        return Err(LogError::UnexpectedLipmaaLink {
            seqno: entry.seqno().as_u64(),
        }
        .into());
    }
    Ok(())
}

/// the committed state one fork position fixes
#[derive(Clone)]
struct ForkState {
    /// the entry position of the fork in the pass order, which carries
    /// none for a fork before the first entry
    position: usize,
    /// the replay state the entries before the fork leave, which the
    /// candidates verify against
    committed: Kvp,
    /// the retired key bytes the entries before the fork leave, which
    /// the candidates' key-return checks read
    retired: BTreeSet<Vec<u8>>,
    /// the one-time record the entries before the fork leave, which the
    /// candidates' runs share by reference count, and none of the
    /// leaves the entries at and after the fork consumed carry
    seed: Arc<OneTimePairs>,
    /// the sequence number of the last entry before the fork
    previous: u64,
    /// the address form the candidates carry in their previous link
    previous_link: Cid,
}

/// the replay to the state one sequence number fixes
///
/// The pass runs the entries of the log before the sequence number and
/// leaves the state, the record, and the chain fields the fork rules
/// hold the candidates to: the seed is the record of the replay through
/// the previous sequence number, and it carries none of the leaves the
/// entries at and after the position consumed.
///
/// # Errors
///
/// Reports the first replay failure of the prefix.
fn fork_state<F: ProviderFactory>(
    log: &Log,
    seqno: u64,
    factory: F,
) -> Result<ForkState, crate::Error> {
    let mut pass = build_pass(log, None, None, factory, false, false, None);
    let position = pass
        .entries
        .partition_point(|(_, entry)| entry.seqno().as_u64() < seqno);
    pass.replay_to(position)?;
    let (previous, previous_link) = match position
        .checked_sub(1)
        .and_then(|last| pass.entries.get(last))
    {
        Some((link, entry)) => (entry.seqno().as_u64(), link.clone()),
        None => (0, Cid::null()),
    };
    Ok(ForkState {
        position,
        committed: pass.state.clone(),
        retired: pass.retired.clone(),
        seed: Arc::clone(&pass.record),
        previous,
        previous_link,
    })
}

/// the threshold recovery resubmission of one frozen position
///
/// The freeze of a contested position lets one entry through: the one
/// whose entry-authorization run gave the threshold recovery check at
/// the count-zero check over the committed recovery key the state
/// before the position carries. The detail of a primary-authorized
/// entry of the frozen history names the primary, and every other
/// key's detail re-opens no frozen position.
///
/// The rotation rules the shared entry verification runs force the
/// fresh standing set on the entry the tier authorizes, so the shape
/// is the whole freeze exception the append reads.
fn is_recovery_resubmission(fork: &ForkState, run: &ForkRun) -> bool {
    if run.reported.pass.count.as_u32() != 0 {
        return false;
    }
    let Some(detail) = run.reported.pass.detail.as_ref() else {
        return false;
    };
    let Ok(recovery) = Key::try_from(RECOVERY_KEY_PATH) else {
        return false;
    };
    committed_value(&fork.committed, &recovery).is_some_and(|committed| committed == detail.key)
}

/// one verified competing entry of a fork
struct ForkRun {
    /// the reported entry the candidate's verification produced
    reported: ReportedEntry,
    /// the one-time record the candidate's replay holds, the seed of the
    /// fork with the leaves the candidate's runs consumed
    record: OneTimePairs,
}

/// the fail-closed validation of one competing entry of a fork
///
/// The candidate runs the entry verification of the pass over the state
/// and the seed the fork position fixes: the identity of the log, the
/// continuity against the previous sequence number, the previous link,
/// and the lipmaa rules come first, then the lock runs over a fresh
/// provider of the candidate alone. Seed and record seed are the same
/// caller-chosen record, and no state passes from one candidate to the
/// next: the append arms replay the record the entries before the fork
/// position leave, whose plain form carries none of the leaves the
/// entries at and after the fork position consumed, and the candidate
/// arms overlay the site's committed record of the spent leaves.
///
/// # Errors
///
/// Reports the rejections of the chain checks and the runs of the
/// candidate.
fn validate_fork_candidate<F: ProviderFactory>(
    entry: &Entry,
    vlad_cid: Option<&Cid>,
    fork: &ForkState,
    entries: &[(Cid, &Entry)],
    factory: F,
) -> Result<ForkRun, crate::Error> {
    // the log identity: the candidate identifies the log's own VLAD, so
    // the entry's slot carries the CID the rule form mints over the VLAD,
    // and the absence the null VLAD of the log leaves names no entry
    // identity
    let carried = crate::entry::check_entry_vlad_cid(entry)?;
    if Some(&carried) != vlad_cid {
        return Err(LogError::VerifyFailed {
            msg: "the entry does not identify the VLAD of the log".to_string(),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        }
        .into());
    }

    // the continuity: the candidate follows the last entry before the
    // fork position, and before the first position the continuity rule
    // is silent
    if fork.position > 0 && entry.seqno().as_u64() != fork.previous + 1 {
        return Err(LogError::InvalidSeqno.into());
    }

    // the previous link is the exact address of that entry, and the
    // null link before the first position
    if entry.prev() != &fork.previous_link {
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

    // the lipmaa rules of the chain, the rules the pass enforces
    check_lipmaa(entry, entries)?;

    // the proposed state, over the committed state the fork position
    // leaves
    let mut proposed = fork.committed.clone();
    proposed
        .apply_entry_ops(entry)
        .map_err(|why| LogError::UpdateKvpFailed {
            msg: why.to_string(),
            seqno: Some(entry.seqno().as_u64()),
            entry_link: Some(entry.address().clone()),
        })?;

    // the runs of the candidate over the seed of the fork position, and
    // the governing list the fork position fixes: the locks list of the
    // entry before the position, or an empty list before the first entry
    let governing = fork
        .position
        .checked_sub(1)
        .and_then(|before| entries.get(before))
        .map_or_else(Vec::new, |(_, entry)| entry.locks().to_vec());
    let run = VerifyIter::run_entry(
        entry,
        &fork.committed,
        &proposed,
        &governing,
        &fork.seed,
        &fork.seed,
        &fork.retired,
        &factory,
    )?;
    let EntryRun {
        pass,
        runs,
        consumed,
        ..
    } = run;
    let count = pass.count;
    // the record the candidate's replay holds: the seed of the fork
    // with the leaves the candidate's runs consumed, a copy the
    // candidate pays over the seed it shared
    let mut record = (*fork.seed).clone();
    record.merge(&consumed);
    Ok(ForkRun {
        reported: ReportedEntry {
            count,
            pass,
            entry: entry.clone(),
            state: proposed,
            consumed,
            runs,
        },
        record,
    })
}

/// the governing list of the entry at one sequence number
///
/// The list is the locks list of the entry before the sequence number,
/// which the gate of an appended entry reads, and an empty list at the
/// genesis, where the genesis lock of the VLAD plays the binding at the
/// root.
fn governing_of(log: &Log, seqno: u64) -> Vec<LockBinding> {
    if seqno == 0 {
        return Vec::new();
    }
    log.entries
        .values()
        .find(|entry| entry.seqno().as_u64() == seqno - 1)
        .map_or_else(Vec::new, |entry| entry.locks().to_vec())
}

/// the entries of one log in pass order, with their alleged links
///
/// The map carries the entry links, whose order is content order, so
/// the list sorts the entries by their sequence numbers.
fn pass_entries(log: &Log) -> Vec<(Cid, &Entry)> {
    let mut entries: Vec<(Cid, &Entry)> = log
        .entries
        .iter()
        .map(|(link, entry)| (link.clone(), entry))
        .collect();
    entries.sort_by_key(|(_, entry)| entry.seqno().as_u64());
    entries
}

/// the seqno-addressed links of one entry map, the index the lipmaa
/// check and the chain facts read
fn pass_links(entries: &Entries) -> BTreeMap<u64, Cid> {
    entries
        .iter()
        .map(|(link, entry)| (entry.seqno().as_u64(), link.clone()))
        .collect()
}

/// the anchor rejection of one pass over the entries of a log
///
/// The foot and the head links name the chain: an empty log carries the
/// null links alone, and a log that carries entries anchors its foot at
/// the genesis entry and its head at the entry at the highest sequence
/// number. A link outside the chain rejects the pass at its first item.
fn anchor_error(log: &Log, entries: &[(Cid, &Entry)]) -> Option<crate::Error> {
    let first = entries.first()?;
    if log.foot != first.0 {
        return Some(LogError::FootLinkMismatch.into());
    }
    let last = entries.last().expect("the pass carries its first entry");
    if log.head != last.0 {
        return Some(LogError::HeadLinkMismatch.into());
    }
    None
}

/// the one-time pairs two or more of the records hold alike
///
/// The contested-position pairs of a competition: a `(key, position)`
/// pair two entries of one position consumed alike is the leaf the
/// same check signed twice, and the pair names the position's
/// contest. The list ascends by key and position, so the report is a
/// pure function of the sets.
fn shared_over(sets: &[&OneTimePairs]) -> Vec<(Vec<u8>, u64)> {
    let mut counts: BTreeMap<(Vec<u8>, u64), usize> = BTreeMap::new();
    for &set in sets {
        for (key, positions) in set.iter() {
            for position in positions {
                *counts.entry((key.clone(), *position)).or_default() += 1;
            }
        }
    }
    counts
        .into_iter()
        .filter_map(|((key, position), count)| (count >= 2).then_some((key, position)))
        .collect()
}

/// the contested positions the log's committed record keeps, one pair
/// list per position
///
/// The record parse is the best effort read of the markers: a record
/// that does not decode carries no markers for the pass, whose
/// rejection rides the record's own parse at the append instead. The
/// markers stay unresolved until the resubmission the freeze lets
/// through un-records the position at its commit: no shape of the map
/// resolves a marker the record keeps.
fn record_contests(log: &Log) -> BTreeMap<u64, Vec<(Vec<u8>, u64)>> {
    match OneTimePairs::parse(&log.consumed_one_time) {
        Ok(record) => record
            .contested()
            .map(|(seqno, shared)| (seqno, shared.iter().cloned().collect()))
            .collect(),
        Err(_) => BTreeMap::new(),
    }
}

/// the shared pairs of every duplicated position of the map
///
/// Every position two entries of the map carry names a fork, and the
/// isolated validations of its entries over the state before the
/// position give the pairs the entries consumed alike. A position
/// whose validations share one pair contests: the shared pairs name
/// the contest, and the freeze rejects every entry the freeze holds
/// the log to. A position whose validations share no pair, or whose
/// entries validate none, stays the plain fork the continuity checks
/// reject: no pair, no contest.
///
/// The helper stands on its own replay builds, which collect no
/// contested report of their own: the map the helper walks and the
/// map the caller walks are the same, so the collection nests no
/// further. The isolated validations are the detection's diagnostic
/// pass, and they ride the default provider set: the pairs the map
/// shape holds are a property of the entries, and the site policy the
/// caller carries rides the fork calls
/// ([`Log::resolve_fork_with`], [`Log::try_replace_with`]) and the
/// append's resubmission instead.
fn map_contested_pairs(log: &Log, entries: &[(Cid, &Entry)]) -> BTreeMap<u64, Vec<(Vec<u8>, u64)>> {
    let mut contested = BTreeMap::new();
    let vlad_cid = crate::entry::log_vlad_cid(&log.vlad).ok();
    // the duplicated positions of the seqno-ascending list are
    // adjacent, so one scan groups them
    let mut start = 0;
    while start < entries.len() {
        let seqno = entries[start].1.seqno().as_u64();
        let mut end = start + 1;
        while end < entries.len() && entries[end].1.seqno().as_u64() == seqno {
            end += 1;
        }
        if end - start > 1
            && let Ok(fork) = fork_state(log, seqno, PlogProviders)
        {
            // the isolated validations of the duplicates over the
            // state the position's predecessor leaves
            let mut sets: Vec<OneTimePairs> = Vec::new();
            for (_, duplicate) in &entries[start..end] {
                if let Ok(run) = validate_fork_candidate(
                    duplicate,
                    vlad_cid.as_ref(),
                    &fork,
                    entries,
                    PlogProviders,
                ) {
                    sets.push(run.reported.consumed);
                }
            }
            let refs: Vec<&OneTimePairs> = sets.iter().collect();
            let shared = shared_over(&refs);
            if !shared.is_empty() {
                contested.insert(seqno, shared);
            }
        }
        start = end;
    }
    contested
}

/// the contested positions a log carries, one pair list per position
///
/// The map shape holds every position two entries of the map carry,
/// and the contested section the log's committed record keeps holds
/// every position whose frozen incumbent still stands. The shared
/// pairs of the map shape come from the isolated validations of its
/// entries, and the record carries its own.
fn contested_map(log: &Log) -> BTreeMap<u64, Vec<(Vec<u8>, u64)>> {
    let mut contested = map_contested_pairs(log, &pass_entries(log));
    let record_contested = record_contests(log);
    for (seqno, pairs) in record_contested {
        contested.entry(seqno).or_insert(pairs);
    }
    contested
}

/// build the verification pass over the entries of one log
///
/// The entries sort by sequence number under a stable sort, so equal
/// sequence numbers keep the ascending link order of the map and every
/// sequence-number competition rejects in the continuity checks before
/// any run reads it. A pass whose `collect_contested` flag stands
/// reports the duplicated positions of the map as the contested
/// positions whose shared pairs the isolated validations name, over
/// the state before each position; a pass that collects none keeps the
/// plain continuity rejection and serves the internal replays, whose
/// contested maps the gates reject ahead of them. The limit stops the
/// pass before its first entry at or above the sequence number, and
/// carries none for an unbounded pass.
fn build_pass<'a, F: ProviderFactory>(
    log: &'a Log,
    committed_seed: Option<&OneTimePairs>,
    appended: Option<&Entry>,
    factory: F,
    anchors: bool,
    collect_contested: bool,
    limit: Option<u64>,
) -> VerifyIter<'a, F> {
    let entries = pass_entries(log);
    let appended = appended.and_then(|appended| {
        entries
            .iter()
            .position(|(link, _)| link == appended.address())
    });
    let anchor = if anchors {
        anchor_error(log, &entries)
    } else {
        None
    };
    let contested_pairs = if collect_contested {
        map_contested_pairs(log, &entries)
    } else {
        BTreeMap::new()
    };
    let record_contested = record_contests(log);
    let links: BTreeMap<u64, Cid> = entries
        .iter()
        .map(|(link, entry)| (entry.seqno().as_u64(), link.clone()))
        .collect();
    VerifyIter {
        entries,
        anchor,
        count: 0,
        previous: 0,
        previous_link: Cid::null(),
        state: Kvp::new(),
        governing: Vec::new(),
        vlad_cid: crate::entry::log_vlad_cid(&log.vlad).ok(),
        committed_seed: committed_seed.cloned(),
        appended,
        record: Arc::new(OneTimePairs::new()),
        factory,
        contested_pairs,
        record_contested,
        limit,
        retired: BTreeSet::new(),
        links,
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
    /// site's committed record plays no role in the leaf rule: every
    /// entry re-owns the leaves its own runs consumed. The anchor rules
    /// of the chain run before any entry: the foot and the head links
    /// name the genesis entry and the entry at the highest sequence
    /// number, and a link outside the chain ends the pass at its first
    /// item. Each item carries the pass of the entry-authorization run,
    /// the entry, the state the entry's ops leave, and the one-time
    /// positions the entry's runs consumed. The first failure ends the
    /// pass.
    ///
    /// The contested positions the log carries end the pass at their
    /// report: the position two entries of the map carry, and the
    /// position the site's committed record keeps while the frozen
    /// incumbent stands. The report names the one-time pairs the
    /// competition consumed alike, and the entries before the position
    /// are the state the pass left behind it
    /// ([`Log::verify_until`] carries them alone).
    pub fn verify(&self) -> impl Iterator<Item = Result<ReportedEntry, crate::Error>> + '_ {
        self.verify_with(PlogProviders)
    }

    /// verify the entries of the log before one sequence number
    ///
    /// The pass replays exactly as [`Log::verify`] does over the
    /// entries below `position`, and stops before the first entry at
    /// or above the sequence number: the state the items leave is the
    /// trusted state before the position, which the recovery
    /// resubmission of a contested position builds over. The failures
    /// of the entries below the limit report the same way
    /// [`Log::verify`] reports them, so a contest below the position
    /// still ends the pass at its report.
    pub fn verify_until(
        &self,
        position: u64,
    ) -> impl Iterator<Item = Result<ReportedEntry, crate::Error>> + '_ {
        build_pass(self, None, None, PlogProviders, true, true, Some(position))
    }

    /// verify every entry of the log over a caller's provider factory
    ///
    /// The pass replays exactly as [`Log::verify`] does, except that
    /// every run's provider comes from `factory`: one provider per run
    /// built by [`ProviderFactory::for_run`] over the run's purpose,
    /// the record the pass threads — which the runs share by reference
    /// count — and the carry of the entry's earlier runs, and one
    /// [`ProviderFactory::consumed`] record of the run's own additions
    /// back. A provider whose check verdicts carry pass detail serves
    /// the pass fully; a provider the caller owns serves its own
    /// schemes under the wire the log fixes.
    ///
    /// The factory moves into the pass, so the caller passes an owned
    /// factory or a reference to one it holds: a reference type
    /// implements [`ProviderFactory`] through the blanket reference
    /// implementation.
    pub fn verify_with<F: ProviderFactory>(
        &self,
        factory: F,
    ) -> impl Iterator<Item = Result<ReportedEntry, crate::Error>> + use<'_, F> {
        build_pass(self, None, None, factory, true, true, None)
    }

    /// Reports the rejection [`ProposalError::ConsumedState`] for a
    /// site record that does not decode.
    pub fn one_time_record(&self) -> Result<OneTimePairs, crate::Error> {
        let record = OneTimePairs::parse(&self.consumed_one_time).map_err(|why| {
            ProposalError::ConsumedState {
                msg: why.to_string(),
            }
        })?;
        Ok(record)
    }

    /// restore a persisted one-time record over the log's own
    ///
    /// The restore merges the persisted record into the site's
    /// committed record, and the merge only adds: every leaf position,
    /// contested position, and contested pair the persisted record
    /// holds joins the site's record, and the restore removes none. A
    /// missing or old persisted record therefore cannot un-spend a
    /// leaf the log holds: the positions the site's record keeps stay
    /// consumed across the restore, and the append keeps rejecting
    /// every leaf position the merged record carries.
    ///
    /// The caller persists the bytes of [`Log::one_time_record`]
    /// beside the log's wire form and restores them over the decoded
    /// log, whose record the decode rebuilds from the log's own
    /// entries. The rebuild carries none of the leaves the foreign
    /// fork candidates consumed, for the log's entries name their own
    /// runs alone, and the persisted record is the only place the
    /// foreign leaves stay spent.
    ///
    /// # Errors
    ///
    /// Reports the rejection [`ProposalError::ConsumedState`] for a
    /// site record that does not decode, and the record export
    /// rejection for a merged record the canonical export form
    /// rejects.
    pub fn restore_one_time_record(&mut self, record: &OneTimePairs) -> Result<(), crate::Error> {
        let mut merged = self.one_time_record()?;
        merged.merge(record);
        self.consumed_one_time = merged.export()?;
        Ok(())
    }

    /// rebuild the site's one-time record from the log's own entries
    ///
    /// The decode of a log carries none of the record the site keeps,
    /// and the decode rebuilds it from the log's own entries: the
    /// entries replay over the chain rules, whose threaded ledger names
    /// the leaves the entries' runs consumed, and the record the replay
    /// threads becomes the site's record. The leaves the foreign fork
    /// candidates consumed stay out of the rebuild, for the log's
    /// entries name their own runs alone, and the caller's persisted
    /// record is the only place they stay spent. The rebuild fails
    /// closed: a log whose entries fail the replay decodes to no log.
    ///
    /// # Errors
    ///
    /// Reports the first replay failure of the entries, and the record
    /// export rejection for a replay record the canonical export form
    /// rejects.
    pub(crate) fn rebuild_one_time_record(&mut self) -> Result<(), crate::Error> {
        let mut pass = build_pass(self, None, None, PlogProviders, false, false, None);
        for item in &mut pass {
            item?;
        }
        // the pass left the verified chain facts, and the decode the
        // rebuild serves seizes them: the appends of the decoded log
        // check against the verified state alone. The facts leave the
        // pass ahead of the site writes, so the pass borrow ends first
        let verified = VerifiedChain {
            committed: pass.state,
            record: pass.record,
            governing: pass.governing,
            links: pass.links,
            retired: pass.retired,
            previous: pass.previous,
            previous_link: pass.previous_link,
        };
        self.consumed_one_time = verified.record.export()?;
        self.verified_chain = Some(verified);
        Ok(())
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
    /// While the log carries a contested position, every entry rejects
    /// on the report the position carries, except the recovery
    /// resubmission the freeze lets through at the contested position,
    /// which replaces the contested history
    /// ([`Log::try_append`]'s freeze rules and its resubmission stand on
    /// [`Log::verify_until`]'s trusted state).
    ///
    /// # Errors
    ///
    /// Reports the malformed-record rejection
    /// [`ProposalError::ConsumedState`] for a site record that does not
    /// decode, [`LogError::Contested`] for every entry the contested
    /// freeze rejects and for a resubmission the recovery tier did not
    /// authorize, [`EntryError::InvalidVersion`] for an entry whose
    /// version differs from the current entry version, the count
    /// rejection [`LogError::TooManyEntries`] for an append whose log
    /// already carries the entry count of the cap, the link rejection
    /// [`LogError::DuplicateEntry`] for a re-append of a link the map
    /// already carries, the replay failure of the log, and the gate
    /// rejections of [`crate::proposal::gate`].
    pub fn try_append(&mut self, entry: &Entry) -> Result<(), crate::Error> {
        self.try_append_with(entry, PlogProviders)
    }

    /// try to add one entry to the log over a caller's provider factory
    ///
    /// The append re-verifies the whole log exactly as
    /// [`Log::try_append`] does, except that every run's provider comes
    /// from `factory`: the replay seeds the appended entry's runs from
    /// the threaded record and the site's committed record — shared
    /// beside the runs, not copied per run — the runs build their
    /// providers through [`ProviderFactory::for_run`], and
    /// the structural acceptance gate runs once more over the committed
    /// state the entry lands on. The entry, the head link, and the grown
    /// one-time record commit only after every step passes, so a
    /// rejected append leaves the log unchanged. The contested freeze of
    /// the log and its resubmission ride this append the same way they
    /// ride [`Log::try_append`].
    ///
    /// # Errors
    ///
    /// Reports the same rejections [`Log::try_append`] reports, with the
    /// provider calls the replay makes answered by the factory's
    /// provider.
    pub fn try_append_with<F: ProviderFactory>(
        &mut self,
        entry: &Entry,
        factory: F,
    ) -> Result<(), crate::Error> {
        // the entry-count cap of the log: the map carries one entry per
        // link, and an append at the cap would carry the count of the
        // log outside its limit, whose rejection the replay never
        // reaches. The cap rejects before the contested gate, whose
        // diagnostics pass never runs on a full log
        let count = self.entries.len();
        if count >= crate::limits::MAX_ENTRIES_PER_LOG {
            return Err(LogError::TooManyEntries(count, crate::limits::MAX_ENTRIES_PER_LOG).into());
        }
        // the site's committed record, which seeds the appended entry
        let committed_seed = OneTimePairs::parse(&self.consumed_one_time).map_err(|why| {
            ProposalError::ConsumedState {
                msg: why.to_string(),
            }
        })?;
        // the contested gate of the log: while the log carries a
        // contested position, every entry rejects on the report the
        // position carries, except the recovery resubmission the freeze
        // lets through at the contested position
        if let Some((position, shared)) = contested_map(self).iter().next() {
            return self.replace_contested(
                *position,
                shared.clone(),
                &committed_seed,
                entry,
                factory,
            );
        }
        // the log plays only its own current entry version
        if entry.version() != Version::CURRENT {
            return Err(EntryError::InvalidVersion(entry.version().as_u64()).into());
        }
        // the link the entry carries its content address at: a link the
        // map already carries re-appends the same entry, and the anchor
        // rule of the chain rejects the re-append before any replay
        let link = entry.address().clone();
        if self.entries.contains_key(&link) {
            return Err(LogError::DuplicateEntry(link).into());
        }
        // the fast path: the log's own append, replace, and rebuild
        // paths keep the chain facts current, so a follow-up entry whose
        // chain the facts hold checks against the verified state alone:
        // the chain rules and the runs of the entry run like the replay
        // runs them, and the replay of the entries the entry rides never
        // runs twice
        let quick = match self.verified_chain.as_ref() {
            Some(chain) => {
                // the log identity of the quick check: the entry's slot
                // carries the CID the rule form mints over the log's own
                // VLAD, and an entry whose slot carries none rejects
                // closed at the full path. The null VLAD of the log
                // carries no CID, so the quick check of the identity
                // closes, and the full path rejects the entry
                let expected = crate::entry::log_vlad_cid(&self.vlad).ok();
                chain.previous_link == self.head
                    && chain.links.len() == self.entries.len()
                    && chain.previous + 1 == entry.seqno().as_u64()
                    && &chain.previous_link == entry.prev()
                    && expected.is_some_and(|expected| {
                        entry.vlad_cid().is_ok_and(|carried| carried == expected)
                    })
                    && committed_seed.contested().next().is_none()
            }
            None => false,
        };
        if quick {
            // the facts check out: the entry checks against the verified
            // state alone, and the replay of the entries the entry rides
            // never runs twice. The facts leave the log for the check,
            // and a rejection restores them
            let chain = self.verified_chain.take().expect("the chain facts hold");
            let attempt = self.append_checked(entry, &chain, &committed_seed, factory);
            if attempt.is_err() {
                self.verified_chain = Some(chain);
            }
            return attempt;
        }

        // the fail-closed replay of the proposed log
        let mut pending = self.clone();
        pending.entries.insert(link.clone(), entry.clone());
        let seeds = replay(&pending, Some(&committed_seed), entry, factory)?;

        // the gate re-checks the structural duties over the state the
        // entry lands on: the well-formed log plays by them
        crate::proposal::gate(
            entry,
            &seeds.state_before,
            &governing_of(self, entry.seqno().as_u64()),
        )?;

        // the commit: the entry joins the map, the links advance, and
        // the record grows in the pass record over the committed seed.
        // The chain facts the replay left renew in place, so the next
        // follow-up entry rides the fast path
        if self.entries.is_empty() {
            self.foot = link.clone();
        }
        self.entries.insert(link.clone(), entry.clone());
        self.head = link.clone();
        let mut record = seeds.record.clone();
        record.merge(&committed_seed);
        self.consumed_one_time = record.export()?;
        self.verified_chain = Some(VerifiedChain {
            committed: seeds.state_after,
            record: Arc::new(seeds.record),
            governing: entry.locks().to_vec(),
            links: pass_links(&pending.entries),
            retired: seeds.retired,
            previous: entry.seqno().as_u64(),
            previous_link: link,
        });
        Ok(())
    }

    /// the fast-path append the chain facts hold
    ///
    /// The chain rules of the follow-up entry run over the verified
    /// chain facts like the replay runs them over the entries it walks:
    /// the seqno and the previous link are the facts the entry rides,
    /// the lipmaa check reads the indexed links, and the runs, the
    /// state, and the record apply over the verified committed state.
    /// A rejection leaves the facts and the log unchanged.
    ///
    /// # Errors
    ///
    /// Reports the rejections [`Log::try_append_with`] reports.
    fn append_checked<F: ProviderFactory>(
        &mut self,
        entry: &Entry,
        chain: &VerifiedChain,
        committed_seed: &OneTimePairs,
        factory: F,
    ) -> Result<(), crate::Error> {
        // the log plays only its own current entry version, which the
        // append checks ahead of the chain rules
        if entry.version() != Version::CURRENT {
            return Err(EntryError::InvalidVersion(entry.version().as_u64()).into());
        }
        // the lipmaa rules of the chain: the seqno and the previous link
        // are the facts the verified chain carried, and the lipmaa rules
        // read the indexed links
        check_lipmaa_indexed(entry, &chain.links)?;
        let link = entry.address().clone();
        let mut proposed = chain.committed.clone();
        proposed
            .apply_entry_ops_quiet(entry)
            .map_err(|why| LogError::UpdateKvpFailed {
                msg: why.to_string(),
                seqno: Some(entry.seqno().as_u64()),
                entry_link: Some(entry.address().clone()),
            })?;
        // the seed the entry's runs read: the threaded record and the
        // site's committed record in addition, so every leaf position
        // the record holds rejects the entry's runs. The merged seed is
        // the one copy the entry pays, which its runs share by
        // reference count
        let seed = {
            let mut seed = (*chain.record).clone();
            seed.merge(committed_seed);
            Arc::new(seed)
        };
        let run = VerifyIter::<F>::run_entry(
            entry,
            &chain.committed,
            &proposed,
            &chain.governing,
            &seed,
            &chain.record,
            &chain.retired,
            &factory,
        )?;
        // the gate re-checks the structural duties over the state the
        // entry lands on
        crate::proposal::gate(entry, &chain.committed, &chain.governing)?;
        // the commit: the entry joins the map, the links advance, the
        // record grows in the pass record over the additions the
        // entry's runs consumed and the committed seed, and the chain
        // facts renew in place
        if self.entries.is_empty() {
            self.foot = link.clone();
        }
        self.entries.insert(link.clone(), entry.clone());
        self.head = link;
        let mut exported = (*chain.record).clone();
        exported.merge(&run.consumed);
        exported.merge(committed_seed);
        self.consumed_one_time = exported.export()?;
        let links = {
            let mut links = chain.links.clone();
            links.insert(entry.seqno().as_u64(), self.head.clone());
            links
        };
        // the retired set the entry leaves: the set the chain threaded
        // over the additions the entry's key-return rule leaves
        let retired = {
            let mut retired = chain.retired.clone();
            retired.extend(run.retired);
            retired
        };
        self.verified_chain = Some(VerifiedChain {
            committed: proposed,
            record: Arc::new(exported),
            governing: entry.locks().to_vec(),
            links,
            retired,
            previous: entry.seqno().as_u64(),
            previous_link: self.head.clone(),
        });
        Ok(())
    }

    /// replace the entry at one contested position with the recovery
    /// resubmission the freeze lets through
    ///
    /// While the log carries a contested position, the only entry the
    /// append accepts is the one at the contested position whose
    /// authorization run gives the threshold recovery check at count
    /// zero over the committed recovery key before the position, whose
    /// previous link names the entry before the position, and whose key
    /// management the recovery rotation rules force fresh. The entry's
    /// verification runs over the state and the frozen leaves the
    /// position's predecessor leaves, so the leaves the site already
    /// holds reject its runs like every other append. When the entry
    /// passes, the entries at and after the position leave the map,
    /// whose consumed leaves join the site's committed record, the
    /// entry takes the position over the state the entries before it
    /// leave, and the head link advances to the entry.
    ///
    /// Every other entry of a contested log rejects on the report the
    /// position carries, and a resubmission whose pass the recovery
    /// tier did not speak for rejects on the report too: the freeze
    /// holds until the tier re-opens the log.
    ///
    /// # Errors
    ///
    /// Reports the replay failure of the log's own prefix, the
    /// verification rejection of the entry, and
    /// [`LogError::Contested`] for every entry of the log the freeze
    /// rejects, including the resubmission the recovery tier did not
    /// authorize.
    fn replace_contested<F: ProviderFactory>(
        &mut self,
        position: u64,
        shared: Vec<(Vec<u8>, u64)>,
        record_seed: &OneTimePairs,
        entry: &Entry,
        factory: F,
    ) -> Result<(), crate::Error> {
        // the entry the freeze lets through sits at the contested
        // position: every other entry of the log rejects on the report
        // the position carries
        let seqno = entry.seqno().as_u64();
        if seqno != position {
            return Err(LogError::Contested {
                position,
                pairs: shared,
            }
            .into());
        }
        // the state, the frozen leaves, and the chain fields before the
        // contested position
        let fork = fork_state(self, position, &factory)?;
        let vlad_cid = crate::entry::log_vlad_cid(&self.vlad).ok();
        let entries = pass_entries(self);
        // the frozen leaves: the site's committed record, the leaves
        // the replay before the position holds, and the one-time leaves
        // every duplicated entry of the position consumed, which the
        // resubmission's own runs may not re-use
        let mut frozen = record_seed.clone();
        frozen.merge(&fork.seed);
        for (_, duplicate) in &entries {
            if duplicate.seqno().as_u64() != position {
                continue;
            }
            if let Ok(run) =
                validate_fork_candidate(duplicate, vlad_cid.as_ref(), &fork, &entries, &factory)
            {
                frozen.merge(&run.reported.consumed);
            }
        }
        // the resubmission's verification over the frozen state and the
        // frozen leaves, and the threshold recovery tier the freeze
        // holds the entry to
        let mut fork = fork;
        fork.seed = Arc::new(frozen);
        let run = validate_fork_candidate(entry, vlad_cid.as_ref(), &fork, &entries, &factory)?;
        if !is_recovery_resubmission(&fork, &run) {
            return Err(LogError::Contested {
                position,
                pairs: shared,
            }
            .into());
        }
        // the commit: everything at and after the position leaves the
        // map, the entry takes the position, and the head link advances
        // to the entry. The record keeps the frozen leaves and grows by
        // the entry's own, and the contest the position carries
        // un-records: the resubmission resolved it, and no marker the
        // map shape resolves stands behind it
        let mut record = (*fork.seed).clone();
        record.merge(&run.reported.consumed);
        record.un_contest(position);
        self.consumed_one_time = record.export()?;
        let later: Vec<Cid> = self
            .entries
            .iter()
            .filter(|(_, later)| later.seqno().as_u64() >= position)
            .map(|(link, _)| link.clone())
            .collect();
        for link in later {
            self.entries.remove(&link);
        }
        let link = entry.address().clone();
        self.entries.insert(link.clone(), entry.clone());
        self.head = link;
        self.verified_chain = None;
        Ok(())
    }

    /// resolve the winner of one fork competition
    ///
    /// The call requires that every candidate carries one sequence
    /// number and one previous link, verifies every candidate against
    /// the committed state before that sequence number, and reports the
    /// call-order position of the winner the ladder picks. The
    /// one-time rules of the fork hold: every candidate runs over its
    /// own provider, the seed of every run is the record of the replay
    /// through the previous sequence number, and the seed carries none
    /// of the leaves the entries at and after the fork position
    /// consumed. The one-time pairs of the competition join the call:
    /// the candidates' own, and the incumbent's at the position when
    /// the map carries one. A pair two or more of them consumed alike
    /// contested the position, and every candidate of the position
    /// drops: the call reports the contested position with the pairs it
    /// shared, and names no winner for the comparison to keep. A full
    /// tie of the rungs drops every candidate the same way.
    ///
    /// A candidate that fails one step of the entry
    /// verification leaves the candidate list and the call continues:
    /// the provider of the candidate alone rejects every leaf position
    /// the seed already holds, so the leaf rule of `select_winner` ranks
    /// the verified candidates under no reuse, and the comparison stays
    /// a pure function of the candidates. A second call with the same
    /// candidates reports the same winner.
    ///
    /// # Errors
    ///
    /// Reports [`LadderError::NoCompetitor`] for an empty candidate
    /// list, [`LogError::ForkCandidatesDisagree`] for candidates that
    /// carry different sequence numbers or previous links, the first
    /// replay failure of the log's own prefix,
    /// [`LogError::SeqnoBeyondLipmaa`] for a sequence number whose
    /// lipmaa walk leaves the u64 range, [`LogError::ForkNotGenesis`]
    /// for a candidate at the first position that is no genesis entry,
    /// [`LogError::Contested`] for a position whose competition
    /// consumed one pair alike or whose rungs tie in full, and
    /// [`LogError::ForkUnresolvable`] when no candidate verified
    /// against the committed state.
    pub fn resolve_fork(&self, candidates: &[Entry]) -> Result<usize, crate::Error> {
        self.resolve_fork_with(candidates, PlogProviders)
    }

    /// resolve the winner of one fork competition over a caller's
    /// provider factory
    ///
    /// The call resolves exactly as [`Log::resolve_fork`] does, except
    /// that every provider the replay and the candidate validations
    /// build comes from `factory`: the prefix of the log replays over
    /// the factory's provider, and every candidate of the competition
    /// runs over its own provider of the factory, whose seeded ledger
    /// holds the leaves the prefix consumed. The site policy the
    /// factory carries rides the competition the same way it rides
    /// [`Log::verify_with`] and [`Log::try_append_with`].
    ///
    /// # Errors
    ///
    /// Reports the same rejections [`Log::resolve_fork`] reports, with
    /// the provider calls the runs make answered by the factory's
    /// provider.
    pub fn resolve_fork_with<F: ProviderFactory>(
        &self,
        candidates: &[Entry],
        factory: F,
    ) -> Result<usize, crate::Error> {
        // an empty competition is the rejection the ladder reports
        if candidates.is_empty() {
            return Err(LadderError::NoCompetitor.into());
        }
        // the fork rule: the candidates carry one sequence number and
        // one previous link
        let first = &candidates[0];
        for candidate in candidates.iter().skip(1) {
            if candidate.seqno() != first.seqno() {
                return Err(LogError::ForkCandidatesDisagree {
                    msg: "the candidates carry different sequence numbers".to_string(),
                }
                .into());
            }
            if candidate.prev() != first.prev() {
                return Err(LogError::ForkCandidatesDisagree {
                    msg: "the candidates carry different previous links".to_string(),
                }
                .into());
            }
        }

        // the state, the record, and the chain fields the fork position
        // fixes
        let fork = fork_state(self, first.seqno().as_u64(), &factory)?;
        let vlad_cid = crate::entry::log_vlad_cid(&self.vlad).ok();
        let entries = pass_entries(self);

        // the structural rules of the chain, which the pass enforces and
        // which the candidate set shares: the candidates carry one
        // sequence number and one previous link, so the rules read off
        // the first candidate, and their rejection ends the call before
        // any run
        let raw_seqno = first.seqno().as_u64();
        if crate::lipmaa::checked_lipmaa(raw_seqno).is_none() {
            return Err(LogError::SeqnoBeyondLipmaa { seqno: raw_seqno }.into());
        }
        if fork.position == 0 && !first.is_genesis() {
            return Err(LogError::ForkNotGenesis { seqno: raw_seqno }.into());
        }

        // the site's committed record, whose leaves the candidates'
        // validation sees beyond the replay record the position leaves
        let committed_seed = OneTimePairs::parse(&self.consumed_one_time).map_err(|why| {
            ProposalError::ConsumedState {
                msg: why.to_string(),
            }
        })?;

        // the incumbent's own consumed pairs at the position, which the
        // replay of the plain fork yields: a pair a candidate shares with
        // the incumbent keeps contesting the position through the
        // shared-pair report below
        let incumbent_set = entries
            .get(fork.position)
            .filter(|(_, own)| own.seqno().as_u64() == first.seqno().as_u64())
            .and_then(|(_, own)| {
                validate_fork_candidate(own, vlad_cid.as_ref(), &fork, &entries, &factory).ok()
            })
            .map(|run| run.reported.consumed);

        // the candidate-validation seed: the replay record the position
        // leaves over the site's committed record, and the incumbent's
        // own consumed pairs leave it, for a leaf the incumbent spent
        // alone the site record keeps while the incumbent stands
        let mut overlay = (*fork.seed).clone();
        overlay.merge(&committed_seed);
        if let Some(incumbent) = incumbent_set.as_ref() {
            overlay.exclude(incumbent);
        }
        let mut fork_candidates = fork.clone();
        fork_candidates.seed = Arc::new(overlay);

        // the verified candidates, in call order, each over its own
        // provider, and each with the overlay seed of the fork position
        let mut verified: Vec<(usize, ForkRun)> = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let Ok(run) = validate_fork_candidate(
                candidate,
                vlad_cid.as_ref(),
                &fork_candidates,
                &entries,
                &factory,
            ) {
                verified.push((index, run));
            }
        }
        if verified.is_empty() {
            return Err(LogError::ForkUnresolvable {
                msg: format!(
                    "no candidate at seqno {} verified against the committed state",
                    first.seqno()
                ),
            }
            .into());
        }

        // the one-time pairs of the competition: every verified
        // candidate's own, and the incumbent's at the position when the
        // map carries one. A pair two or more of them consumed alike
        // contested the position, whose candidates all drop.
        let mut consumed: Vec<OneTimePairs> = verified
            .iter()
            .map(|(_, run)| run.reported.consumed.clone())
            .collect();
        if let Some(incumbent) = incumbent_set {
            consumed.push(incumbent);
        }
        let refs: Vec<&OneTimePairs> = consumed.iter().collect();
        let shared = shared_over(&refs);
        if !shared.is_empty() {
            return Err(LogError::Contested {
                position: raw_seqno,
                pairs: shared,
            }
            .into());
        }

        // the ladder over the verified candidates, with the record of
        // the replay before the fork position. A full tie of the rungs
        // drops every candidate, and the resolution names the contested
        // position the report carries.
        let ladder_candidates: Vec<Candidate> = verified
            .iter()
            .map(|(_, run)| Candidate::from(&run.reported))
            .collect();
        match select_winner(&ladder_candidates, &fork.seed) {
            Ok(winner) => Ok(verified[winner].0),
            Err(LadderError::Equivocation { .. }) => Err(LogError::Contested {
                position: raw_seqno,
                pairs: Vec::new(),
            }
            .into()),
            Err(err) => Err(err.into()),
        }
    }

    /// try to replace the entry at the sequence number of one competing
    /// entry
    ///
    /// The call verifies the log's own entry at the sequence number and
    /// the competing entry against the one committed state before the
    /// sequence number, with the one-time rules of the fork, and the
    /// ladder compares the two: the log's own entry enters the ladder
    /// first, and the reported flag is `false` when the log's own entry
    /// outranks the competing entry. When the competing entry outranks
    /// the log's own entry, the call
    /// replaces the entry at the sequence number, discards every later
    /// entry of the log, advances the head link to the new entry, and
    /// keeps the one-time leaves of every discarded entry in the site's
    /// committed record, so a discarded entry cannot be appended again.
    ///
    /// The comparison holds the same contest rule the resolution holds:
    /// a one-time pair the incumbent and the competitor consumed alike
    /// contested the position, and so does a full tie of the rungs.
    /// Every candidate of the position drops, the call rejects with the
    /// report the position carries, and no replacement lands. The log's
    /// own entries stay as they stand, and the site's committed record
    /// keeps the contested position with the equivocating pairs and the
    /// leaves the competition consumed, so the frozen position holds
    /// until the recovery resubmission re-opens it.
    ///
    /// A competing entry that fails one step of the entry verification
    /// loses the comparison, and the call keeps the log unchanged.
    ///
    /// # Errors
    ///
    /// Reports [`EntryError::InvalidVersion`] for an entry whose
    /// version differs from the current entry version,
    /// [`LogError::GenesisReplacement`] for a competing entry at the
    /// genesis sequence number, [`LogError::InvalidSeqno`] for a
    /// sequence number no entry of the log carries,
    /// [`LogError::Contested`] for a position whose competition
    /// consumed one pair alike or whose rungs tie in full, and the
    /// replay failure of the log or the committed record of the site.
    pub fn try_replace(&mut self, entry: &Entry) -> Result<bool, crate::Error> {
        self.try_replace_with(entry, PlogProviders)
    }

    /// try to replace the entry at the sequence number of one competing
    /// entry over a caller's provider factory
    ///
    /// The call compares exactly as [`Log::try_replace`] does, except
    /// that every provider the replay and the two candidates' runs
    /// build comes from `factory`: the prefix of the log replays over
    /// the factory's provider, and the log's own entry and the
    /// competing entry run over their own providers of the factory.
    ///
    /// # Errors
    ///
    /// Reports the same rejections [`Log::try_replace`] reports, with
    /// the provider calls the runs make answered by the factory's
    /// provider.
    pub fn try_replace_with<F: ProviderFactory>(
        &mut self,
        entry: &Entry,
        factory: F,
    ) -> Result<bool, crate::Error> {
        // the log plays only its own current entry version
        if entry.version() != Version::CURRENT {
            return Err(EntryError::InvalidVersion(entry.version().as_u64()).into());
        }
        // the replace works at each sequence number after the genesis
        // entry, which no competitor trades away
        if entry.seqno().as_u64() == 0 {
            return Err(LogError::GenesisReplacement.into());
        }
        // the site's committed record, in the canonical export form
        let committed_seed = OneTimePairs::parse(&self.consumed_one_time).map_err(|why| {
            ProposalError::ConsumedState {
                msg: why.to_string(),
            }
        })?;
        // the one-time leaves every entry of the log consumed, which
        // the site's record keeps when the replacement discards their
        // entries
        let mut old_record = OneTimePairs::new();
        for item in self.verify() {
            old_record.merge(&item?.consumed);
        }

        // the replay to the position, and the two verified competitors
        let seqno = entry.seqno().as_u64();
        let decision = {
            let fork = fork_state(self, seqno, &factory)?;
            let vlad_cid = crate::entry::log_vlad_cid(&self.vlad).ok();
            let entries = pass_entries(self);
            // the position names an entry of the log, or nothing takes
            // its place
            let own_entry = match entries.get(fork.position) {
                Some((_, entry)) if entry.seqno().as_u64() == seqno => *entry,
                _ => return Err(LogError::InvalidSeqno.into()),
            };
            // the log's own entry carries the same rules, and its
            // replay failure is the replay failure of the log itself
            let own =
                validate_fork_candidate(own_entry, vlad_cid.as_ref(), &fork, &entries, &factory)?;
            // the competitor's seed: the replay record the position
            // leaves over the site's committed record, and the
            // incumbent's own consumed pairs leave it, for a pair a
            // candidate shares with the incumbent keeps contesting the
            // position through the shared-pair report below
            let mut overlay = (*fork.seed).clone();
            overlay.merge(&committed_seed);
            overlay.exclude(&own.reported.consumed);
            let mut fork_competitor = fork.clone();
            fork_competitor.seed = Arc::new(overlay);
            let competitor = match validate_fork_candidate(
                entry,
                vlad_cid.as_ref(),
                &fork_competitor,
                &entries,
                &factory,
            ) {
                Ok(run) => run,
                // a candidate that does not verify leaves the list,
                // and with no candidate to compare the log remains the
                // same
                Err(_) => return Ok(false),
            };
            // the contest the position holds: a pair the incumbent and
            // the competitor consumed alike drops both, whose report
            // the site's record keeps
            let shared = shared_over(&[&own.reported.consumed, &competitor.reported.consumed]);
            if shared.is_empty() {
                // the ladder over the two verified competitors, with
                // the record of the replay before the position: the
                // full tie of the rungs drops both the same way
                let ladder_candidates = [
                    Candidate::from(&own.reported),
                    Candidate::from(&competitor.reported),
                ];
                match select_winner(&ladder_candidates, &fork.seed) {
                    Ok(0) => ReplaceDecision::Keeps,
                    // the ladder names one winner index of the two, and
                    // the competitor's index is the other
                    Ok(_) => ReplaceDecision::Replaces(Box::new(competitor)),
                    Err(LadderError::Equivocation { .. }) => {
                        ReplaceDecision::Contested(Vec::new(), competitor.reported.consumed)
                    }
                    Err(err) => return Err(err.into()),
                }
            } else {
                ReplaceDecision::Contested(shared, competitor.reported.consumed)
            }
        };
        match decision {
            ReplaceDecision::Keeps => {
                // the log's own entry outranks the competitor, and the
                // log remains
                Ok(false)
            }
            ReplaceDecision::Contested(shared, competitor_leaves) => {
                // the commit of the contest: the site's record keeps
                // the contested position and the equivocating pairs,
                // with the leaves the competition consumed, and the
                // log's own entries stand
                let mut record = committed_seed;
                record.merge(&old_record);
                record.merge(&competitor_leaves);
                record.insert_contested(seqno, shared.clone());
                self.consumed_one_time = record.export()?;
                self.verified_chain = None;
                Err(LogError::Contested {
                    position: seqno,
                    pairs: shared,
                }
                .into())
            }
            ReplaceDecision::Replaces(replacement) => {
                // the commit: the entry takes its position, every later
                // entry of the log leaves the map, the head link
                // advances, and the site's committed record keeps the
                // leaves of the discarded entries
                let mut record = committed_seed;
                record.merge(&old_record);
                record.merge(&replacement.record);
                self.consumed_one_time = record.export()?;
                let later: Vec<Cid> = self
                    .entries
                    .iter()
                    .filter(|(_, later)| later.seqno().as_u64() >= seqno)
                    .map(|(link, _)| link.clone())
                    .collect();
                for link in later {
                    self.entries.remove(&link);
                }
                let link = entry.address().clone();
                self.entries.insert(link.clone(), entry.clone());
                self.head = link;
                self.verified_chain = None;
                Ok(true)
            }
        }
    }
}

/// the decision of one try-replace comparison
enum ReplaceDecision {
    /// the incumbent outranks the competitor, and the log remains
    Keeps,
    /// the competitor outranks the incumbent, and it replaces it
    Replaces(Box<ForkRun>),
    /// every candidate of the position drops, and the position
    /// contests: the equivocating pairs the competition shared, and
    /// the competitor's own leaves the record keeps
    Contested(Vec<(Vec<u8>, u64)>, OneTimePairs),
}

/// replay one log to its end, and report the threaded record and the
/// committed state that precedes the appended entry
///
/// # Errors
///
/// Reports the first replay failure of the log.
fn replay<F: ProviderFactory>(
    log: &Log,
    committed_seed: Option<&OneTimePairs>,
    appended: &Entry,
    factory: F,
) -> Result<ReplaySeed, crate::Error> {
    let mut pass = build_pass(
        log,
        committed_seed,
        Some(appended),
        factory,
        false,
        false,
        None,
    );
    let appended_index = pass.appended;
    let mut state_before: Option<Kvp> = None;
    let mut previous_state: Option<Kvp> = None;
    for (consumed, item) in (&mut pass).enumerate() {
        let item = item?;
        if Some(consumed) == appended_index {
            state_before = previous_state.take();
        }
        previous_state = Some(item.state);
    }
    Ok(ReplaySeed {
        record: Arc::unwrap_or_clone(pass.record),
        retired: pass.retired,
        state_before: state_before.unwrap_or_default(),
        state_after: previous_state.unwrap_or_default(),
    })
}

/// the chain facts one whole replay leaves
///
/// The replay of a whole log plus its appended entry carries the facts
/// the append renews or reads: the record the pass threaded, the retired
/// key bytes its entries left, the replay state the entries before the
/// appended entry leave, which the gate of the entry lands on, and the
/// replay state the appended entry leaves, which the chain cache reads.
struct ReplaySeed {
    /// the record the pass threaded over every entry and its runs
    record: OneTimePairs,
    /// the retired key bytes the entries the pass validated left
    retired: BTreeSet<Vec<u8>>,
    /// the replay state the entries before the appended entry leave
    state_before: Kvp,
    /// the replay state the appended entry leaves
    state_after: Kvp,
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
    foot: Option<Cid>,
    head: Option<Cid>,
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
    pub fn with_foot(mut self, foot: &Cid) -> Self {
        self.foot = Some(foot.clone());
        self
    }

    /// set the head link
    #[must_use]
    pub fn with_head(mut self, head: &Cid) -> Self {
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
            (
                self.foot.unwrap_or_else(Cid::null),
                self.head.unwrap_or_else(Cid::null),
            )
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
            verified_chain: None,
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

    /// the schedule the resolver fixes over one real entry
    ///
    /// The schedule of the op and binding runs is the order the rule
    /// fixes: the op targets in op order, then the binding changes in
    /// their list order, and the unchanged bindings the new list
    /// re-carries run not. The test builds one real entry over a
    /// governing list that carries the root binding and one delegate
    /// binding above two op targets, re-carries the list unchanged, and
    /// the drive runs the schedule the resolver fixes. The delegate
    /// lock's check binds the run's own proof over the challenge the
    /// entry body squeezes, whose bytes the build and the verify squeeze
    /// alike.
    ///
    /// The `pqc` profile runs this schedule nowhere: the profile's VLAD
    /// gate admits only the one-time depth-one merkle-Lamport key rows,
    /// whose leaves the two-lock schedule cannot carry, so the stateless
    /// ML-DSA fixture drives the pass outside that profile.
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_the_pass_rides_the_schedule_the_rule_fixes() {
        use std::collections::BTreeMap;
        use std::sync::Arc;

        use crate::engine::LockInstruction;
        use crate::entry::BuildInputs;
        use crate::lock::LockBinding;
        use crate::op::Op;
        use crate::pairs::Kvp;
        use crate::proof::{Family, Purpose};
        use crate::proposal;
        use crate::provider::{PlogProvider, PlogProviders};
        use crate::types::SeqNo;
        use crate::value::Value;
        use multi_codec::Codec;
        use multi_key::ViewBuilder;
        use multi_proof::{Builder as ContainerBuilder, PublicValue, Reference};
        use multi_transcript::ValueIndex;
        use multi_vlad::Builder as VladBuilder;

        let reference = |name: &str| {
            PublicValue::Reference(
                Reference::new(String::from(name)).expect("the reference name fits the cap"),
            )
        };
        let push =
            |index: u32| -> LockInstruction { LockInstruction::Push(ValueIndex::new(index)) };

        // one ML-DSA key, whose public form the two locks bind and the
        // prover handles name
        let primary =
            multi_key::Builder::new_from_random_bytes(Codec::MlDsa65Priv, &mut rand_010::rng())
                .expect("the key builder stages")
                .try_build()
                .expect("the key mints");
        let public = Vec::from(
            &ViewBuilder::new(&primary)
                .conv()
                .build()
                .expect("the public view builds")
                .to_public_key()
                .expect("the public key derives"),
        );

        // the root lock: the verifier checks the entry proof over the
        // challenge the entry fields squeeze, and the prover signs the
        // challenge with the `signer` handle
        let root_lock = ContainerBuilder::engine(Purpose::EventAuthorization, Family::Signature)
            .public_values(vec![
                reference("/proofs/entry"),
                PublicValue::Bytes(b"entry".to_vec()),
                reference("/entry"),
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(public.clone()),
                reference("signer"),
            ])
            .verifier(vec![
                push(1),
                push(2),
                push(3),
                LockInstruction::Absorb,
                push(4),
                LockInstruction::Squeeze,
                push(5),
                LockInstruction::CheckDetachedSignature,
            ])
            .prover(vec![
                push(2),
                push(3),
                LockInstruction::Absorb,
                push(4),
                LockInstruction::Squeeze,
                push(6),
                LockInstruction::Sign,
            ])
            .try_build()
            .expect("the root lock builds");

        // the delegate lock of the binding at /keys-sub/: like the root
        // lock, whose signature operand is the run's own proof and whose
        // absorbed data is the entry body, whose bytes the squeeze folds
        // the same in the build and in the verify
        let sub_lock = ContainerBuilder::engine(Purpose::EventAuthorization, Family::Signature)
            .public_values(vec![
                reference("/ctx/entry/body"),
                PublicValue::Bytes(b"sub-run".to_vec()),
                PublicValue::Bytes(b"sub-challenge".to_vec()),
                PublicValue::Bytes(public.clone()),
                reference("proof"),
                reference("signer"),
            ])
            .verifier(vec![
                push(5),
                push(2),
                push(1),
                LockInstruction::Absorb,
                push(3),
                LockInstruction::Squeeze,
                push(4),
                LockInstruction::CheckDetachedSignature,
            ])
            .prover(vec![
                push(2),
                push(1),
                LockInstruction::Absorb,
                push(3),
                LockInstruction::Squeeze,
                push(6),
                LockInstruction::Sign,
            ])
            .try_build()
            .expect("the delegate lock builds");

        // the governing binding list: the root at index 0, the delegate
        // at /keys-sub/ at index 1
        let governing = LockBinding::canonical(vec![
            LockBinding::new(crate::key::Key::default(), root_lock).expect("the root binds"),
            LockBinding::new(
                crate::key::Key::try_from("/keys-sub/").expect("the path parses"),
                sub_lock,
            )
            .expect("the delegate binds"),
        ])
        .expect("the list is canonical");

        // the vlad of the drive, whose message is the root lock
        let vlad = VladBuilder::default()
            .with_signing_key(&primary)
            .with_message(&crate::wire::vlad_message_bytes(governing[0].lock()))
            .try_build()
            .expect("the VLAD builds")
            .vlad;

        // the entry: two Str ops under the delegate binding, whose runs
        // the build proves with the delegate signer handle at index 1
        let ops = vec![
            Op::Update(
                crate::key::Key::try_from("/keys-sub/primary").expect("the path parses"),
                Value::Str(String::from("alpha")),
            ),
            Op::Update(
                crate::key::Key::try_from("/keys-sub/recovery").expect("the path parses"),
                Value::Str(String::from("beta")),
            ),
        ];
        let committed = Kvp::new();
        let mut proposed = committed.clone();
        for op in &ops {
            proposed.apply_op(op).expect("the op applies");
        }
        let inputs = BuildInputs {
            vlad_commit: None,
            bindings: governing.clone(),
            governing: governing.clone(),
            op_signers: Vec::new(),
            change_signers: BTreeMap::from([(1, public.clone())]),
            authorization_lock: governing[0].lock().clone(),
            authorization_signer: public.clone(),
            entry_proof: None,
            genesis: false,
        };
        let provider = PlogProvider::new(Purpose::EventAuthorization, vec![primary]);
        let entry = crate::entry::Builder::new()
            .with_vlad_cid(&crate::entry::log_vlad_cid(&vlad).expect("the rule CID mints"))
            .with_seqno(&SeqNo::new(1))
            .with_ops(&ops)
            .try_build(&committed, &proposed, &provider, &inputs)
            .expect("the entry builds");
        drop(provider);

        // the schedule the resolver fixes: the two op targets' runs, in
        // op order, and no run for the unchanged re-carry of the
        // delegate binding
        let runs = proposal::resolve_runs(&entry, &governing).expect("the schedule resolves");
        assert!(
            matches!(
                runs.authorization,
                proposal::RunAuthority::Authorization(..)
            ),
            "the entry runs the root binding at /",
        );
        assert_eq!(
            runs.bindings
                .iter()
                .map(|run| run.name.as_str())
                .collect::<Vec<_>>(),
            vec!["op/0/lock/1", "op/1/lock/1"],
            "one run per op target, in op order, and no run for the unchanged re-carry",
        );
        let seeds = Arc::new(crate::pairs::OneTimePairs::new());
        let driven = super::VerifyIter::run_scheduled(
            &entry,
            &committed,
            &proposed,
            &governing,
            &seeds,
            &seeds,
            &runs.authorization,
            &runs.bindings,
            &PlogProviders,
        )
        .expect("the schedule passes");

        // the report carries the runs the schedule fixes: each target's
        // runs from its deeper binding up, and the targets in proof-name
        // order
        assert_eq!(
            driven
                .runs
                .iter()
                .map(|run| run.name.as_str())
                .collect::<Vec<_>>(),
            vec!["op/0/lock/1", "op/1/lock/1"],
            "the targets carry the proof-name order",
        );
    }
}
