// SPDX-License-Identifier: FSL-1.1
//
//! # WACC VM Execution Limits
//!
//! The provenance log verification process executes WASM scripts (lock/unlock) using
//! the wacc VM with the following security limits configured:
//!
//! ## StoreLimits (Memory & Resource Constraints)
//! - **Memory Size**: 64 KB (1 << 16) - Limits linear memory size to prevent memory exhaustion
//! - **Instances**: 8 - Maximum number of WASM instances (component guests
//!   from the wit-bindgen recipe embed three core modules, so instantiation
//!   creates three core instances and needs headroom)
//! - **Memories**: 1 - Maximum number of WASM linear memories
//! - **Tables**: 0 (default) - WASM table count (not explicitly set)
//!
//! These limits are applied to both unlock and lock script execution contexts;
//! see the two `StoreLimitsBuilder` uses in `VerifyIter::next`.
//!
//! ## Fuel Limits (Instruction Counting)
//! The wacc VM uses Wasmtime's fuel-based execution limiting, which provides instruction-level
//! control over script execution to prevent infinite loops and DoS attacks. Fuel limits are
//! configured when building the VM instance via `vm::Builder::new()`, which defaults to:
//!
//! - **Production Default**: 1,000,000 fuel units (FuelAmount::DEFAULT)
//! - **Development Mode**: 10,000,000 fuel units (10× default)
//! - **Strict Mode**: 100,000 fuel units (for untrusted code)
//!
//! Each WASM instruction consumes fuel, and execution is interrupted if fuel is exhausted.
//! The fuel mechanism is always enabled for security via `Config::consume_fuel(true)` in
//! the wacc VM builder.
//!
//! ## Security Considerations
//! - StoreLimits protect against memory exhaustion attacks
//! - Fuel limits protect against infinite loops and excessive computation
//! - Combined, these limits ensure script execution cannot DoS the verification process
//! - Timeout limits are NOT directly configurable in StoreLimitsBuilder (as they're handled
//!   by fuel consumption)
//! - For more details on security configuration, see `wacc::SecurityLimits`
//!
use crate::{
    engine::{DeclarationBook, EvidenceEngine},
    entry::{self, carried_script_violation, required_script_kind},
    error::LogError,
    pairs::OneTimePairs,
    proposal::{gate, EvidenceTargets, ProposalInputs},
    Entry, Error, Kvp, Script, Stk, Version,
};
use core::fmt;
use multi_base::Base;
use multi_cid::Cid;
use multi_codec::Codec;
use multi_proof::Declaration;
use multi_trait::{EncodeInto, EncodeIntoBuffer, Null, TryDecodeFrom};
use multi_util::{BaseEncoded, CodecInfo, EncodingInfo, Varuint};
use multi_vlad::Vlad;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use wacc::ports::{EvidenceOutcome, UpdatePosition};
use wacc::ScriptKind;
use wacc::{
    ports::EvidenceCheck, prelude::StoreLimitsBuilder, types::ContextPath, vm, SecurityLimits,
};
use wasmtime::AsContextMut;

/// the multicodec provenance log codec
pub const SIGIL: Codec = Codec::ProvenanceLog;

/// the current version of provenance entries this supports
pub const LOG_VERSION: u64 = 2;

/// a base encoded provenance log
pub type EncodedLog = BaseEncoded<Log>;

/// the log entries type
pub type Entries = BTreeMap<Cid, Entry>;

/// A cryptographically verifiable provenance log
///
/// A `Log` is a tamper-evident, append-only data structure composed of linked [`Entry`] objects.
/// Each entry represents a state transition that must be cryptographically authorized by the
/// previous entry's lock scripts.
///
/// # Structure
///
/// - **VLAD**: Verifiable Log Address - a stable identifier for the log
/// - **Entries**: Content-addressed entry objects stored in a `BTreeMap<Cid, Entry>`
/// - **Head/Foot**: CIDs of the most recent and first entries
/// - **First Lock**: The initial lock script that authorizes the first entry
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
/// 1. For each entry, confirm the entry against its alleged Cid
/// 2. For each entry, execute its unlock script
/// 3. Execute applicable lock scripts from the previous entry
/// 4. If all scripts succeed, apply the entry's operations to the virtual key-value store
/// 5. Continue with the next entry
///
/// ```rust,no_run
/// # use provenance_log::Log;
/// # let log = Log::default();
/// for result in log.verify() {
///     match result {
///         Ok((check_count, entry, kvp)) => {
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
/// Use [`Builder`] to construct logs:
///
/// ```rust,no_run
/// use provenance_log::{Log, log, Entry, Script};
/// use multi_vlad::Vlad;
///
/// # let vlad = Vlad::default();
/// # let first_lock = Script::default();
/// # let entry = Entry::default();
/// let log = log::Builder::new()
///     .with_vlad(&vlad)
///     .with_first_lock(&first_lock)
///     .append_entry(&entry)
///     .try_build()
///     .unwrap();
/// ```
///
/// # Common Operations
///
/// ```rust,no_run
/// # use provenance_log::Log;
/// # let mut log = Log::default();
/// # let entry = provenance_log::Entry::default();
/// // Iterate over entries in chronological order
/// for entry in log.iter() {
///     println!("Entry #{}: {:?}", entry.seqno(), entry.cid());
/// }
///
/// // Append a new entry with verification
/// log.try_append(&entry).unwrap();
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
    /// The lock script for the first entry
    pub first_lock: Script,
    /// The first entry in the log
    pub foot: Cid,
    /// The latest entry in the log
    pub head: Cid,
    /// Entry objects are stored in a hashmap indexed by their Cid
    pub entries: Entries,
    /// The declaration book that files the lock scripts' declarations the
    /// runs resolve; the acceptance gate resolves each root lock script
    /// against the root declaration pattern here
    pub declares: DeclarationBook,
    /// The committed one-time-key consumption record of the log, in the
    /// canonical guard export form; the acceptance gate seeds its reuse
    /// checks with this record, and the consumption an admitted proposal's
    /// verified containers produced merges into it
    pub consumed_one_time: Vec<u8>,
}

impl PartialEq for Log {
    /// Equality compares the log's encoded content alone: the declaration
    /// book and the one-time-state record are site metadata, and carrying
    /// them in the comparison would break content equality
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
        // add in the lock script for the first entry
        self.first_lock.encode_into_buffer(v);
        // add in the foot cid
        self.foot.encode_into_buffer(v);
        // add in the head cid
        self.head.encode_into_buffer(v);
        // add in the entry count
        Varuint(self.entries.len()).encode_into_buffer(v);
        // add in the entries
        self.entries.iter().for_each(|(cid, entry)| {
            cid.encode_into_buffer(v);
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
        // decode the vlad
        let (vlad, ptr) = Vlad::try_decode_from(ptr)?;
        // decode the lock script for the first entry
        let (first_lock, ptr) = Script::try_decode_from(ptr)?;
        // decode the foot cid
        let (foot, ptr) = Cid::try_decode_from(ptr)?;
        // decode the head cid if there is one
        let (head, ptr) = Cid::try_decode_from(ptr)?;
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
                let (cid, ptr) = Cid::try_decode_from(p)?;
                let (entry, ptr) = Entry::try_decode_from(ptr)?;
                if entries.insert(cid.clone(), entry).is_some() {
                    return Err(LogError::DuplicateEntry(cid).into());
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
                declares: DeclarationBook::default(),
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

/// A built script ready to execute, on either execution model.
///
/// Verification dispatches on the script kind detected in the payload bytes:
/// a core module runs through [`vm::Instance`] and a WASM component through
/// [`vm::ComponentInstance`]. Both hold the same [`vm::Context`] store, so
/// stack reads work identically through [`Self::store`].
enum ScriptVm {
    Module(vm::Instance),
    Component(vm::ComponentInstance),
}

impl ScriptVm {
    /// Builds the script payload on the execution model that its detected
    /// kind demands. Undetectable payloads (empty payloads, `Script::Cid`
    /// references) fall back to the kind the owning entry's version demands,
    /// which preserves their compile-time failure behavior.
    fn build(
        bytes: &[u8],
        entry_version: Version,
        context: vm::Context,
    ) -> Result<Self, wacc::Error> {
        let component_path = match ScriptKind::detect(bytes) {
            Some(ScriptKind::Component) => true,
            Some(ScriptKind::Module) => false,
            None => required_script_kind(entry_version) == ScriptKind::Component,
        };
        let builder = vm::Builder::new().with_context(context);
        if component_path {
            Ok(Self::Component(
                builder.with_component_bytes(bytes).try_build_component()?,
            ))
        } else {
            Ok(Self::Module(builder.with_bytes(bytes).try_build()?))
        }
    }

    /// Runs the script's export entry point; non-zero results mean success.
    fn run(&mut self, fname: &str) -> Result<bool, wacc::Error> {
        match self {
            Self::Module(instance) => instance.run(fname),
            Self::Component(component) => component.run(fname),
        }
    }

    /// Mutable context over the script's virtual machine store, the same
    /// borrow the module path takes to read the stacks
    fn store_context_mut(&mut self) -> wasmtime::StoreContextMut<'_, vm::Context> {
        match self {
            Self::Module(instance) => instance.store.as_context_mut(),
            Self::Component(component) => component.store.as_context_mut(),
        }
    }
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

/// the evidence check of one lock script run: the engine's checks plus the
/// consumption record the run's engine holds
///
/// The wrapper keeps the run's [`EvidenceEngine`] and shares a sink with
/// the iterator. The engine exports its guard record into the sink on
/// every backed verdict, so the sink holds the canonical record of every
/// one-time state position the run's verified evidence consumed when the
/// run ends. A run whose checks consume nothing keeps the empty record the
/// wrapper exports when the run starts.
struct ReportedEvidenceCheck {
    /// the engine the lock run checks its declared evidence through
    engine: EvidenceEngine,
    /// the shared sink the run's guard exports land in
    sink: Arc<Mutex<Vec<u8>>>,
}

impl ReportedEvidenceCheck {
    /// the check of a lock script run over its engine and sink
    fn new(engine: EvidenceEngine, sink: Arc<Mutex<Vec<u8>>>) -> Self {
        // the sink starts with the empty guard record the engine holds,
        // so a run whose checks never verify still exports a record the
        // pair surface parses
        let initial = engine.export_guard();
        *sink.lock().unwrap_or_else(PoisonError::into_inner) = initial;
        Self { engine, sink }
    }
}

impl EvidenceCheck for ReportedEvidenceCheck {
    fn check_evidence(&mut self, evidence: &[u8], position: &UpdatePosition) -> EvidenceOutcome {
        let outcome = self.engine.check_evidence(evidence, position);
        if outcome == EvidenceOutcome::Valid {
            // a backed verdict is the consumption the engine's guard
            // keeps: the export overwrites the sink, so the sink holds
            // the full record the run has consumed so far
            let mut sink = self.sink.lock().unwrap_or_else(PoisonError::into_inner);
            *sink = self.engine.export_guard();
        }
        outcome
    }
}

struct VerifyIter<'a> {
    /// each entry paired with its alleged Cid (the map key it is stored
    /// under). `next` confirms every entry against its alleged Cid before
    /// the chain checks run.
    entries: Vec<(Cid, &'a Entry)>,
    seqno: usize,
    prev_seqno: usize,
    /// CID of the previously-validated entry (null for the genesis check).
    /// The current entry's prev link must match this exactly — a null prev
    /// link mid-chain is a splice and must fail verification.
    prev_cid: Cid,
    kvp: Kvp<'a>,
    lock_scripts: Vec<Script>,
    error: Option<Error>,
    /// Enforces XMSS leaf-index monotonicity across this verification pass;
    /// installed for the lifetime of the iterator (thread-local, RAII).
    xmss_enforcement: vm::XmssEnforcement,
    /// The log identifier of the verified log, which composes into every
    /// entry's position record
    vlad: &'a Vlad,
    /// The genesis entry CID of the verified log, which composes into every
    /// entry's position record
    genesis_cid: &'a Cid,
    /// The declaration book the lock runs resolve their declared evidence
    /// slots from
    declares: &'a DeclarationBook,
}

impl<'a> Iterator for VerifyIter<'a> {
    type Item = Result<(usize, Entry, Kvp<'a>), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        //println!("iter::next({})", self.seqno);
        // the per-entry one-time-state record resets: the report of this
        // entry's dominant run must not carry the consumed positions of
        // any earlier entry
        self.kvp.reset_one_time();
        let (alleged_cid, entry) = self.entries.get(self.seqno)?;
        let entry = *entry;

        // confirm the entry against its alleged Cid, the map key it is stored
        // under. Entry::cid() recomputes the CID from the serialized entry
        // content, so a mismatch means the stored key is not the content
        // address of the entry. The decode paths stay permissive and insert
        // keys unchecked, so verification is the enforcement gate for this
        // invariant.
        if entry.cid() != *alleged_cid {
            self.seqno = self.entries.len();
            self.error = Some(LogError::EntryCidMismatch.into());
            return Some(Err(self
                .error
                .take()
                .expect("error should be Some as it was just set above")));
        }

        // the first entry processed MUST be a true
        // genesis — sequence number 0 with a null prev link. The iterator
        // walks entries sorted by seqno and seeds `first_lock`; without this
        // guard, a log whose real genesis was stripped (truncation/splice)
        // would verify against `first_lock` as if a later surviving entry
        // were the genesis. A valid genesis always satisfies this, so honest
        // logs are unaffected.
        if self.seqno == 0 && (entry.seqno.as_u64() != 0 || !entry.prev().is_null()) {
            self.seqno = self.entries.len();
            self.error = Some(
                LogError::VerifyFailed {
                    msg: "first entry is not a valid genesis (seqno != 0 or prev not null)"
                        .to_string(),
                    seqno: Some(entry.seqno.as_u64()),
                    entry_cid: Some(entry.cid()),
                }
                .into(),
            );
            return Some(Err(self
                .error
                .take()
                .expect("error should be Some as it was just set above")));
        }

        // this is the check count if successful
        let mut count = 0;

        // set up the stacks
        let pstack = Stk::default();
        let rstack = Stk::default();

        // check the seqno meet the criteria
        if self.seqno > 0 && self.seqno != self.prev_seqno + 1 {
            // set our index out of range
            self.seqno = self.entries.len();
            // set the error state
            self.error = Some(LogError::InvalidSeqno.into());
            if let Some(error) = self.error.take() {
                return Some(Err(error));
            }
            return None;
        }

        // HIGH-1: Validate prev link points to actual previous entry's CID.
        // `prev_cid` is seeded null: at seqno 0 the genesis guard already
        // required a null prev (matching the seed), and at seqno > 0 a null
        // prev link mid-chain is a splice that must fail verification.
        if entry.prev() != self.prev_cid {
            self.seqno = self.entries.len();
            self.error = Some(
                LogError::VerifyFailed {
                    msg: format!(
                        "Entry prev link does not match previous entry CID (seqno {})",
                        entry.seqno
                    ),
                    seqno: Some(entry.seqno.as_u64()),
                    entry_cid: Some(entry.cid()),
                }
                .into(),
            );
            return Some(Err(self
                .error
                .take()
                .expect("error should be Some as it was just set above")));
        }

        // CRIT-2: Validate Lipmaa link if this entry should have one
        if entry.seqno.is_lipmaa() {
            let expected_lipmaa_seqno = entry.seqno.lipmaa();

            // Find the entry at the expected Lipmaa target sequence number
            let lipmaa_target_entry = self
                .entries
                .iter()
                .find(|(_, e)| e.seqno == expected_lipmaa_seqno);

            if let Some((_, target_entry)) = lipmaa_target_entry {
                // Verify the Lipmaa link points to the correct entry's CID
                if entry.lipmaa != target_entry.cid() {
                    self.seqno = self.entries.len();
                    self.error = Some(
                        LogError::InvalidLipmaaLink {
                            seqno: entry.seqno.as_u64(),
                            expected_target: expected_lipmaa_seqno.as_u64(),
                            actual_cid: None,
                        }
                        .into(),
                    );
                    return Some(Err(self
                        .error
                        .take()
                        .expect("error should be Some as it was just set above")));
                }
            } else {
                // Lipmaa target entry doesn't exist in log
                self.seqno = self.entries.len();
                self.error = Some(
                    LogError::VerifyFailed {
                        msg: format!(
                            "Lipmaa target entry at seqno {} not found in log",
                            expected_lipmaa_seqno
                        ),
                        seqno: Some(entry.seqno.as_u64()),
                        entry_cid: Some(entry.cid()),
                    }
                    .into(),
                );
                return Some(Err(self
                    .error
                    .take()
                    .expect("error should be Some as it was just set above")));
            }
        }

        // an entry, the log's first lock at seqno 0, and the entry's own
        // version must agree on the script kind: version 2 entries carry
        // WASM components and version 1 entries carry core modules.
        // Mismatches reject loudly; undetectable payloads pass and fail
        // later at compile time.
        let incoming = self.lock_scripts.iter().filter(|_| self.seqno == 0);
        let mut scripts = std::iter::once(&entry.unlock)
            .chain(entry.locks.iter())
            .chain(incoming);
        if let Some((expected, found)) =
            scripts.find_map(|script| carried_script_violation(entry.version, script))
        {
            self.seqno = self.entries.len();
            self.error = Some(
                LogError::ScriptKindMismatch {
                    seqno: entry.seqno.as_u64(),
                    expected,
                    found,
                }
                .into(),
            );
            return Some(Err(self
                .error
                .take()
                .expect("error should be Some as it was just set above")));
        }

        // the pending entry's target records compose once per entry: the
        // lock runs hold evidence engines over the canonical record and its
        // per-path targets, and a record set that does not compose leaves
        // those runs without an engine
        let targets = EvidenceTargets::compose(entry, self.vlad, self.genesis_cid).ok();

        // 'unlock:
        // Extract pstack values after unlock to use in lock scripts
        log::warn!(
            "VerifyIter seqno={} proof_count={} proof_keys={:?}",
            self.seqno,
            entry.proofs.len(),
            entry.proofs.keys().collect::<Vec<_>>()
        );
        let (mut result, pstack_values) = {
            // run the unlock script using the entry as the kvp to get the
            // stack in the vm::Context set up.
            let unlock_ctx = vm::Context {
                current: Box::new(entry.clone()), // limit the available data to just the entry
                proposed: Box::new(entry.clone()), // limit the available data to just the entry
                pstack: Box::new(pstack),
                rstack: Box::new(rstack),
                check_count: 0.into(),
                max_checks: SecurityLimits::PRODUCTION.max_checks,
                evidence_check: None,
                write_idx: 0,
                context: ContextPath::new(entry.context().to_string()),
                log: Vec::default(),
                limiter: StoreLimitsBuilder::new()
                    .memory_size(1 << 16)
                    .instances(8)
                    .memories(1)
                    .build(),
            };

            let mut instance =
                match ScriptVm::build(entry.unlock.as_ref(), entry.version, unlock_ctx) {
                    Ok(instance) => instance,
                    Err(e) => {
                        // set our index out of range
                        self.seqno = self.entries.len();
                        self.error = Some(LogError::Wacc(e).into());
                        return Some(Err(self
                            .error
                            .take()
                            .expect("error should be Some as it was just set above")));
                    }
                };
            //print!("running unlock script from seqno: {}...", self.seqno);

            // run the unlock script — check both the return value and any runtime error
            let unlock_ok = match instance.run("for_great_justice") {
                Ok(b) => b,
                Err(e) => {
                    // set our index out of range
                    self.seqno = self.entries.len();
                    self.error = Some(LogError::Wacc(e).into());
                    return Some(Err(self
                        .error
                        .take()
                        .expect("error should be Some as it was just set above")));
                }
            };

            // Extract pstack values from the store after unlock script runs
            let values = {
                let mut ctx = instance.store_context_mut();
                let context = ctx.data_mut();
                let mut values = Vec::new();
                for i in 0..context.pstack.len() {
                    if let Some(val) = context.pstack.peek(context.pstack.len() - 1 - i) {
                        values.push(val);
                    }
                }
                values
            };

            (unlock_ok, values)
        };

        /*
        println!("values:");
        println!("{:?}", pstack.clone());
        println!("return:");
        println!("{:?}", rstack.clone());
        */

        if !result {
            // set our index out of range
            self.seqno = self.entries.len();
            self.error = Some(
                LogError::VerifyFailed {
                    msg: "unlock script failed".to_string(),
                    seqno: Some(entry.seqno.as_u64()),
                    entry_cid: Some(entry.cid()),
                }
                .into(),
            );
            return Some(Err(self
                .error
                .take()
                .expect("error should be Some as it was just set above")));
        }

        /*
        // set the entry to look into for proof and message values
        if let Some(e) = self.kvp.set_entry(entry).err() {
            // set our index out of range
            self.seqno = self.entries.len();
            self.error = Some(LogError::KvpSetEntryFailed {
                msg: e.to_string(),
                entry_cid: Some(entry.cid()),
            }.into());
            return Some(Err(self.error.take().unwrap()));
        }
        */

        // if this is the first entry, then we need to apply the
        // mutation ops
        if self.seqno == 0 {
            //println!("applying kvp ops for seqno 0");
            if let Some(e) = self.kvp.apply_entry_ops(entry).err() {
                // set our index out of range
                self.seqno = self.entries.len();
                self.error = Some(
                    LogError::UpdateKvpFailed {
                        msg: e.to_string(),
                        seqno: Some(entry.seqno.as_u64()),
                        entry_cid: Some(entry.cid()),
                    }
                    .into(),
                );
                return Some(Err(self
                    .error
                    .take()
                    .expect("error should be Some as it was just set above")));
            }
        }

        // 'lock:
        result = false;
        let mut lock_fail_reason: Option<String> = None;

        // build the set of lock scripts to run in order from root to longest branch to leaf
        let locks = match entry.sort_locks(&self.lock_scripts) {
            Ok(l) => l,
            Err(e) => {
                // set our index out of range
                self.seqno = self.entries.len();
                self.error = Some(e);
                return Some(Err(self
                    .error
                    .take()
                    .expect("error should be Some as it was just set above")));
            }
        };

        // run each of the lock scripts
        // the one-time-state consumption the dominant lock script run
        // reports: each run exports the record of its own engine into its
        // own sink, and only the winning run's export merges into the
        // entry's report
        let mut one_time_report = OneTimePairs::new();
        for lock in locks {
            // the consumption sink of this lock run: the engine exports
            // its guard record into the sink on every backed verdict, and
            // a fresh sink per run keeps a failed run's consumption out
            // of the entry's report
            let consumption_sink = Arc::new(Mutex::new(Vec::new()));
            let lock_result = {
                // the evidence engine of the lock run: the engine composes
                // its own copy of the pending-entry canonical record and
                // installs the per-path target records the sweep routes
                // against, and it carries the declaration the book files
                // for the lock script's bytes; an unfiled script runs
                // against the empty declaration, and a record set that does
                // not compose fails closed without an engine
                let evidence_check = targets.clone().map(|targets| -> Box<dyn EvidenceCheck> {
                    let declaration = self
                        .declares
                        .get(&Vec::from(lock.clone()))
                        .cloned()
                        .unwrap_or_else(Declaration::new);
                    let engine = {
                        let engine_targets = targets.engine_targets();
                        EvidenceEngine::new(targets.canonical, declaration)
                            .with_targets(engine_targets)
                    };
                    Box::new(ReportedEvidenceCheck::new(
                        engine,
                        Arc::clone(&consumption_sink),
                    ))
                });
                // Create context with owned data
                let lock_ctx = vm::Context {
                    current: Box::new(self.kvp.without_entry()),
                    proposed: Box::new(entry.clone()),
                    pstack: Box::new(Stk::from_values(pstack_values.clone())),
                    rstack: Box::new(Stk::default()),
                    check_count: 0.into(),
                    max_checks: SecurityLimits::PRODUCTION.max_checks,
                    evidence_check,
                    write_idx: 0,
                    context: ContextPath::new(entry.context().to_string()), // set the branch path for branch()
                    log: Vec::default(),
                    limiter: StoreLimitsBuilder::new()
                        .memory_size(1 << 16)
                        .instances(8)
                        .memories(1)
                        .build(),
                };

                let mut instance = match ScriptVm::build(lock.as_ref(), entry.version, lock_ctx) {
                    Ok(instance) => instance,
                    Err(e) => {
                        // set our index out of range
                        self.seqno = self.entries.len();
                        self.error = Some(LogError::Wacc(e).into());
                        return Some(Err(self
                            .error
                            .take()
                            .expect("error should be Some as it was just set above")));
                    }
                };
                //print!("running lock script from seqno: {}...", self.seqno);

                // run the unlock script
                if let Some(e) = instance.run("move_every_zig").err() {
                    // set our index out of range
                    self.seqno = self.entries.len();
                    self.error = Some(LogError::Wacc(e).into());
                    return Some(Err(self
                        .error
                        .take()
                        .expect("error should be Some as it was just set above")));
                }

                //println!("SUCCEEDED!");

                // Extract the result from the instance's store
                let mut ctx = instance.store_context_mut();
                let context = ctx.data_mut();
                context.rstack.top()
            };

            // break out of this loop as soon as a lock script succeeds
            if let Some(v) = lock_result {
                match v {
                    vm::Value::Success(c) => {
                        count = c;
                        result = true;
                        // the dominant run's consumption report: the sink
                        // of a run whose evidence port is unwired stays a
                        // bare empty sink, which reports no consumption;
                        // the sink the wrapper exports always holds the
                        // canonical record the engine keeps, and a record
                        // that fails to parse fails the entry closed
                        let exported = consumption_sink
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        if !exported.is_empty() {
                            match OneTimePairs::parse(&exported) {
                                Ok(pairs) => one_time_report = pairs,
                                Err(error) => {
                                    // set our index out of range
                                    self.seqno = self.entries.len();
                                    self.error = Some(
                                        LogError::VerifyFailed {
                                            msg: format!(
                                                "the dominant lock run's one-time-state record \
                                                 does not parse: {error}"
                                            ),
                                            seqno: Some(entry.seqno.as_u64()),
                                            entry_cid: Some(entry.cid()),
                                        }
                                        .into(),
                                    );
                                    return Some(Err(self
                                        .error
                                        .take()
                                        .expect("error should be Some as it was just set above")));
                                }
                            }
                        }
                        break;
                    }
                    vm::Value::Failure(ref reason) => {
                        lock_fail_reason = Some(reason.clone());
                        result = false;
                    }
                    _ => result = false,
                }
            }
        }

        if result {
            // the dominant run's consumption merges into the entry's
            // per-entry record: the pair data of the reported surface
            self.kvp.merge_one_time(&one_time_report);
            // if the entry verifies, apply it's mutataions to the kvp
            // the 0th entry has already been applied at this point so no
            // need to do it here
            if self.seqno > 0 {
                if let Some(e) = self.kvp.apply_entry_ops(entry).err() {
                    // set our index out of range
                    self.seqno = self.entries.len();
                    self.error = Some(
                        LogError::UpdateKvpFailed {
                            msg: e.to_string(),
                            seqno: Some(entry.seqno.as_u64()),
                            entry_cid: Some(entry.cid()),
                        }
                        .into(),
                    );
                    return Some(Err(self
                        .error
                        .take()
                        .expect("error should be Some as it was just set above")));
                }
            }
            // the entry validated: commit any XMSS leaf indices it consumed so
            // later entries must use strictly greater indices for the same key
            self.xmss_enforcement.commit_entry();
            // update the lock script to validate the next entry
            self.lock_scripts.clone_from(&entry.locks);
            // update the seqno and the expected prev link for the next entry
            self.prev_seqno = self.seqno;
            self.prev_cid = entry.cid();
            self.seqno += 1;
        } else {
            // set our index out of range
            self.seqno = self.entries.len();
            self.error = Some(
                LogError::VerifyFailed {
                    msg: lock_fail_reason.map_or_else(
                        || "lock script failed".to_string(),
                        |r| format!("lock script failed: {r}"),
                    ),
                    seqno: Some(entry.seqno.as_u64()),
                    entry_cid: Some(entry.cid()),
                }
                .into(),
            );
            return Some(Err(self
                .error
                .take()
                .expect("error should be Some as it was just set above")));
        }

        // return the check count, validated entry, and kvp state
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
    pub fn verify(&self) -> impl Iterator<Item = Result<(usize, Entry, Kvp<'_>), Error>> {
        // get a list of the entries with their alleged Cids, sort by seqno
        let mut entries: Vec<(Cid, &Entry)> = self
            .entries
            .iter()
            .map(|(cid, entry)| (cid.clone(), entry))
            .collect();
        entries.sort_by(|a, b| a.1.cmp(b.1));
        VerifyIter {
            entries,
            seqno: 0,
            prev_seqno: 0,
            prev_cid: Cid::null(),
            kvp: Kvp::default(),
            lock_scripts: vec![self.first_lock.clone()],
            error: None,
            xmss_enforcement: vm::XmssEnforcement::install(),
            vlad: &self.vlad,
            genesis_cid: &self.foot,
            declares: &self.declares,
        }
    }

    /// Try to add an entry to the p.log
    ///
    /// Before the appended entry joins the replay, the structural
    /// acceptance gate runs over every current-version entry: a legacy
    /// entry carries no structural proposal and rides the append path
    /// without the gate. The governing lock scripts are the last entry's,
    /// or the first lock while the log has no entries. A log whose last
    /// entry is a legacy entry accepts the two genesis classes only — the
    /// log-foot genesis under the VLAD first lock, and the fork-child
    /// genesis under the parent governing script at the fork point — both
    /// sequence-number-zero entries that keep the evidence duties and
    /// install the multiproof-era scripts with the root pattern; every
    /// proposal past that position rejects, and a fork under a new VLAD is
    /// the only escape from the legacy script set. The one-time-state
    /// record the gate reports commits only after the replay succeeds.
    pub fn try_append(&mut self, entry: &Entry) -> Result<(), Error> {
        // the gate runs over a pending current-version entry and reports
        // the merged one-time-state record of its verified containers
        let outcome = if entry.version == Version::CURRENT {
            let governing = match self.entries.values().max() {
                Some(head) => head.locks.clone(),
                None => vec![self.first_lock.clone()],
            };
            let log_is_legacy = self
                .entries
                .values()
                .max()
                .is_some_and(|head| head.version == Version::LEGACY);
            Some(gate(
                entry,
                &ProposalInputs {
                    governing_locks: &governing,
                    log_is_legacy,
                    consumed: &self.consumed_one_time,
                    book: &self.declares,
                    genesis_cid: &self.foot,
                },
            )?)
        } else {
            None
        };
        let cid = entry.cid();
        let mut plog = self.clone();
        plog.entries.insert(cid.clone(), entry.clone());
        let vi = plog.verify();
        for ret in vi {
            if let Some(e) = ret.err() {
                return Err(LogError::VerifyFailed {
                    msg: e.to_string(),
                    seqno: None,
                    entry_cid: Some(cid.clone()),
                }
                .into());
            }
        }
        self.entries.insert(cid.clone(), entry.clone());
        self.head = cid;
        // the admitted proposal's consumption commits with the entry: a
        // failed replay leaves the site's record untouched
        if let Some(outcome) = outcome {
            self.consumed_one_time = outcome.consumed_one_time;
        }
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
#[derive(Clone, Default)]
pub struct Builder {
    version: Version,
    vlad: Option<Vlad>,
    first_lock: Option<Script>,
    foot: Option<Cid>,
    head: Option<Cid>,
    entries: Entries,
    declares: DeclarationBook,
}

impl Builder {
    /// build new with version
    pub fn new() -> Self {
        Self {
            version: Version::CURRENT,
            ..Default::default()
        }
    }

    /// Set the Vlad
    pub fn with_vlad(mut self, vlad: &Vlad) -> Self {
        self.vlad = Some(vlad.clone());
        self
    }

    /// Set the lock script for the first Entry
    pub fn with_first_lock(mut self, script: &Script) -> Self {
        self.first_lock = Some(script.clone());
        self
    }

    /// Set the foot Cid
    pub fn with_foot(mut self, cid: &Cid) -> Self {
        self.foot = Some(cid.clone());
        self
    }

    /// Set the head Cid
    pub fn with_head(mut self, cid: &Cid) -> Self {
        self.head = Some(cid.clone());
        self
    }

    /// Set the passed in entries to the existin entries
    pub fn with_entries(mut self, entries: &Entries) -> Self {
        self.entries.append(&mut entries.clone());
        self
    }

    /// File the lock scripts' declarations the runs resolve
    pub fn with_declarations(mut self, declares: &DeclarationBook) -> Self {
        self.declares = declares.clone();
        self
    }

    /// Add an entry at the head of the log and adjust the head and possibly
    /// the foot if this is the only entry
    pub fn append_entry(mut self, entry: &Entry) -> Self {
        let cid = entry.cid();
        self.head = Some(cid.clone());
        // update the foot if this is the first entry
        if self.entries.is_empty() {
            self.foot = Some(cid.clone());
        }
        self.entries.insert(cid.clone(), entry.clone());
        self
    }

    /// Try to build the Log
    pub fn try_build(&self) -> Result<Log, Error> {
        let vlad = self.vlad.clone().ok_or(LogError::MissingVlad)?;
        let first_lock = self
            .first_lock
            .clone()
            .ok_or(LogError::MissingFirstEntryLockScript)?;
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
                    if c != entry.cid() {
                        return Err(LogError::EntryCidMismatch.into());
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
        // the log version derives from the entry versions: the maximum of the
        // carried entries, falling back to the builder's version when there
        // are no entries
        let version = entries
            .values()
            .map(|entry| entry.version.as_u64())
            .max()
            .map_or(self.version, Version::new);
        Ok(Log {
            version,
            vlad,
            first_lock,
            foot,
            head,
            entries,
            declares: self.declares.clone(),
            consumed_one_time: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, Op, SeqNo, Value};
    use multi_hash::mh;
    use multi_key::{EncodedMultikey, Multikey, ViewBuilder};
    use multi_vlad::vlad;
    use std::path::PathBuf;

    fn load_script(path: &Key, file_name: &str) -> Script {
        // CARGO_MANIFEST_DIR points to crates/provenance-log
        // Need to go up to workspace root, then into examples/provenance-log/wast
        let mut pb = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        pb.push("examples/provenance-log/wast");
        pb.push(file_name);
        crate::script::Builder::from_code_file(&pb)
            .with_path(path)
            .try_build()
            .unwrap()
    }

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

    #[test]
    fn test_default() {
        let log = Log::default();
        assert_eq!(Vlad::default(), log.vlad);
        assert_eq!(log.iter().next(), None);
    }

    #[test]
    fn test_builder() {
        // the ephemeral key is a merkle-tree Lamport key (the recommended
        // default) at depth 1: leaf 0 signs the vlad, leaf 1 signs the first
        // entry, exhausting the tree
        let ephemeral = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rand_010::rng(),
        )
        .unwrap()
        .try_build()
        .unwrap();
        let key = EncodedMultikey::try_from(
            "fba2480260874657374206b6579010120d784f92e18bdba433b8b0f6cbf140bc9629ff607a59997357b40d22c3883a3b8"
        )
        .unwrap();

        // build a vlad with the stateful ephemeral key, capturing the advanced
        // key state (leaf 0 consumed)
        let (vlad, advanced) = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build_advance()
            .unwrap();

        // the vlad signature is a merkle-Lamport signature at depth 1
        assert_eq!(vlad.multisig().depth(), Some(1));

        // load the entry scripts
        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        // the verifier needs the ephemeral tree-root public key at /vlad/key;
        // the advanced key has the same public half as the original
        let vlad_key_op = get_key_update_op("/vlad/key", &advanced);
        let pubkey_op = get_key_update_op("/keys/primary", &key);

        let entry = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .add_lock(&lock)
            .with_unlock(&unlock)
            .add_op(&vlad_key_op)
            .add_op(&pubkey_op)
            .try_build(|e| {
                // get the serialized version of the entry (with empty proof)
                let ev: Vec<u8> = e.clone().into();
                // sign with the advanced stateful key: leaf 1 is consumed
                let sv = ViewBuilder::new(&advanced).sign().build().unwrap();
                let (ms, advanced2) = sv.sign_advance(&ev, false, None).unwrap();
                // leaf 1 was the last leaf; the tree is now exhausted
                let mv = ViewBuilder::new(&advanced2).merkle_state().build().unwrap();
                assert_eq!(mv.next_index().unwrap(), 2);
                assert_eq!(mv.remaining_signatures().unwrap(), 0);
                // store the signature as proof
                let sig: Vec<u8> = ms.into();
                Ok(BTreeMap::from([("primary".to_string(), sig)]))
            })
            .unwrap();

        // load the first lock script
        let first = load_script(&Key::default(), "first.wast");

        let log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&entry)
            .try_build()
            .unwrap();

        assert_eq!(vlad, log.vlad);
        assert!(!log.foot.is_null());
        assert!(!log.head.is_null());
        assert_eq!(log.foot, log.head);
        assert_eq!(Some(entry), log.iter().next().cloned());
        let verify_iter = log.verify();
        for ret in verify_iter {
            if let Some(e) = ret.err() {
                panic!("verify failed: {e}");
            }
        }
    }

    #[test]
    #[cfg(feature = "slow-tests")]
    fn test_xmss_index_reuse_rejected_in_plog() {
        use multi_key::mk;

        let mut rng = rand_010::rng();
        // ephemeral ed25519 key signs the vlad and the foot entry
        let ephemeral = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        // a single XMSS-SHA2_10_256 key signs the following entries; because the
        // stateless sign view does not advance the stored key, every signature it
        // produces consumes leaf index 0 — i.e. the second one is a reuse.
        let xmss = mk::Builder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        let first = load_script(&Key::default(), "first.wast");

        let vlad_key_op = get_key_update_op("/vlad/key", &ephemeral);
        let xmss_primary_op = get_key_update_op("/keys/primary", &xmss);

        // foot: registers the XMSS public key as /keys/primary, self-signed by
        // the ephemeral key (validated by first.wast)
        let e1 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock)
            .with_unlock(&unlock)
            .add_op(&vlad_key_op)
            .add_op(&xmss_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&ephemeral)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // seqno 1: signed by the XMSS key at leaf index 0 (valid), keeps
        // /keys/primary = XMSS pub so the same key validates the next entry
        let e2 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .with_prev(&e1.cid())
            .add_op(&xmss_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&xmss)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                assert_eq!(ms.sig_index(), Some(0));
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // a log of the foot + one valid XMSS entry must verify cleanly
        let good_log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .append_entry(&e2)
            .try_build()
            .unwrap();
        for ret in good_log.verify() {
            assert!(ret.is_ok(), "valid XMSS log should verify: {:?}", ret.err());
        }

        // seqno 2: signed by the SAME XMSS key, which again consumes leaf index 0
        // — a reuse that simulates restoring the key from an old snapshot
        let e3 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(2))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .with_prev(&e2.cid())
            .add_op(&xmss_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&xmss)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                assert_eq!(ms.sig_index(), Some(0)); // reused index
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        let reuse_log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .append_entry(&e2)
            .append_entry(&e3)
            .try_build()
            .unwrap();

        // verification must fail on the reusing entry
        let results: Vec<_> = reuse_log.verify().collect();
        let err = results
            .iter()
            .find_map(|r| r.as_ref().err())
            .expect("XMSS index reuse must be rejected by plog verification");
        let msg = err.to_string();
        assert!(
            msg.contains("reused") || msg.contains("rolled back"),
            "expected an XMSS index-reuse error, got: {msg}"
        );
    }

    #[test]
    fn test_lamport_one_time_reuse_rejected_in_plog() {
        use multi_key::mk;

        let mut rng = rand_010::rng();
        let ephemeral = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        // a single Lamport key signs two entries; the second use must be rejected
        let lamport = mk::Builder::new_from_random_bytes(Codec::LamportSha3256Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        let first = load_script(&Key::default(), "first.wast");

        let vlad_key_op = get_key_update_op("/vlad/key", &ephemeral);
        let lamport_primary_op = get_key_update_op("/keys/primary", &lamport);

        // foot: registers the Lamport public key as /keys/primary
        let e1 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock)
            .with_unlock(&unlock)
            .add_op(&vlad_key_op)
            .add_op(&lamport_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&ephemeral)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // seqno 1: first (valid) use of the Lamport key, keeps /keys/primary
        let e2 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .with_prev(&e1.cid())
            .add_op(&lamport_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&lamport)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // foot + one valid Lamport entry must verify cleanly
        let good_log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .append_entry(&e2)
            .try_build()
            .unwrap();
        for ret in good_log.verify() {
            assert!(
                ret.is_ok(),
                "valid Lamport log should verify: {:?}",
                ret.err()
            );
        }

        // seqno 2: SECOND use of the same Lamport key — a one-time-key reuse
        let e3 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(2))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .with_prev(&e2.cid())
            .add_op(&lamport_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&lamport)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        let reuse_log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .append_entry(&e2)
            .append_entry(&e3)
            .try_build()
            .unwrap();

        let results: Vec<_> = reuse_log.verify().collect();
        let err = results
            .iter()
            .find_map(|r| r.as_ref().err())
            .expect("Lamport one-time-key reuse must be rejected by plog verification");
        assert!(
            err.to_string().contains("reused"),
            "expected a Lamport reuse error, got: {err}"
        );
    }

    #[test]
    fn test_merkle_leaf_reuse_rejected_in_plog() {
        use multi_key::mk;

        let mut rng = rand_010::rng();
        // a stateless ephemeral key signs the vlad and the foot entry
        let ephemeral = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        // a depth-1 merkle key holds exactly two one-time leaves; the primary
        // key published at /keys/primary signs entries with it
        let merkle = mk::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rng,
        )
        .unwrap()
        .try_build()
        .unwrap();

        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        let first = load_script(&Key::default(), "first.wast");

        let vlad_key_op = get_key_update_op("/vlad/key", &ephemeral);
        let merkle_primary_op = get_key_update_op("/keys/primary", &merkle);

        // foot: registers the merkle public key as /keys/primary
        let e1 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock)
            .with_unlock(&unlock)
            .add_op(&vlad_key_op)
            .add_op(&merkle_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&ephemeral)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // seqno 1: leaf 0 signs the entry
        let e2 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .with_prev(&e1.cid())
            .add_op(&merkle_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let (ms, advanced) = ViewBuilder::new(&merkle)
                    .sign()
                    .build()
                    .unwrap()
                    .sign_advance(&ev, false, None)
                    .unwrap();
                // leaf 0 consumed; the advanced state would be persisted here.
                // A real signer would advance; this test intentionally keeps
                // using the stale original state below to attempt reuse.
                let mv = ViewBuilder::new(&advanced).merkle_state().build().unwrap();
                assert_eq!(mv.next_index().unwrap(), 1);
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // foot + one valid merkle entry must verify cleanly
        let good_log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .append_entry(&e2)
            .try_build()
            .unwrap();
        for ret in good_log.verify() {
            assert!(
                ret.is_ok(),
                "valid merkle log should verify: {:?}",
                ret.err()
            );
        }

        // seqno 2: leaf 0 AGAIN — the tree only holds leaves 0 and 1, and leaf
        // 0 was already consumed by the previous entry. Signing with stale
        // state (the original key) produces a leaf-0 signature, which wacc
        // must reject as reused/rolled back.
        let e3 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(2))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .with_prev(&e2.cid())
            .add_op(&merkle_primary_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&merkle)
                    .sign()
                    .build()
                    .unwrap()
                    .sign_advance(&ev, false, None)
                    .unwrap()
                    .0;
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        let reuse_log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .append_entry(&e2)
            .append_entry(&e3)
            .try_build()
            .unwrap();

        let results: Vec<_> = reuse_log.verify().collect();
        let err = results
            .iter()
            .find_map(|r| r.as_ref().err())
            .expect("merkle-Lamport leaf reuse must be rejected by plog verification");
        let msg = err.to_string();
        assert!(
            msg.contains("reused") || msg.contains("rolled back"),
            "expected a merkle leaf-reuse error, got: {msg}"
        );
    }

    #[test]
    fn test_entry_iterator() {
        let ephemeral = EncodedMultikey::try_from(
            "fba2480260874657374206b6579010120cbd87095dc5863fcec46a66a1d4040a73cb329f92615e165096bd50541ee71c0"
        )
        .unwrap();
        let key1 = EncodedMultikey::try_from(
            "fba2480260874657374206b6579010120d784f92e18bdba433b8b0f6cbf140bc9629ff607a59997357b40d22c3883a3b8"
        )
        .unwrap();
        let key2 = EncodedMultikey::try_from(
            "fba2480260874657374206b65790101203f4c94407de791e53b4df12ef1d5534d1b19ff2ccfccba4ccc4722b6e5e8ea07"
        )
        .unwrap();
        let key3 = EncodedMultikey::try_from(
            "fba2480260874657374206b6579010120518e3ea918b1168d29ca7e75b0ca84be1ad6edf593a47828894a5f1b94a83bd4"
        )
        .unwrap();

        // create a vlad
        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let vlad_key_op = get_key_update_op("/vlad/key", &ephemeral);
        let pubkey1_op = get_key_update_op("/keys/primary", &key1);
        let pubkey2_op = get_key_update_op("/keys/primary", &key2);
        let pubkey3_op = get_key_update_op("/keys/primary", &key3);
        let preimage1_op = get_hash_update_op("/hash", "for great justice");
        let preimage2_op = get_hash_update_op("/hash", "move every zig");

        // load the entry scripts
        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");

        // create the first, self-signed Entry object
        let e1 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock) // "/" -> lock.wast
            .with_unlock(&unlock)
            .add_op(&vlad_key_op) // "/vlad/key"
            .add_op(&pubkey1_op) // "/keys/primary"
            .add_op(&preimage1_op) // "/preimage"
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let sv = ViewBuilder::new(&ephemeral).sign().build().unwrap();
                let ms = sv.sign(&ev, false, None).unwrap();
                let sig: Vec<u8> = ms.into();
                Ok(BTreeMap::from([("primary".to_string(), sig)]))
            })
            .unwrap();

        //println!("{:?}", e1);
        let e2 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .add_lock(&lock) // "/" -> lock.wast
            .with_unlock(&unlock)
            .with_prev(&e1.cid())
            .add_op(&Op::Delete("/vlad/key".try_into().unwrap())) // "/vlad/key"
            .add_op(&pubkey2_op) // "/keys/primary"
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let sv = ViewBuilder::new(&key1).sign().build().unwrap();
                let ms = sv.sign(&ev, false, None).unwrap();
                let sig: Vec<u8> = ms.into();
                Ok(BTreeMap::from([("primary".to_string(), sig)]))
            })
            .unwrap();

        //println!("{:?}", e2);
        let e3 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(2))
            .add_lock(&lock) // "/" -> lock.wast
            .with_unlock(&unlock)
            .with_prev(&e2.cid())
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let sv = ViewBuilder::new(&key2).sign().build().unwrap();
                let ms = sv.sign(&ev, false, None).unwrap();
                let sig: Vec<u8> = ms.into();
                Ok(BTreeMap::from([("primary".to_string(), sig)]))
            })
            .unwrap();

        //println!("{:?}", e3);
        let e4 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(3))
            .add_lock(&lock) // "/" -> lock.wast
            .with_unlock(&unlock)
            .with_prev(&e3.cid())
            .add_op(&pubkey3_op) // "/keys/primary"
            .add_op(&preimage2_op) // "/preimage"
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let sv = ViewBuilder::new(&key2).sign().build().unwrap();
                let ms = sv.sign(&ev, false, None).unwrap();
                let sig: Vec<u8> = ms.into();
                Ok(BTreeMap::from([("primary".to_string(), sig)]))
            })
            .unwrap();
        //println!("{:?}", e4);

        // load the first lock script
        let first = load_script(&Key::default(), "first.wast");

        let log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1) // foot
            .append_entry(&e2)
            .append_entry(&e3)
            .append_entry(&e4) // head
            .try_build()
            .unwrap();

        assert_eq!(vlad, log.vlad);
        assert_eq!(4, log.entries.len());
        let mut iter = log.iter();
        assert_eq!(Some(&e1), iter.next());
        assert_eq!(Some(&e2), iter.next());
        assert_eq!(Some(&e3), iter.next());
        assert_eq!(Some(&e4), iter.next());
        assert_eq!(None, iter.next());
        let verify_iter = log.verify();
        for ret in verify_iter {
            match ret {
                Ok((c, _, _)) => {
                    println!("check count: {c}");
                }
                Err(e) => {
                    println!("verify failed: {e}");
                    panic!();
                }
            }
        }
    }

    #[test]
    fn test_mid_log_null_prev_link_rejected() {
        let mut rng = rand_010::rng();
        // stateless keys keep the merkle guard out of the picture; the probe
        // targets the prev-link check alone
        let ephemeral = multi_key::mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let primary = multi_key::mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        let first = load_script(&Key::default(), "first.wast");

        let e1 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock)
            .with_unlock(&unlock)
            .add_op(&get_key_update_op("/vlad/key", &ephemeral))
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&ephemeral)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // e2 omits with_prev(): its prev link stays null while seqno is 1 —
        // a spliced chain that VerifyIter must reject
        let e2 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&primary)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        // build the Log directly (fields are public) so Log::try_build's
        // prev-chain walk does not reject it first; this models an
        // attacker-supplied serialized log
        let log = Log {
            version: Version::CURRENT,
            vlad: vlad.clone(),
            first_lock: first,
            foot: e1.cid(),
            head: e2.cid(),
            entries: BTreeMap::from([(e1.cid(), e1.clone()), (e2.cid(), e2.clone())]),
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
        use multi_key::mk;

        let mut rng = rand_010::rng();
        // stateless keys keep the one-time guard out of the picture
        let ephemeral = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let primary = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        let first = load_script(&Key::default(), "first.wast");

        let e1 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock)
            .with_unlock(&unlock)
            .add_op(&get_key_update_op("/vlad/key", &ephemeral))
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&ephemeral)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        let mut log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .try_build()
            .unwrap();

        // a fork-child genesis under the parent governing lock at the fork
        // point: the two-genesis-class rule admits it only with the root
        // pattern duty, and the log's declaration book is unfilled, so the
        // gate rejects the append before the replay runs, naming the root
        // pattern duty
        let e2 = entry::Builder::default()
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_prev(&e1.cid())
            .add_lock(&Script::default())
            .with_unlock(&Script::Cid(
                Key::try_from("/entry/unlock").unwrap(),
                Cid::null(),
            ))
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();
        assert!(matches!(
            log.try_append(&e2),
            Err(Error::Proposal(ProposalError::RootPattern { .. }))
        ));
        // the rejected proposal leaves the log untouched
        assert!(!log.entries.contains_key(&e2.cid()));
        assert_eq!(log.head, e1.cid());
    }

    #[test]
    fn test_try_append_appends_a_legacy_entry_without_the_gate() {
        use multi_key::mk;

        let mut rng = rand_010::rng();
        // stateless keys keep the one-time guard out of the picture
        let ephemeral = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let primary = mk::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();

        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        let first = load_script(&Key::default(), "first.wast");

        let e1 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock)
            .with_unlock(&unlock)
            .add_op(&get_key_update_op("/vlad/key", &ephemeral))
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&ephemeral)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();

        let mut log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&e1)
            .try_build()
            .unwrap();

        // a legacy entry carries no structural proposal: the append skips
        // the gate and the replay admits the entry over an empty
        // declaration book
        let e2 = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::new(1))
            .add_lock(&lock)
            .with_unlock(&unlock)
            .with_prev(&e1.cid())
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&primary)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                Ok(BTreeMap::from([("primary".to_string(), ms.into())]))
            })
            .unwrap();
        log.try_append(&e2).unwrap();
        assert_eq!(log.head, e2.cid());
        assert!(log.entries.contains_key(&e2.cid()));
        // no gate ran, so the one-time-state record the gate owns stays
        // empty
        assert_eq!(log.consumed_one_time, Vec::<u8>::new());
    }

    /// the unlock component of the multiproof-era replay tests
    ///
    /// A typed component that imports the `cryptid:wacc/host@1.0.0` `push`
    /// operation and pushes the entry's primary proof onto the parameter
    /// stack: the same duty the legacy core-module unlock script carries,
    /// through a typed guest import and a component export.
    const COMPONENT_UNLOCK_WAT: &str = r#"(component
  (import "cryptid:wacc/host@1.0.0" (instance $host
    (export "push" (func (param "key" string) (result bool)))
  ))
  (alias export $host "push" (func $host_push))

  ;; canonical ABI backing: the memory the guests and the lowerings share
  (core module $shim
    (memory (export "memory") 1)
  )
  (core instance $shim_inst (instantiate $shim))
  (alias core export $shim_inst "memory" (core memory $mem))

  ;; guest: calls the lowered host import with the data-segment string
  (core module $guest
    (import "env" "memory" (memory 1))
    (import "env" "push" (func $push (param i32 i32) (result i32)))
    (data (i32.const 0) "/proofs/primary")
    (func (export "run") (result i32)
      (call $push (i32.const 0) (i32.const 15))
    )
  )
  (core func $host_push_lowered (canon lower (func $host_push) (memory $mem)))
  (core instance $guest_inst (instantiate $guest
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "push" (func $host_push_lowered))
    ))
  ))
  (alias core export $guest_inst "run" (core func $run))
  (type $exit (func (result s32)))
  (func $entry (type $exit) (canon lift (core func $run)))
  (export "for-great-justice" (func $entry))
)"#;

    /// the lock component of the multiproof-era replay tests
    ///
    /// A typed component that imports the `cryptid:wacc/host@1.0.0`
    /// `check-signature` operation, verifies the pushed primary signature
    /// of the entry against the key the ops published at `/keys/primary`
    /// over the entry's proposed content, and reports the verdict through
    /// the result stack: the same duty the legacy core-module lock script
    /// carries, through a typed guest import and a component export.
    const COMPONENT_LOCK_WAT: &str = r#"(component
  (import "cryptid:wacc/host@1.0.0" (instance $host
    (export "check-signature" (func (param "key" string) (param "msg" string) (result bool)))
  ))
  (alias export $host "check-signature" (func $host_check))

  ;; canonical ABI backing: the memory the guests and the lowerings share
  (core module $shim
    (memory (export "memory") 1)
  )
  (core instance $shim_inst (instantiate $shim))
  (alias core export $shim_inst "memory" (core memory $mem))

  ;; guest: verifies the pushed signature over the two data-segment strings
  (core module $guest
    (import "env" "memory" (memory 1))
    (import "env" "check_signature" (func $check (param i32 i32 i32 i32) (result i32)))
    (data (i32.const 0) "/keys/primary/entry/")
    (func (export "run") (result i32)
      (call $check (i32.const 0) (i32.const 13) (i32.const 13) (i32.const 7))
    )
  )
  (core func $host_check_lowered (canon lower (func $host_check) (memory $mem)))
  (core instance $guest_inst (instantiate $guest
    (with "env" (instance
      (export "memory" (memory $mem))
      (export "check_signature" (func $host_check_lowered))
    ))
  ))
  (alias core export $guest_inst "run" (core func $run))
  (type $exit (func (result s32)))
  (func $entry (type $exit) (canon lift (core func $run)))
  (export "move-every-zig" (func $entry))
)"#;

    /// the fixed ml-dsa-65 secret key of the multiproof-era replay tests
    ///
    /// The seed is a fixed fixture: ml-dsa expands the 32-byte seed
    /// deterministically, so the keypair is the same in every build, and
    /// the codec is post-quantum, so every check admits it. The codec is
    /// reusable, so the key signs repeatedly and consumes no one-time
    /// state.
    fn ml_dsa_65_secret() -> Multikey {
        multi_key::Builder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[0x07u8; 32])
            .try_build()
            .unwrap()
    }

    /// a depth-one merkle-Lamport secret key of the multiproof-era replay
    /// tests
    ///
    /// The key holds two one-time leaves, and the codec is post-quantum,
    /// so every check admits it. A verified container consumes one leaf,
    /// and the consumption merges into the run's one-time-state record.
    fn lamport_merkle_secret() -> Multikey {
        multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rand_010::rng(),
        )
        .unwrap()
        .try_build()
        .unwrap()
    }

    /// the genesis log of the multiproof-era replay tests
    ///
    /// The log carries no entries: its head and foot are the null CID, and
    /// its declaration book files the component lock's declaration with
    /// the root pattern, so the genesis entry's root lock script resolves.
    fn component_genesis_log(lock: &Script, vlad: &Vlad) -> Log {
        let mut book = DeclarationBook::new();
        book.insert(&Vec::from(lock.clone()), Declaration::root_pattern());
        Log {
            version: Version::CURRENT,
            vlad: vlad.clone(),
            first_lock: lock.clone(),
            foot: Cid::null(),
            head: Cid::null(),
            entries: Entries::new(),
            declares: book,
            consumed_one_time: Vec::new(),
        }
    }

    /// the component scripts of the multiproof-era replay tests
    ///
    /// The entry's lock scripts and its unlock script are one root
    /// component lock and one component unlock, so the log's first lock
    /// and the entry carry the same component kind.
    fn component_scripts() -> (Script, Script) {
        (
            Script::Code(Key::default(), COMPONENT_LOCK_WAT.to_string()),
            Script::Code(Key::default(), COMPONENT_UNLOCK_WAT.to_string()),
        )
    }

    #[test]
    fn test_a_multiproof_genesis_appends_and_commits_its_consumption() {
        // the multiproof-era genesis entry carries component scripts, its
        // component lock installs the root pattern, and its verified
        // evidence covers the entry's one affected key path with a stateful
        // authorization container: the append replays clean through the
        // typed host checks, and the consumption record the verified
        // container produced commits with the entry
        let primary = ml_dsa_65_secret();
        let lamport = lamport_merkle_secret();
        let (lock, unlock) = component_scripts();

        let mut rng = rand_010::rng();
        let ephemeral = multi_key::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let entry = entry::Builder::default()
            .with_version(Version::CURRENT)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock.clone())
            .with_unlock(&unlock.clone())
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&primary)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                let position = crate::proposal::fixture_position(e, &Cid::null());
                let authorization = Vec::from(crate::proposal::context_authorization_pop(
                    &lamport,
                    "lamport-merkle-blake3-256-v1",
                    &position,
                    "/keys/primary",
                ));
                let publication = Vec::from(
                    multi_proof::create_key_publication_pop(
                        &primary,
                        "ml-dsa-65-v1",
                        b"/keys/primary",
                        &position,
                    )
                    .unwrap()
                    .proof,
                );
                Ok(BTreeMap::from([
                    ("authorization".to_string(), authorization),
                    ("primary".to_string(), Vec::<u8>::from(ms)),
                    ("publication".to_string(), publication),
                ]))
            })
            .unwrap();

        let mut log = component_genesis_log(&lock, &vlad);
        log.try_append(&entry).unwrap();
        assert_eq!(log.head, entry.cid());
        assert!(log.entries.contains_key(&entry.cid()));
        // the stateful authorization container consumed one lamport leaf,
        // so the committed record departs from the empty consumption record
        assert_ne!(
            log.consumed_one_time,
            multi_proof::SignStateGuard::new().export()
        );
    }

    #[test]
    fn test_a_multiproof_genesis_with_stateless_evidence_commits_no_consumption() {
        // the same genesis shape with every container on a stateless codec:
        // the append replays clean through the typed host checks, and the
        // committed record is the empty consumption record
        let primary = ml_dsa_65_secret();
        let second = multi_key::Builder::new(Codec::MlDsa65Priv)
            .with_key_bytes(&[0x11u8; 32])
            .try_build()
            .unwrap();
        let (lock, unlock) = component_scripts();

        let mut rng = rand_010::rng();
        let ephemeral = multi_key::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let entry = entry::Builder::default()
            .with_version(Version::CURRENT)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock.clone())
            .with_unlock(&unlock.clone())
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&primary)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                let position = crate::proposal::fixture_position(e, &Cid::null());
                let authorization = Vec::from(crate::proposal::context_authorization_pop(
                    &second,
                    "ml-dsa-65-v1",
                    &position,
                    "/keys/primary",
                ));
                let publication = Vec::from(
                    multi_proof::create_key_publication_pop(
                        &primary,
                        "ml-dsa-65-v1",
                        b"/keys/primary",
                        &position,
                    )
                    .unwrap()
                    .proof,
                );
                Ok(BTreeMap::from([
                    ("authorization".to_string(), authorization),
                    ("primary".to_string(), Vec::<u8>::from(ms)),
                    ("publication".to_string(), publication),
                ]))
            })
            .unwrap();

        let mut log = component_genesis_log(&lock, &vlad);
        log.try_append(&entry).unwrap();
        assert_eq!(log.head, entry.cid());
        assert!(log.entries.contains_key(&entry.cid()));
        assert_eq!(
            log.consumed_one_time,
            multi_proof::SignStateGuard::new().export()
        );
    }

    #[test]
    fn test_a_multiproof_genesis_with_a_foreign_prev_link_rejects_after_the_gate() {
        // the entry is well-formed for the gate: its records compose, its
        // verified evidence covers the affected path, and its lock
        // installs the root pattern. The replay still rejects it: a
        // genesis entry whose prev link departs from the log's seed CID
        // fails the replay's prev guard, and the log keeps its null head,
        // no entry, and an untouched record
        let primary = ml_dsa_65_secret();
        let lamport = lamport_merkle_secret();
        let (lock, unlock) = component_scripts();

        let mut rng = rand_010::rng();
        let ephemeral = multi_key::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        // a computed but unrelated CID: the genesis prev link must stay at
        // the log's seed CID, and any other link is a splice
        let junk_prev = Entry::default().cid();

        let entry = entry::Builder::default()
            .with_version(Version::CURRENT)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .with_prev(&junk_prev)
            .add_lock(&lock.clone())
            .with_unlock(&unlock.clone())
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&primary)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                let position = crate::proposal::fixture_position(e, &Cid::null());
                let authorization = Vec::from(crate::proposal::context_authorization_pop(
                    &lamport,
                    "lamport-merkle-blake3-256-v1",
                    &position,
                    "/keys/primary",
                ));
                let publication = Vec::from(
                    multi_proof::create_key_publication_pop(
                        &primary,
                        "ml-dsa-65-v1",
                        b"/keys/primary",
                        &position,
                    )
                    .unwrap()
                    .proof,
                );
                Ok(BTreeMap::from([
                    ("authorization".to_string(), authorization),
                    ("primary".to_string(), Vec::<u8>::from(ms)),
                    ("publication".to_string(), publication),
                ]))
            })
            .unwrap();

        let mut log = component_genesis_log(&lock, &vlad);
        assert!(matches!(
            log.try_append(&entry),
            Err(Error::Log(LogError::VerifyFailed { .. }))
        ));
        assert!(log.entries.is_empty());
        assert_eq!(log.head, Cid::null());
        assert_eq!(log.consumed_one_time, Vec::<u8>::new());
    }

    /// the declaration the report tests admit evidence through
    ///
    /// One slot admitting the authorization kind over the single-signer
    /// class, reusable codecs included, the same slot the engine tests
    /// admit evidence through.
    fn declared_authorization() -> Declaration {
        Declaration::from_slots([multi_proof::Slot::admitting(
            [multi_proof::ProofKind::Authorization.id()],
            [multi_proof::SchemeClass::SingleSigner],
            false,
        )
        .unwrap()])
        .unwrap()
    }

    #[test]
    fn test_the_reported_evidence_check_exports_the_run_consumption() {
        // a stateful authorization container verifies through the
        // wrapper's engine, and the wrapper's sink holds the canonical
        // record of the consumed position: the pair data the winner rules
        // order rivals with, and the later consumed position of the
        // declared key is the tier-5 datum the reported surface serves
        let lamport = lamport_merkle_secret();
        let lamport_public = ViewBuilder::new(&lamport)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        // the guard records the declared key's data bytes, the key material
        // the stateful verify consumed through
        let key_bytes = ViewBuilder::new(&lamport_public)
            .data()
            .build()
            .unwrap()
            .key_bytes()
            .unwrap()
            .to_vec();
        let entry = entry::Builder::default()
            .with_version(Version::CURRENT)
            .with_vlad(&Vlad::default())
            .with_seqno(SeqNo::FIRST)
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Update(
                "/unit/published".try_into().unwrap(),
                Value::Data(Vec::from(lamport_public.clone())),
            ))
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        let targets = EvidenceTargets::compose(&entry, &Vlad::default(), &Cid::null()).unwrap();
        let position = crate::proposal::fixture_position(&entry, &Cid::null());
        let pop = Vec::from(crate::proposal::context_authorization_pop(
            &lamport,
            "lamport-merkle-blake3-256-v1",
            &position,
            "/unit/published",
        ));

        let sink = Arc::new(Mutex::new(Vec::new()));
        let mut wrapper = ReportedEvidenceCheck::new(
            EvidenceEngine::new(targets.canonical.clone(), declared_authorization()),
            Arc::clone(&sink),
        );
        assert_eq!(
            wrapper.check_evidence(&pop, &targets.canonical),
            EvidenceOutcome::Valid
        );
        // the sink carries the run's guard export: the declared key
        // consumed one leaf
        let report = OneTimePairs::parse(&sink.lock().expect("unpoisoned sink").clone())
            .expect("the exported record parses");
        assert_eq!(report.pairs().count(), 1);
        assert_eq!(report.latest(&key_bytes), Some(0));

        // a second run's fresh sink keeps the earlier run's consumption
        // out: a failed check consumes no one-time state, and the sink
        // holds the record as the run's engine keeps it, empty
        let failed_sink = Arc::new(Mutex::new(Vec::new()));
        let mut second = ReportedEvidenceCheck::new(
            EvidenceEngine::new(targets.canonical.clone(), declared_authorization()),
            Arc::clone(&failed_sink),
        );
        let outcome = second.check_evidence(b"", &targets.canonical);
        assert!(matches!(outcome, EvidenceOutcome::Failed(_)));
        let failed_report =
            OneTimePairs::parse(&failed_sink.lock().expect("unpoisoned sink").clone())
                .expect("the exported record parses");
        assert!(failed_report.is_empty());
    }

    #[test]
    fn test_the_verify_report_keeps_one_entrys_consumption_alone() {
        // the stateful authorization container of the genesis entry
        // commits its consumption into the gate's record at append, and
        // every verification report carries the per-entry record alone:
        // no lock-run guest drives a backed evidence check, so no run
        // reports consumption, each entry's report starts from the reset
        // state, and the committed record never leaks into a reported item
        let primary = ml_dsa_65_secret();
        let lamport = lamport_merkle_secret();
        let (lock, unlock) = component_scripts();

        let mut rng = rand_010::rng();
        let ephemeral = multi_key::Builder::new_from_random_bytes(Codec::Ed25519Priv, &mut rng)
            .unwrap()
            .try_build()
            .unwrap();
        let vlad = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build()
            .unwrap();

        let entry = entry::Builder::default()
            .with_version(Version::CURRENT)
            .with_vlad(&vlad)
            .with_seqno(SeqNo::FIRST)
            .add_lock(&lock.clone())
            .with_unlock(&unlock.clone())
            .add_op(&get_key_update_op("/keys/primary", &primary))
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let ms = ViewBuilder::new(&primary)
                    .sign()
                    .build()
                    .unwrap()
                    .sign(&ev, false, None)
                    .unwrap();
                let position = crate::proposal::fixture_position(e, &Cid::null());
                let authorization = Vec::from(crate::proposal::context_authorization_pop(
                    &lamport,
                    "lamport-merkle-blake3-256-v1",
                    &position,
                    "/keys/primary",
                ));
                let publication = Vec::from(
                    multi_proof::create_key_publication_pop(
                        &primary,
                        "ml-dsa-65-v1",
                        b"/keys/primary",
                        &position,
                    )
                    .unwrap()
                    .proof,
                );
                Ok(BTreeMap::from([
                    ("authorization".to_string(), authorization),
                    ("primary".to_string(), Vec::<u8>::from(ms)),
                    ("publication".to_string(), publication),
                ]))
            })
            .unwrap();

        let mut log = component_genesis_log(&lock, &vlad);
        log.try_append(&entry).unwrap();
        assert_ne!(
            log.consumed_one_time,
            multi_proof::SignStateGuard::new().export()
        );

        for item in log.verify() {
            let (_, _, kvp) = item.unwrap();
            // the per-entry report carries no committed consumption
            assert!(kvp.consumed_one_time().is_empty());
        }

        // the committed record parses into the pair surface: the declared
        // key consumed the later one-time state position 0
        let lamport_public = ViewBuilder::new(&lamport)
            .conv()
            .build()
            .unwrap()
            .to_public_key()
            .unwrap();
        let key_bytes = ViewBuilder::new(&lamport_public)
            .data()
            .build()
            .unwrap()
            .key_bytes()
            .unwrap();
        let pairs =
            OneTimePairs::parse(&log.consumed_one_time).expect("the committed record parses");
        assert_eq!(pairs.pairs().count(), 1);
        assert_eq!(pairs.latest(&key_bytes), Some(0));
    }

    #[test]
    fn test_an_engineless_run_reports_no_one_time_consumption() {
        // a legacy entry whose two update ops on one path store distinct
        // values composes no record set: the lock run runs engineless, and
        // a lock script that succeeds there still verifies. The bare sink
        // of the engineless dominant run is no consumption, not a record
        // that fails to parse: the entry verifies and reports its empty
        // per-entry consumption record
        let ephemeral = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rand_010::rng(),
        )
        .unwrap()
        .try_build()
        .unwrap();
        let key = EncodedMultikey::try_from(
            "fba2480260874657374206b6579010120d784f92e18bdba433b8b0f6cbf140bc9629ff607a59997357b40d22c3883a3b8"
        )
        .unwrap();

        let (vlad, advanced) = vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&[0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
            .try_build_advance()
            .unwrap();

        let lock = load_script(&Key::default(), "lock.wast");
        let unlock = load_script(&Key::default(), "unlock.wast");
        let first = load_script(&Key::default(), "first.wast");
        let vlad_key_op = get_key_update_op("/vlad/key", &advanced);
        let pubkey_op = get_key_update_op("/keys/primary", &key);

        let entry = entry::Builder::default()
            .with_version(Version::LEGACY)
            .with_vlad(&vlad)
            .add_lock(&lock)
            .with_unlock(&unlock)
            // the conflicting second material on one path: the entry's
            // record set does not compose, so the lock runs run engineless
            .add_op(&Op::Update(
                "/keys/primary".try_into().unwrap(),
                Value::Str("a conflicting second material".to_string()),
            ))
            .add_op(&vlad_key_op)
            .add_op(&pubkey_op)
            .try_build(|e| {
                let ev: Vec<u8> = e.clone().into();
                let sv = ViewBuilder::new(&advanced).sign().build().unwrap();
                let (ms, _) = sv.sign_advance(&ev, false, None).unwrap();
                Ok(BTreeMap::from([(
                    "primary".to_string(),
                    Vec::<u8>::from(ms),
                )]))
            })
            .unwrap();

        let log = Builder::new()
            .with_vlad(&vlad)
            .with_first_lock(&first)
            .append_entry(&entry)
            .try_build()
            .unwrap();

        for item in log.verify() {
            let (_, _, kvp) = item.expect("the engineless entry verifies");
            assert!(kvp.consumed_one_time().is_empty());
        }
    }
}

/*
the gifts of wilderness are given
—in no small measure or part—
to those who call it livin'
having outside inside their heart
*/
