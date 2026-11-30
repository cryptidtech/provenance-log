// SPDX-License-Identifier: Apache-2.0
//! Error types for provenance log operations
//!
//! This module defines all error types that can occur during provenance log operations.
//! Errors are organized by the module that generates them and include contextual
//! information to aid in debugging and recovery.

/// Top-level error type for all provenance log operations
///
/// This enum wraps more specific error types and provides transparent error propagation
/// via the `thiserror` crate. All errors implement `std::error::Error` and can be
/// converted to and from their specific types.
///
/// # Error Recovery
///
/// Many errors indicate problems that can be fixed:
///
/// - [`EntryError::MissingVlad`]: Ensure you call `with_vlad()` on the builder
/// - [`LogError::ProgramRejected`]: Check that the entry's authorization containers satisfy their programs
/// - [`KeyError::PathTooLong`]: Use shorter key paths or increase limits
///
/// See individual error variant documentation for specific recovery suggestions.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Entry error
    #[error(transparent)]
    Entry(#[from] EntryError),
    /// Key error
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Kvp error
    #[error(transparent)]
    Kvp(#[from] KvpError),
    /// ProvenanceLog error
    #[error(transparent)]
    Log(#[from] LogError),
    /// Operation error
    #[error(transparent)]
    Op(#[from] OpError),
    /// Proposal gate error
    #[error(transparent)]
    Proposal(#[from] ProposalError),
    /// Genesis ceremony error
    #[error(transparent)]
    Genesis(#[from] GenesisError),
    /// Operation error
    #[error(transparent)]
    Value(#[from] ValueError),

    /// Multi-proof statement error
    #[error(transparent)]
    Multiproof(#[from] multi_proof::Error),
    /// Multi-vlad error
    #[error(transparent)]
    Multivlad(#[from] multi_vlad::Error),
    /// Multicodec Error
    #[error(transparent)]
    Multicodec(#[from] multi_codec::Error),
    /// Multihash Error
    #[error(transparent)]
    Multihash(#[from] multi_hash::Error),
    /// Multitrait Error
    #[error(transparent)]
    Multitrait(#[from] multi_trait::Error),
    /// Multiutil Error
    #[error(transparent)]
    Multiutil(#[from] multi_util::Error),

    /// Utf8 error
    #[error(transparent)]
    Utf8(#[from] std::string::FromUtf8Error),
}

/// Errors specific to Entry operations
///
/// These errors occur during entry construction, serialization, or validation.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EntryError {
    /// Missing entry sigil during deserialization
    ///
    /// **Recovery**: Ensure you're decoding valid entry bytes with the correct codec prefix.
    #[error("missing provenance entry sigil")]
    MissingSigil,

    /// Entry version is not supported
    ///
    /// The entry decode rejects every legacy wire form through its own
    /// version and parse rules: an entry whose version field carries an
    /// earlier wire model, or whose link and container fields parse under
    /// no current wire model, rejects closed.
    ///
    /// **Recovery**: Check that the entry was created with a compatible version of this library.
    #[error("Invalid provenance entry version {0}")]
    InvalidVersion(usize),

    /// VLAD identifier not provided to builder
    ///
    /// **Recovery**: Call `builder.with_vlad(&vlad)` before building.
    #[error("missing vlad")]
    MissingVlad,
    /// Missing lipmaa link
    #[error("missing lipmaa link")]
    MissingLipmaaLink,
    /// Missing lock container
    #[error("missing lock container")]
    MissingLock,
    /// Missing unlock container
    #[error("missing unlock container")]
    MissingUnlock,
    /// Proof generator error
    #[error("proof generation failed: {source}")]
    ProofGenerationFailed {
        /// The underlying formatting error
        #[source]
        source: std::fmt::Error,
    },
    /// Entries are read-only
    #[error("Entry objects are read-only")]
    ReadOnly,
    /// Signing the entry failed
    #[error("signing the entry failed: {msg}")]
    SignFailed {
        /// Error message describing the signing failure
        msg: String,
        /// The sequence number of the entry that failed to sign, if known
        seqno: Option<u64>,
    },
    /// Too many operations in entry
    #[error("entry has {0} operations, maximum allowed is {1}")]
    TooManyOps(usize, usize),
    /// Too many lock containers in entry
    #[error("entry has {0} lock containers, maximum allowed is {1}")]
    TooManyLocks(usize, usize),
    /// Proof size exceeds limit
    #[error("proof size {0} bytes exceeds maximum {1} bytes")]
    ProofTooLarge(usize, usize),
    /// Invalid proof name (empty)
    #[error("invalid proof name: proof names must not be empty")]
    InvalidProofName,
    /// Too many proofs in entry
    #[error("entry has {0} proofs, maximum allowed is {1}")]
    TooManyProofs(usize, usize),
}

impl From<std::fmt::Error> for EntryError {
    fn from(source: std::fmt::Error) -> Self {
        Self::ProofGenerationFailed { source }
    }
}

/// Key errors created by this library
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// Empty key string
    #[error("the key string is empty")]
    EmptyKey,
    /// Missing root key separator
    #[error("key string doesn't begin with the separator: {0}")]
    MissingRootSeparator(String),
    /// Key is not a branch
    #[error("key is not a branch")]
    NotABranch,
    /// Key path too long
    #[error("key path length {0} exceeds maximum {1}")]
    PathTooLong(usize, usize),
    /// Key path too deep
    #[error("key path depth {0} exceeds maximum {1}")]
    PathTooDeep(usize, usize),
}

/// Errors created by this library
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KvpError {
    /// Sequence number must be zero
    #[error("seqno must be zero")]
    NonZeroSeqNo,
    /// Invalid sequence number
    #[error("invalid seqno")]
    InvalidSeqNo,
    /// Empty undo stack
    #[error("empty undo stack")]
    EmptyUndoStack,
    /// No Entry Attributes on the undo stack
    #[error("no entry attributes on undo stack")]
    NoEntryAttributes,
    /// Failed to insert kvp
    #[error("kvp insert failed")]
    FailedInsert,
}

/// ProvenanceLog Errors created by this library
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LogError {
    /// Missing sigil
    #[error("missing provenance log sigil")]
    MissingSigil,
    /// Missing vlad
    #[error("missing vlad")]
    MissingVlad,
    /// Missing foot
    #[error("missing foot")]
    MissingFoot,
    /// Missing head
    #[error("missing head")]
    MissingHead,
    /// Missing entries
    #[error("missing entries")]
    MissingEntries,
    /// Broken entry links
    #[error("broken entry links")]
    BrokenEntryLinks,
    /// Broken prev link
    #[error("broken prev link")]
    BrokenPrevLink,
    /// Entry link mismatch
    ///
    /// The content address of an entry does not match the link its
    /// predecessor names, which the log runtime recomputes from the
    /// entry's canonical bytes at admission.
    #[error("entry link mismatch")]
    EntryLinkMismatch,
    /// Invalid seqno
    #[error("invalid seqno")]
    InvalidSeqno,
    /// Duplicate log entry
    #[error("duplicate log entry")]
    DuplicateEntry(crate::entry::Multihash),
    /// Missing lock container for the first entry
    #[error("missing lock container for the first entry")]
    MissingFirstLock,
    /// Verify failed
    #[error("log verify failed: {msg}")]
    VerifyFailed {
        /// Error message describing the verification failure
        msg: String,
        /// The sequence number of the entry that failed verification, if known
        seqno: Option<u64>,
        /// The content address of the entry that failed verification, if known
        entry_link: Option<crate::entry::Multihash>,
    },
    /// Updating kvp failed
    #[error("updating kvp failed: {msg}")]
    UpdateKvpFailed {
        /// Error message describing the KVP update failure
        msg: String,
        /// The sequence number of the entry being processed when update failed, if known
        seqno: Option<u64>,
        /// The content address of the entry being processed when update failed, if known
        entry_link: Option<crate::entry::Multihash>,
    },
    /// Kvp set entry failed
    #[error("kvp set entry failed: {msg}")]
    KvpSetEntryFailed {
        /// Error message describing the KVP set entry failure
        msg: String,
        /// The content address of the entry that failed to be set in the KVP, if known
        entry_link: Option<crate::entry::Multihash>,
    },
    /// Too many entries in log
    #[error("log has {0} entries, maximum allowed is {1}")]
    TooManyEntries(usize, usize),
    /// Invalid Lipmaa link
    ///
    /// This error occurs when an entry's Lipmaa link doesn't point to the correct
    /// entry as calculated by the Lipmaa algorithm. This prevents log traversal attacks.
    ///
    /// # Security
    ///
    /// Lipmaa links provide O(log n) traversal of the log. Invalid links could:
    /// - Break traversal efficiency
    /// - Enable log forgery
    /// - Cause infinite loops in traversal code
    ///
    /// # Recovery
    ///
    /// Ensure entry Lipmaa links are calculated correctly using the Lipmaa algorithm.
    #[error("invalid lipmaa link at seqno {seqno}: expected link to seqno {expected_target}, but found link mismatch")]
    InvalidLipmaaLink {
        /// The sequence number of the entry with invalid Lipmaa link
        seqno: u64,
        /// The expected Lipmaa target sequence number
        expected_target: u64,
        /// The underlying link error, if any
        #[source]
        actual_link: Option<Box<dyn std::error::Error + Send + Sync>>,
    },
    /// Log version is not supported
    ///
    /// The log decode rejects a version outside the versions this library
    /// supports, exactly as the entry decode rejects an unsupported entry
    /// version.
    ///
    /// **Recovery**: check that the log was created with a compatible
    /// version of this library.
    #[error("Invalid provenance log version {0}")]
    InvalidVersion(usize),
    /// The lock container carries no verifier role
    ///
    /// A lock container is a verifier-role statement container: the
    /// executor runs its framed program over the verifier surface, and a
    /// container whose role names another side rejects closed.
    #[error("the lock container carries no verifier role")]
    NotVerifierContainer,
    /// The unlock container carries no prover role
    ///
    /// An unlock container is an explicit prover-role statement container:
    /// its family payload frames the pairing's push-only prover program,
    /// and a container whose role names another side rejects closed.
    #[error("the unlock container carries no prover role")]
    NotProverContainer,
    /// The lock container's family payload frames no program
    ///
    /// The framed verifier program payload of a lock container carries the
    /// program's canonical wire bytes; a payload whose bytes decode to no
    /// program, or whose program carries another role, rejects closed.
    #[error("the lock container's family payload frames no program")]
    InvalidVerifierProgram,
    /// The unlock container's family payload frames no push-only program
    ///
    /// The framed prover program payload of an unlock container carries
    /// the program's canonical wire bytes; a payload whose bytes decode to
    /// no program, a program whose role carries the verifier side, and a
    /// program whose steps carry an instruction outside the push steps all
    /// reject closed.
    #[error("the unlock container's family payload frames no push-only program")]
    InvalidProverProgram,
    /// The program run rejected
    ///
    /// The executor's reason rides the message: a run fails on an
    /// unresolved data id, a host bound, a host rule over the run's
    /// ordering, or a failed check the program carries.
    #[error("the program run rejected: {msg}")]
    ProgramRejected {
        /// The executor's failure reason
        msg: String,
    },
}

/// Errors created by this library
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OpError {
    /// Invalid operation id
    #[error("invalid operation id {0}")]
    InvalidOperationId(u8),
    /// Invalid operation name
    #[error("invalid operation name {0}")]
    InvalidOperationName(String),
}

/// Errors the structural acceptance gate reports for a proposed entry
///
/// The gate of the provenance-log specification runs before a proposal
/// enters a log: its evidence containers must verify, the containers must
/// cover the keys it publishes, the entry must carry the authorization
/// material its own lock containers verify, and its root lock containers
/// must carry the root lock rules. Each variant names the duty the proposal
/// failed.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProposalError {
    /// The pending entry's position record does not compose
    ///
    /// **Recovery**: check that the entry's update ops carry one published
    /// key material per path, and that the entry's link fields decode
    /// canonically.
    #[error("the proposed entry's position record does not compose: {msg}")]
    PositionCompose {
        /// The composition failure
        msg: String,
    },

    /// The site's committed one-time-state record does not import
    ///
    /// A record bytes blob the stateful-key guard rejects is malformed.
    ///
    /// **Recovery**: rebuild the record from the guard export the last
    /// admitted proposal reported.
    #[error("the committed one-time-state record does not import: {msg}")]
    ConsumedState {
        /// The import failure
        msg: String,
    },

    /// A named entry proof that decodes as a container does not verify
    ///
    /// **Recovery**: regenerate the proof-of-possession over the pending
    /// entry's position values with the codec the container names.
    #[error("evidence {name} does not verify: {msg}")]
    UnverifiedEvidence {
        /// The name of the entry proof the failure rides
        name: String,
        /// The verification failure
        msg: String,
    },

    /// A published key carries no verified publication evidence
    ///
    /// **Recovery**: attach one key-publication container whose public key
    /// equals the material the entry's update op stores.
    #[error("the published key {key} carries no verified publication evidence")]
    MissingKeyPublication {
        /// The published key path without coverage
        key: String,
    },

    /// A publication container proves possession of no key the entry
    /// publishes
    ///
    /// The proven key material rides the message in lowercase hex.
    #[error("evidence proves possession of key {key}, which the entry does not publish")]
    UnpublishedEvidence {
        /// The proven key material in lowercase hex
        key: String,
    },

    /// A named entry proof carries an authorization container without a
    /// context attribute
    ///
    /// The gate collects evidence against key paths, so an authorization
    /// container names the path it speaks for through its context attribute:
    /// a container that names none fails closed.
    ///
    /// **Recovery**: rebuild the container with the context attribute of the
    /// affected key path it authorizes.
    #[error("evidence {name} carries an authorization container without a context attribute")]
    UnattributedEvidence {
        /// The name of the entry proof the container rides
        name: String,
    },

    /// A verified container consumed a one-time position the site already
    /// holds
    ///
    /// The key material rides the message in lowercase hex.
    #[error("key {key} reused the one-time position {position}")]
    ReusedOneTimePosition {
        /// The key material whose position was reused, in lowercase hex
        key: String,
        /// The reused one-time position
        position: u64,
    },

    /// The entry carries no `/proofs/entry/` authorization material
    ///
    /// Every entry's own lock containers verify the authorization material
    /// the proofs map carries at the `/proofs/entry/` name; an entry
    /// without the material gives its lock runs nothing to verify.
    ///
    /// **Recovery**: attach the authorization material the entry's lock
    /// programs push and verify at the `/proofs/entry/` name.
    #[error("the entry carries no authorization material at /proofs/entry/")]
    MissingEntryAuthorization,

    /// The entry's root lock containers do not carry the root lock rules
    ///
    /// The root path carries exactly one lock container, and the lock
    /// frames a verifier program that decodes.
    ///
    /// **Recovery**: carry exactly one root lock container whose family
    /// payload frames a decodable verifier program.
    #[error("the entry's root lock containers do not carry the root lock rules: {msg}")]
    RootPattern {
        /// The rule failure
        msg: String,
    },
}

/// Errors of the genesis ceremony
///
/// The ceremony aborts before it publishes anything: the entry point
/// builds the whole genesis set in memory, so a rejected step leaves the
/// caller with the error alone. **Recovery**: rerun the ceremony, which
/// mints fresh keys; a ceremony's key material never survives an abort.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GenesisError {
    /// The threshold share count is below the two-share floor
    ///
    /// The recovery tier backs the log's root program with a threshold
    /// set of at least two shares: a t-of-n set with `t < 2` carries no
    /// threshold property, and a single-share set is the single-signer
    /// tier the `/keys/primary` anchor already serves.
    ///
    /// **Recovery**: run the ceremony with a threshold of two or more.
    #[error("the recovery threshold {threshold} is below the two-share floor")]
    ThresholdTooLow {
        /// The requested threshold
        threshold: usize,
    },

    /// The offered share count is below the requested threshold
    ///
    /// A t-of-n set with `n < t` verifies nothing: the threshold check of
    /// the root program needs `t` shares to back any recovery entry.
    ///
    /// **Recovery**: run the ceremony with at least `threshold` shares.
    #[error("the recovery share count {count} is below the threshold {threshold}")]
    ShareCountBelowThreshold {
        /// The requested threshold
        threshold: usize,
        /// The requested share count
        count: usize,
    },

    /// The ceremony failed at one of its steps
    ///
    /// The step names the part of the construction that failed, and the
    /// message carries the underlying error. An aborted ceremony
    /// publishes nothing and keeps no key material: the minted secrets
    /// drop out of scope with the call.
    ///
    /// **Recovery**: rerun the ceremony with fresh material; check the
    /// message for the step's own cause.
    #[error("the genesis ceremony failed at the {step} step: {msg}")]
    CeremonyFailed {
        /// The ceremony step that failed
        step: &'static str,
        /// The underlying error of the step
        msg: String,
    },

    /// A recovery share replays a one-time leaf the holder already holds
    ///
    /// The holder's record carries the leaf the share's signature consumed,
    /// and the replayed share names the pair again: the signature share
    /// under the recorded position is a replay, and the holder's threshold
    /// entry that carries it rejects before any combine runs.
    ///
    /// **Recovery**: reject the replayed share, and hold the threshold set
    /// short: a log whose holders replay share leaves loses its recovery
    /// tier's remaining signatures.
    #[error("share {identifier} reused the one-time leaf {leaf}")]
    ShareLeafReuse {
        /// The share identifier whose material reused the leaf
        identifier: u8,
        /// The reused one-time leaf
        leaf: u64,
    },
}

/// Errors created by this library
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ValueError {
    /// Invalid value type id
    #[error("invalid value type id {0}")]
    InvalidValueId(u8),
    /// Invalid value type name
    #[error("invalid value type name {0}")]
    InvalidValueName(String),
}
