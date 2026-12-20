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
/// - [`ProposalError::AuthorizationLockThin`]: Check that the entry-authorization lock offers at least two signer paths
/// - [`KeyError::PathTooLong`]: Use shorter key paths or increase limits
///
/// See individual error variant documentation for specific recovery suggestions.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Entry error
    #[error(transparent)]
    Entry(#[from] EntryError),
    /// Evaluation error of one transcript run
    #[error(transparent)]
    Eval(#[from] crate::context::EvalError),
    /// Key error
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Kvp error
    #[error(transparent)]
    Kvp(#[from] KvpError),
    /// ProvenanceLog error
    #[error(transparent)]
    Log(#[from] LogError),
    /// Ladder error
    #[error(transparent)]
    Ladder(#[from] crate::ladder::LadderError),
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
    /// A link of the entry is neither the null link nor the address form
    #[error("entry link carries {0} bytes, neither the null form nor the 66-byte address form")]
    InvalidLink(usize),
    /// The proofs map of the wire is not in ascending name order
    #[error("the proofs map of the wire is not in ascending name order")]
    UnorderedProofs,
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

/// Errors the name-path node state of the log reports
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KvpError {
    /// The undo stack is empty
    #[error("empty undo stack")]
    EmptyUndoStack,
    /// A `create` names a parent path that does not exist
    #[error("create under missing parent path {path:?}")]
    MissingParent {
        /// the created path whose parent is missing
        path: String,
    },
    /// A `create` names a parent path that is a file
    #[error("create under file parent path {path:?}")]
    ParentNotFolder {
        /// the created path whose parent is a file
        path: String,
    },
    /// An op names a path that does not exist
    #[error("no node at path {path:?}")]
    MissingPath {
        /// the missing path
        path: String,
    },
    /// A `create` names a path that already exists
    #[error("create on existing path {path:?}")]
    CreateOnExistingPath {
        /// the existing path
        path: String,
    },
    /// An op targets a reserved node of the entry mapping
    #[error("reserved node op on path {path:?}")]
    ReservedNodeOp {
        /// the reserved path the op touched
        path: String,
    },
    /// An op creates or changes a node under the `/ctx` prefix
    #[error("op under the ctx prefix on path {path:?}")]
    UnderCtx {
        /// the path under `/ctx`
        path: String,
    },
    /// A created or updated folder carries a value
    #[error("folder carries a value on path {path:?}")]
    FolderWithValue {
        /// the folder path with the value
        path: String,
    },
    /// A created file carries no value
    #[error("created file without a value on path {path:?}")]
    FileWithoutValue {
        /// the file path without the value
        path: String,
    },
    /// A created node carries no lock
    #[error("created node without a lock on path {path:?}")]
    NodeWithoutLock {
        /// the node path without the lock
        path: String,
    },
    /// An update changes the kind of an existing node
    #[error("kind change on path {path:?}")]
    KindChange {
        /// the path whose kind changed
        path: String,
    },
    /// A delete removes a folder that has children
    #[error("delete of folder with {children} children on path {path:?}")]
    NonEmptyFolderDelete {
        /// the folder path
        path: String,
        /// the count of children the delete would orphan
        children: usize,
    },
    /// An update on the standing `/entry` node carries a kind or a value
    #[error("non lock-only update on {path:?}")]
    EntryNotLockOnly {
        /// the `/entry` path of the update
        path: String,
    },
}

/// ProvenanceLog Errors created by this library
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LogError {
    /// Missing sigil
    #[error("missing provenance log sigil")]
    MissingSigil,
    /// Missing vlad
    ///
    /// The log carries no VLAD identifier, or the identifier it carries is
    /// the null VLAD the log rules reject.
    #[error("missing vlad")]
    MissingVlad,
    /// Entry link mismatch
    ///
    /// The content address of an entry does not match the link the entry
    /// map or its predecessor names, which the log runtime recomputes from
    /// the entry's canonical bytes at admission.
    #[error("entry link mismatch")]
    EntryLinkMismatch,
    /// Invalid seqno
    ///
    /// The sequence number of an entry is not the sequence number of the
    /// previous entry plus one, which a gap, a duplicate entry, and a
    /// competing entry all break.
    #[error("invalid seqno")]
    InvalidSeqno,
    /// Duplicate log entry
    #[error("duplicate log entry")]
    DuplicateEntry(multi_hash::Multihash),
    /// Verify failed
    #[error("log verify failed: {msg}")]
    VerifyFailed {
        /// Error message describing the verification failure
        msg: String,
        /// The sequence number of the entry that failed verification, if known
        seqno: Option<u64>,
        /// The content address of the entry that failed verification, if known
        entry_link: Option<multi_hash::Multihash>,
    },
    /// Updating kvp failed
    #[error("updating kvp failed: {msg}")]
    UpdateKvpFailed {
        /// Error message describing the KVP update failure
        msg: String,
        /// The sequence number of the entry being processed when update failed, if known
        seqno: Option<u64>,
        /// The content address of the entry being processed when update failed, if known
        entry_link: Option<multi_hash::Multihash>,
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
    #[error(
        "invalid lipmaa link at seqno {seqno}: expected link to seqno {expected_target}, but found link mismatch"
    )]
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

    /// The entry-authorization run passed with no check detail
    ///
    /// The authorization run of an entry must pass on a signature check
    /// or a threshold check, and the pass of a plain check carries the
    /// detail of the check that passed. A pass with no detail is the
    /// pass of the other check forms, and the entry rejects.
    ///
    /// **Recovery**: build the entry-authorization lock over a check
    /// that speaks for a public key.
    #[error("the entry-authorization run passed with no check detail")]
    AuthorizationDetailMissing {
        /// The sequence number of the entry that failed verification, if known
        seqno: Option<u64>,
        /// The content address of the entry that failed verification, if known
        entry_link: Option<multi_hash::Multihash>,
    },

    /// The candidates of a fork resolution disagree on the fields the
    /// fork rule holds them to
    ///
    /// The candidates of one competition carry one sequence number and
    /// one previous link, and a candidate that carries its own rejects
    /// the resolution.
    #[error("the fork candidates disagree: {msg}")]
    ForkCandidatesDisagree {
        /// the field the candidates disagree on
        msg: String,
    },

    /// No candidate of a fork resolution verified
    ///
    /// Every candidate failed one step of the entry verification
    /// against the committed state before the fork position, so the
    /// ladder holds no competitor.
    ///
    /// **Recovery**: check that one candidate carries the proof data
    /// the lock runs read, and that its sequence number follows the
    /// chain.
    #[error("no fork candidate verified: {msg}")]
    ForkUnresolvable {
        /// the rejection of the competition
        msg: String,
    },

    /// A try-replace named the genesis sequence number of the log
    ///
    /// The genesis entry fixes the standing keys and the identity of
    /// the log, and no replacement trades it away.
    #[error("try-replace rejects the genesis sequence number")]
    GenesisReplacement,

    /// An entry carries a lipmaa link at a position that is not a
    /// lipmaa position
    ///
    /// The lipmaa hop computation of the crate names the positions
    /// that carry a lipmaa link, and the null link is the only link
    /// form at the other positions.
    ///
    /// **Recovery**: build the entry with the null lipmaa link at the
    /// positions the hop computation does not name.
    ///
    /// # Security
    ///
    /// A forged lipmaa link at a position that carries none could
    /// break traversal and let an entry name a foreign chain position.
    #[error(
        "entry at seqno {seqno} carries a lipmaa link at a position that is not a lipmaa position"
    )]
    UnexpectedLipmaaLink {
        /// The sequence number of the entry with the link
        seqno: u64,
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
    /// An op does not decode from the wire
    #[error("invalid op encoding: {reason}")]
    InvalidEncoding {
        /// what failed to decode
        reason: String,
    },
}

/// Errors the acceptance gate and the pass report for a proposed entry
///
/// The structural duties of the provenance-log specification name every
/// rejection: the lock rules reject a prover container that arrives as a
/// lock, a thin entry-authorization lock, and a leaf lock with a foreign
/// purpose, and the locks rule rejects a carried container the entry does
/// not evaluate and an evaluated lock the entry carries no container for.
/// Each variant names the rule the proposal failed.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProposalError {
    /// The site's committed one-time-state record does not import
    ///
    /// A record bytes blob the stateful-key guard rejects is malformed.
    ///
    /// **Recovery**: rebuild the record from the guard export the last
    /// admitted entry reported.
    #[error("the committed one-time-state record does not import: {msg}")]
    ConsumedState {
        /// The import failure
        msg: String,
    },

    /// An `EventAuthorization` lock offers fewer than two signer paths
    ///
    /// A plain signature check is one signer path, and a threshold
    /// check over `n` signers is one path at `n` one and two paths at
    /// two or more. A verify form is no path. The entry-authorization
    /// rule rejects a lock whose run offers fewer than two paths.
    ///
    /// **Recovery**: build the entry-authorization lock over a
    /// transcript that carries two signature checks, or one threshold
    /// check over two or more signers.
    #[error(
        "the event-authorization lock offers only {paths} signer paths, fewer than the required two"
    )]
    AuthorizationLockThin {
        /// the number of signer paths the lock offers
        paths: usize,
    },

    /// The leaf lock of a key-publishing op carries a foreign purpose
    ///
    /// The key-publication rule requires the purpose `KeyPublication` on
    /// the lock of every key-publishing op.
    ///
    /// **Recovery**: check that the lock the published node binds was
    /// built with the `KeyPublication` purpose.
    #[error("the leaf lock of a key-publishing op carries a purpose other than key-publication")]
    LeafPurposeNotKeyPublication,

    /// The entry evaluates a lock no carried container resolves
    ///
    /// The state binds a content address the entry's locks list fills
    /// with no container: the entry misses an evaluated lock, an op
    /// publishes at a node the proposed state binds no lock at, or the
    /// genesis container of the VLAD does not decode.
    ///
    /// **Recovery**: carry the container whose content address the state
    /// binds, and check the op binds the lock of the container it carries.
    #[error("the entry evaluates a lock no carried container resolves: {msg}")]
    MissingEvaluatedLock {
        /// The rule failure
        msg: String,
    },

    /// The entry carries a lock container it does not evaluate
    ///
    /// The locks rule holds `Entry.locks` to exactly the evaluated locks,
    /// so a container outside the resolution's set rejects.
    ///
    /// **Recovery**: remove every container the entry does not evaluate.
    #[error("the entry carries a lock container it does not evaluate: {msg}")]
    ExtraEvaluatedLock {
        /// The rule failure
        msg: String,
    },
}

/// Errors of the genesis ceremony
///
/// The ceremony aborts before it publishes anything: the entry point
/// builds the whole genesis set in memory, so a rejected step leaves the
/// caller with the error alone. **Recovery**: rerun the ceremony, which
/// mints fresh keys, because a ceremony's key material never survives an
/// abort.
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
    /// **Recovery**: rerun the ceremony with fresh material, and check
    /// the message for the step's own cause.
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
