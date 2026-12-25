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
/// - [`ProposalError::MissingRootBinding`]: stage the binding at the root, whose
///   lock the entry proof runs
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
    /// Multi-cid error
    #[error(transparent)]
    MultiCid(#[from] multi_cid::Error),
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
    InvalidVersion(u64),

    /// VLAD identifier not provided to builder
    ///
    /// **Recovery**: Call `builder.with_vlad(&vlad)` before building.
    #[error("missing vlad")]
    MissingVlad,

    /// The genesis entry carries the VLAD CID in its VLAD slot
    ///
    /// The slot form keys to the sequence number: the genesis entry
    /// carries the full VLAD, and every entry above it carries the CID
    /// of the VLAD. A genesis entry whose slot holds a CID rejects at
    /// the canonical constructor, at the build, and at the decode.
    ///
    /// **Recovery**: stage the full VLAD the log mints at the genesis
    /// entry, and carry the VLAD CID on the entries above it.
    #[error("the genesis entry carries the VLAD CID in its VLAD slot")]
    GenesisCarriesVladCid,

    /// An entry above the genesis carries a full VLAD in its VLAD slot
    ///
    /// The slot form keys to the sequence number: the genesis entry
    /// carries the full VLAD, and every entry above it carries the CID
    /// of the VLAD. A later entry whose slot holds a full VLAD rejects
    /// at the canonical constructor, at the build, and at the decode,
    /// so the ride the commit put on every frame stays gone.
    ///
    /// **Recovery**: stage the CID of the log VLAD on the entries above
    /// the genesis entry.
    #[error("the entry above the genesis carries a full VLAD in its VLAD slot")]
    LaterEntryCarriesVlad,
    /// The version codec of an entry link is not the CID version one
    ///
    /// The links of an entry carry CID version one, or the null CID of a
    /// genesis entry: every other version codec rejects at decode.
    #[error("entry link carries the CID version codec {0:?}, not the version one")]
    InvalidLinkVersion(multi_codec::Codec),
    /// The target codec of an entry link is not the provenance-log-entry codec
    ///
    /// The links of an entry name provenance-log-entry content: a link
    /// whose target codec names another codec rejects at decode.
    #[error("entry link targets the codec {0:?}, not the provenance-log-entry codec")]
    InvalidLinkTargetCodec(multi_codec::Codec),
    /// The digest of an entry link is not the 64-octet address digest
    #[error("entry link digest carries {0} octets, not the 64-octet address digest")]
    InvalidLinkDigest(usize),
    /// The proofs map of the wire is not in ascending name order
    #[error("the proofs map of the wire is not in ascending name order")]
    UnorderedProofs,
    /// The readable entry carries one proof name twice
    ///
    /// The map of the readable entry carries one entry per name: a
    /// readable object whose names repeat folds the pairs into one map
    /// entry under the plain map decode, so the decode of the readable
    /// form holds every name to one occurrence, and the map whose name
    /// rides twice rejects.
    ///
    /// **Recovery**: remove the repeated proof name from the entry.
    #[error("the entry carries the same proof name twice")]
    DuplicateProof,
    /// The binding list of the wire is not in ascending path order
    ///
    /// The canonical binding list of an entry encodes in ascending path
    /// order with one binding per path, so a descent, a repeat, and a
    /// duplicate path all reject at decode.
    #[error("the binding list of the wire is not in ascending path order")]
    UnsortedBindings,
    /// Two bindings of one list carry one path
    #[error("the binding list carries two bindings on path {path:?}")]
    DuplicateBindingPath {
        /// the doubled binding path
        path: String,
    },
    /// A binding names a reserved node of the entry mapping
    ///
    /// The binding paths reject on the reserved names of the entry
    /// mapping and their subtrees, and on the `/ctx` prefix of the run
    /// state.
    #[error("the binding path {path:?} names a reserved node or the ctx prefix")]
    ReservedBindingPath {
        /// the reserved binding path
        path: String,
    },
    /// A proof name names an index outside the entry
    ///
    /// The op index of an `op/<i>` name and the binding index of a
    /// `bind/<k>` name point into the entry, and a name outside the
    /// ranges of the decoded entry rejects at decode.
    #[error("the proof name {name:?} names an index outside the entry")]
    ProofIndexOutOfRange {
        /// the proof name with the out-of-range index
        name: String,
    },
    /// Too many operations in entry
    #[error("entry has {0} operations, maximum allowed is {1}")]
    TooManyOps(usize, usize),
    /// Too many lock bindings in entry
    #[error("entry has {0} lock bindings, maximum allowed is {1}")]
    TooManyLocks(usize, usize),
    /// Proof size exceeds limit
    #[error("proof size {0} bytes exceeds maximum {1} bytes")]
    ProofTooLarge(usize, usize),
    /// Invalid proof name (no form of the proof-name set)
    #[error("invalid proof name: the name must take one of the proof-name forms")]
    InvalidProofName,
    /// A proof that a signature check consumes does not decode as a
    /// `Multisig`
    ///
    /// The typed ingest holds the entry proof of a genesis entry or of
    /// an entry whose carried root binding is the standing
    /// entry-authorization lock to the multisig form of the signature
    /// objects: those containers consume the proof through a signature
    /// check, and a proof value whose bytes decode to no `Multisig`
    /// rejects at decode and at the build. The other proof values keep
    /// the form the op that reads them consumes, so a preimage proof
    /// stays raw, and a decapsulation proof stays sealed
    ///
    /// **Recovery**: carry the signature bytes the check consumes.
    #[error("the proof {name:?} a signature check consumes does not decode as a multisig")]
    ProofNotMultisig {
        /// the proof name whose value decodes to no multisig
        name: String,
    },
    /// Too many proofs in entry
    #[error("entry has {0} proofs, maximum allowed is {1}")]
    TooManyProofs(usize, usize),

    /// The entry frame carries trailing octets after the wire body
    ///
    /// The complete decoding form of the entry reads the frame and
    /// rejects the bytes after it, so two byte forms of one entry never
    /// decode.
    ///
    /// **Recovery**: decode a wire the complete encoding wrote.
    #[error("the entry wire carries {0} trailing octets after the frame")]
    TrailingOctets(usize),

    /// The lock container frame of an entry carries bytes after the
    /// Multiproof
    ///
    /// The varbytes envelope of a binding bounds the lock container, and
    /// the container decodes completely inside the envelope: bytes after
    /// the Multiproof reject.
    ///
    /// **Recovery**: frame the container the canonical encoding wrote.
    #[error("the lock container frame of an entry carries {0} trailing octets")]
    LockContainerTail(usize),

    /// The entry wire re-encodes to bytes outside the wire
    ///
    /// The decode holds the wire to its canonical form: a wire whose
    /// fields carry the non-canonical forms — an over-long count is the
    /// standing example — decodes to an entry whose canonical encoding
    /// differs from the wire, and the wire rejects closed, so two byte
    /// forms of one entry never decode.
    ///
    /// **Recovery**: decode a wire the canonical encoding wrote.
    #[error("the entry wire carries the non-canonical encoding")]
    NonCanonicalEncoding,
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
    /// The name path carries an empty segment
    ///
    /// The name-path rule of the spec holds one name between two
    /// separators, so the decode rejects every form whose separators sit
    /// side by side: a doubled separator is the empty segment, and the
    /// decode of the path would re-encode to a different canonical form.
    /// The branch form keeps its trailing separator.
    ///
    /// **Recovery**: write one name between two separators.
    #[error("the name path {0:?} carries an empty segment")]
    EmptyPathSegment(String),

    /// The name path carries a dot segment
    ///
    /// The name-path rule of the spec carries one name per segment, and
    /// a `.` or a `..` segment names the segment itself or the parent,
    /// whose resolution the state holds no name for. The parse rejects
    /// both dot segments closed.
    ///
    /// **Recovery**: name one key per segment.
    #[error("the name path {0:?} carries the dot segment")]
    DotSegment(String),

    /// The name path carries a control character
    ///
    /// The name-path rule of the spec carries one name per segment,
    /// whose text the canonical parse reads: a control character whose
    /// separator class and printable form disagree muddles the name the
    /// segment carries, so the parse rejects every path that carries
    /// one closed.
    ///
    /// **Recovery**: write the segment in printable text alone.
    #[error("the name path {0:?} carries a control character")]
    ControlCharacter(String),

    /// The key frame carries trailing octets after the wire body
    ///
    /// The complete decoding form of the name path reads the frame to
    /// the end, so two byte forms of one key never decode.
    ///
    /// **Recovery**: decode a wire the canonical encoding wrote.
    #[error("the key wire carries {0} trailing octets")]
    TrailingOctets(usize),
}

/// Errors the name-value state of the log reports
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KvpError {
    /// An op targets a reserved node of the entry mapping
    ///
    /// The reserved names are `/version`, `/vlad`, `/prev`, `/lipmaa`,
    /// `/seqno`, `/ops`, `/locks`, and `/proofs` with their subtrees, and
    /// the standing root `/` itself: no op puts, changes, or removes a
    /// reserved name.
    #[error("reserved node op on path {path:?}")]
    ReservedNodeOp {
        /// the reserved path the op touched
        path: String,
    },
    /// An op puts a value under the `/ctx` prefix
    ///
    /// The run state of one entry lives under the `/ctx` prefix, and no
    /// op of a well-formed entry writes there. The deletes under the
    /// prefix follow the ordinary delete rules, and they find no value.
    #[error("op under the ctx prefix on path {path:?}")]
    UnderCtx {
        /// the path under `/ctx`
        path: String,
    },
    /// An op names a folder path, which carries no stored value
    ///
    /// The store holds names and values alone, and a folder of the
    /// namespace is a prefix of the stored names. A path with a trailing
    /// separator names a folder, and a folder takes no op of the store.
    #[error("folder op on path {path:?}")]
    FolderOp {
        /// the folder path the op touched
        path: String,
    },
    /// An op names a path that does not exist
    #[error("no value at path {path:?}")]
    MissingPath {
        /// the missing path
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

    /// The VLAD CID of an entry above the genesis carries a codec
    /// outside the log rule
    ///
    /// A later entry carries the CID of the log VLAD, and the CID of the
    /// rule form is a CID version one whose target codec is the VLAD
    /// sigil. A CID whose codec leaves the rule rejects ahead of the
    /// identity comparison, so a foreign codec names its rejection
    /// instead of riding the VLAD mismatch of the pass.
    ///
    /// **Recovery**: carry the CID the entry-address digest rule mints,
    /// whose target codec is the VLAD sigil.
    #[error("the entry carries the VLAD CID codec {0:?}, outside the VLAD CID rule of the log")]
    VladCidCodec(multi_codec::Codec),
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
    DuplicateEntry(multi_cid::Cid),

    /// The verify reads a foot link that names no genesis entry of the log
    ///
    /// The entry chain of the log anchors the foot link at the address of
    /// the genesis entry, and the verify reads the link against that
    /// anchor: a foot link that names no entry of the chain rejects.
    ///
    /// **Recovery**: build the log so its foot link carries the address
    /// of the first entry, or the null link for an empty log.
    #[error("the foot link does not name the genesis entry of the log")]
    FootLinkMismatch,

    /// The verify reads a head link that names no entry at the highest
    /// sequence number
    ///
    /// The entry chain of the log anchors the head link at the address
    /// of the entry at the highest sequence number, and the verify reads
    /// the link against that anchor: a head link that names another
    /// entry rejects.
    ///
    /// **Recovery**: build the log so its head link carries the address
    /// of the last entry, or the null link for an empty log.
    #[error("the head link does not name the entry at the highest sequence number")]
    HeadLinkMismatch,

    /// The sequence number of an entry sits above the lipmaa range
    ///
    /// The lipmaa arithmetic of the crate computes the backlink target
    /// over powers of three that reach beyond the u64 range: an entry
    /// whose sequence number sits above the highest sequence number the
    /// arithmetic carries rejects before the lipmaa path runs.
    ///
    /// **Recovery**: keep the sequence numbers of a log inside the
    /// lipmaa range the crate documents.
    #[error("the sequence number {seqno} sits above the lipmaa range")]
    SeqnoBeyondLipmaa {
        /// the sequence number above the range
        seqno: u64,
    },

    /// A fork candidate at the first position is no genesis entry
    ///
    /// The continuity rule of the fork is silent at the first position,
    /// so the candidate set closes the position to the genesis entry: a
    /// candidate that is no genesis entry rejects before any run.
    ///
    /// **Recovery**: propose a genesis entry for the first position.
    #[error("the fork candidate at {seqno} is no genesis entry")]
    ForkNotGenesis {
        /// the sequence number of the rejected candidate
        seqno: u64,
    },

    /// The log decode carries the entry links outside the ascending order
    ///
    /// The entries of the log ride the wire in the ascending content
    /// order of the entry map the log runtime stores, so a link that
    /// falls below the link before it rejects at decode: two byte forms
    /// of one log never decode.
    ///
    /// **Recovery**: encode the entries in the ascending link order of
    /// the map.
    #[error("the log carries the entry links outside the ascending order")]
    UnorderedLinks,

    /// The log frame carries trailing octets after the wire body
    ///
    /// The complete decoding form of the log reads the frame and rejects
    /// the bytes after it, so two byte forms of one log never decode.
    ///
    /// **Recovery**: decode a wire the complete encoding wrote.
    #[error("the log wire carries {0} trailing octets after the frame")]
    TrailingOctets(usize),
    /// Verify failed
    #[error("log verify failed: {msg}")]
    VerifyFailed {
        /// Error message describing the verification failure
        msg: String,
        /// The sequence number of the entry that failed verification, if known
        seqno: Option<u64>,
        /// The content address of the entry that failed verification, if known
        entry_link: Option<multi_cid::Cid>,
    },
    /// Updating kvp failed
    #[error("updating kvp failed: {msg}")]
    UpdateKvpFailed {
        /// Error message describing the KVP update failure
        msg: String,
        /// The sequence number of the entry being processed when update failed, if known
        seqno: Option<u64>,
        /// The content address of the entry being processed when update failed, if known
        entry_link: Option<multi_cid::Cid>,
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
    InvalidVersion(u64),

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
        entry_link: Option<multi_cid::Cid>,
    },

    /// A recovery-authorized entry published no rotation of the standing
    /// keys
    ///
    /// The entry's proof passed on the recovery check of the
    /// entry-authorization lock, which speaks for the tier that holds the
    /// shares. The recovery rule binds that pass to fresh key management:
    /// the entry must publish a new recovery key and a new primary key,
    /// whose possession proofs ride the entry's key-publication runs, so
    /// the shares the tier spends on the entry re-open the log for a
    /// fresh standing set. An entry whose recovery pass publishes
    /// neither standing key republishes nothing and rejects. The rule
    /// holds the published recovery key to the tier the shares serve: a
    /// value that fails the multikey decode is no fresh recovery key in
    /// either flow, and over a standing recovery key of the ceremony
    /// suite the published recovery key must name the suite's public
    /// codec, the codec whose leaf-one state the threshold split rides,
    /// while a standing recovery key outside the ceremony suite carries
    /// no threshold tier and needs the decode alone. A committed
    /// recovery key that decodes as no multikey, and a pass that
    /// carries no check detail, reject too. Every one of those shapes
    /// rejects on this variant.
    ///
    /// **Recovery**: publish the rotation ops with the entry, a fresh
    /// recovery key whose leaf 1 splits to a fresh share set, and a
    /// fresh primary key, both with their possession proofs. For a
    /// standing recovery key outside the ceremony suite, publish a
    /// fresh multikey of the codec the next round's checks ride, with
    /// its possession proof and the fresh primary key.
    #[error("the recovery-authorized entry published no rotation of the standing keys")]
    RecoveryWithoutRotation {
        /// The sequence number of the entry that failed verification, if known
        seqno: Option<u64>,
        /// The content address of the entry that failed verification, if known
        entry_link: Option<multi_cid::Cid>,
    },

    /// A primary-authorized entry published no rotation of the standing
    /// primary key
    ///
    /// The entry's proof passed on the primary check of the
    /// entry-authorization lock, which speaks for the committed primary
    /// key. The primary rule binds that pass to the key management the
    /// key's tier carries: over a primary key of the ceremony suite, the
    /// leaf the pass consumes is single-use, and the entry must publish
    /// a new primary key of the suite's public codec, whose possession
    /// proof rides the entry's key-publication runs. An entry whose
    /// ceremony pass publishes no fresh primary key, or one equal to the
    /// committed value, or one outside the suite's codec, republishes
    /// nothing fresh and rejects. Over a committed primary key outside
    /// the ceremony suite the pass owes no publication, and a
    /// replacement the entry does publish must decode as one public
    /// multikey, fresh against the committed value. A committed primary
    /// key that decodes as no multikey, and a pass that carries no
    /// check detail, reject closed too. Every one of those shapes
    /// rejects on this variant.
    ///
    /// **Recovery**: publish the rotation op with the entry, a fresh
    /// primary key of the codec the next round's checks ride, with its
    /// possession proof.
    #[error("the primary-authorized entry published no rotation of the standing primary key")]
    PrimaryWithoutRotation {
        /// The sequence number of the entry that failed verification, if known
        seqno: Option<u64>,
        /// The content address of the entry that failed verification, if known
        entry_link: Option<multi_cid::Cid>,
    },

    /// An entry put key bytes a past entry retired back under the key
    /// tree
    ///
    /// The key-return rule of the walk retires the bytes of every key
    /// publication a former entry replaces at a `/keys/` path, and the
    /// bytes of every key publication a former entry deletes: a later
    /// entry of the walk whose op puts those bytes back under `/keys/`,
    /// at the path the key retired from or at any other, returns a key
    /// the walk retired, and rejects. A publish-what-past-replaced
    /// republish of one retired key reruns the key management decision
    /// the retired key would carry no proof for, so the walk holds the
    /// retired bytes out of the tree instead of ranking proofs it
    /// cannot re-open.
    ///
    /// **Recovery**: publish a fresh key the log carries no retirement
    /// of, with its possession proof.
    #[error("the entry put a retired key back under the key tree: {path}")]
    KeyReturned {
        /// the key path of the op that put the retired bytes back
        path: String,
        /// The sequence number of the entry that failed verification, if known
        seqno: Option<u64>,
        /// The content address of the entry that failed verification, if known
        entry_link: Option<multi_cid::Cid>,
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

    /// The chain carries two entries at one position that share a
    /// one-time leaf, and no rule can order them
    ///
    /// A competition whose candidates fall through every rung is one
    /// entry offered under more than one proof set, and the fork rules
    /// drop every candidate of the contest: the position stays open
    /// and the log reports the contest. The verify reads the same
    /// condition as the contested position of the chain it walks. The
    /// pairs are the `(key, position)` one-time leaves the competing
    /// entries consumed alike.
    ///
    /// **Recovery**: freeze the log at the contested position with
    /// [`crate::Log::verify_until`], then read the pairs to name the
    /// shared leaves, and re-close the position with one entry signed
    /// over frozen history: the recovery re-uses the shared leaf, so
    /// it carries the fresh rotations the recovery rules demand and
    /// the standing keys accept no other entry at the position.
    ///
    /// # Security
    ///
    /// The contest is the equivocation of a key holder that signed
    /// one entry under more than one proof set. The drop-all rule
    /// keeps the first candidate in any call order from winning, and
    /// the report keeps the contest from hiding behind a plain
    /// duplicate-position rejection.
    #[error("the chain carries a contest at position {position}")]
    Contested {
        /// the sequence number the competing entries share
        position: u64,
        /// the one-time `(key, position)` leaves the contest shared
        pairs: Vec<(Vec<u8>, u64)>,
    },

    /// An entry-authorization run re-runs a consumed one-time leaf
    ///
    /// The pass detail of the entry-authorization run names a key and a
    /// leaf state whose pair the seed of the run carries before the
    /// entry's runs: the entry re-runs a leaf the log's record already
    /// keeps. The provider's own guard reports the same spend when the
    /// factory of the append seeds the run, and the in-log check keeps
    /// the rejection when the factory ignores the seed the run was
    /// handed.
    ///
    /// **Recovery**: build the entry over the current leaf state of the
    /// key, and hand the append a factory that seeds the runs with the
    /// log's own record.
    ///
    /// # Security
    ///
    /// A key holder that re-signs a spent leaf state re-spends the
    /// one-time key, and the fork rules treat every entry that names
    /// the pair as an equivocation. The in-log check keeps a blind
    /// factory from committing the spend the seed carries.
    #[error("the entry-authorization run re-runs a consumed one-time leaf: {msg}")]
    StaleLeafSpent {
        /// Error message describing the stale leaf the run re-runs
        msg: String,
        /// The sequence number of the entry whose run re-ran the leaf, if known
        seqno: Option<u64>,
        /// The content address of the entry whose run re-ran the leaf, if known
        entry_link: Option<multi_cid::Cid>,
        /// The one-time key the pass detail names
        key: Vec<u8>,
        /// The leaf state the pass detail re-runs
        leaf: u64,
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

    /// The binding list of the entry carries no binding at the root
    ///
    /// The root binding is the standing entry-authorization binding: the
    /// decision rule holds every binding list to carry one, because the
    /// binding at `/` sits in every collection and its run is the proof
    /// of authorization of the entry.
    ///
    /// **Recovery**: stage the binding at `/`, whose lock is the standing
    /// entry-authorization lock.
    #[error("the binding list of the entry carries no binding at the root")]
    MissingRootBinding,

    /// The binding at the root carries a purpose other than
    /// `EventAuthorization`
    ///
    /// The decision rule holds the binding at `/` to the
    /// `EventAuthorization` purpose, because its run is the proof of
    /// authorization of the entry.
    ///
    /// **Recovery**: build the root binding over a lock of the
    /// `EventAuthorization` purpose.
    #[error("the binding at the root carries a purpose other than event-authorization")]
    RootBindingNotEventAuthorization,

    /// The binding at the root carries no grant in its verifier
    /// transcript
    ///
    /// A grant is a lock whose verifier transcript holds at least one
    /// combined-signature, detached-signature, threshold, or possession
    /// check. The decision rule holds the binding at `/` to a grant, so
    /// every collection of the gate holds one.
    ///
    /// **Recovery**: build the root binding over a transcript that
    /// carries a signature, threshold, or possession check.
    #[error("the binding at the root carries no grant in its verifier transcript")]
    RootBindingNotGrant,

    /// A binding of the list carries no grant in its verifier transcript
    ///
    /// The grant rule of the lock rules holds every binding of every
    /// collection to a grant, and the binding at `/` sits in every
    /// collection, so the check of the binding list holds every binding
    /// to one: a lock whose verifier transcript carries a plain check
    /// alone is a permission the gate proves nothing for.
    ///
    /// **Recovery**: build the binding over a transcript that carries a
    /// signature, threshold, or possession check.
    #[error("the binding at {path} carries no grant in its verifier transcript")]
    BindingNotGrant {
        /// the name path the binding sits at
        path: String,
    },

    /// The genesis entry carries a root binding other than the standing
    /// entry-authorization lock
    ///
    /// The standing lock plays the binding role at `/` of a genesis
    /// entry: an entry whose root binding carries a foreign lock would
    /// approve its own installation, because the decision rule of the
    /// genesis entry reads the verifier-only genesis lock of the VLAD
    /// alone, and the entry's own binding list must carry the lock whose
    /// content address every later entry's authorization binds.
    ///
    /// **Recovery**: stage the standing entry-authorization lock at the
    /// binding root beside the standing key-publication lock.
    #[error(
        "the genesis entry carries a root binding other than the standing entry-authorization lock"
    )]
    RootNotEntryAuthorizationLock,

    /// The container the VLAD carries runs a prover transcript
    ///
    /// The genesis model publishes the verifier-only genesis lock as the
    /// message of the VLAD, so a container whose prover transcript is
    /// present cannot be the canonical genesis lock.
    ///
    /// **Recovery**: carry the verifier-only container
    /// `provenance_log::transcripts::genesis_lock` builds.
    #[error("the container the VLAD carries a prover transcript")]
    GenesisLockCarriesProver,

    /// The ephemeral key of a published genesis log carries an
    /// unsupported shape
    ///
    /// The gate holds the ephemeral slot key to the merkle-Lamport suite
    /// key the ceremony mints over: the codec of the build's suite at
    /// tree depth one. A key of another codec or another depth rejects,
    /// in every build.
    ///
    /// **Recovery**: mint the ephemeral key of the suite the build's
    /// genesis ceremony names.
    #[error("the ephemeral key of the genesis container is not a depth-one suite key")]
    GenesisEphemeralKeyUnsupported,

    /// The container the VLAD carries is not the canonical genesis lock
    ///
    /// The gate rebuilds the genesis lock over the ephemeral slot bytes
    /// and holds the container of the VLAD to the rebuild, so a container
    /// whose table or transcripts differ rejects.
    ///
    /// **Recovery**: rebuild the VLAD over the container
    /// `provenance_log::transcripts::genesis_lock` builds.
    #[error("the container the VLAD carries is not the canonical genesis lock")]
    GenesisLockNotCanonical,

    /// The VLAD signature of a published genesis log does not verify
    ///
    /// The gate verifies the VLAD signature under the decoded slot key,
    /// so a commitment the ephemeral identity key carries not rejects.
    ///
    /// **Recovery**: commit the VLAD over the container with the
    /// ephemeral identity key the container carries.
    #[error("the VLAD signature of the genesis container does not verify: {why}")]
    VladSignatureInvalid {
        /// the verify failure text of the VLAD, whose display names the
        /// codec or the depth the verification rejects, and never a
        /// secret
        why: String,
    },

    /// The entry carries no proof the exact-proofs rule requires
    ///
    /// The decision rule holds `Entry.proofs` to exactly the proof
    /// names the runs of the entry require: the `entry` run, the op and
    /// binding runs of the governing bindings, and the possession proof
    /// of every key-writing op.
    ///
    /// **Recovery**: build the entry with the full set of runs the
    /// decision rule computes.
    #[error("the entry carries no proof {name} the decision rule requires")]
    MissingProof {
        /// the proof name the entry carries not
        name: String,
    },

    /// The entry carries a proof the exact-proofs rule does not require
    ///
    /// The decision rule holds `Entry.proofs` to exactly the proof
    /// names the runs of the entry require, so a proof outside the set
    /// rejects, and a stale proof rejects on the same rule.
    ///
    /// **Recovery**: build the entry with the full set of runs the
    /// decision rule computes, and carry no proof of an earlier build.
    #[error("the entry carries the proof {name} the decision rule does not require")]
    ExtraProof {
        /// the proof name the rule does not require
        name: String,
    },

    /// A `Multikey` value sits outside the `/keys/` and `/kem/` prefixes
    ///
    /// The keys rule holds every published key to the two reserved
    /// trees: an update whose value decodes as a `Multikey` must put a
    /// signing key under `/keys/` or a KEM public key under `/kem/`,
    /// and a key value anywhere else rejects.
    ///
    /// **Recovery**: put a signing key at a path under `/keys/`, and a
    /// KEM public key at a path under `/kem/`.
    #[error("the multikey value at {path:?} sits outside the /keys/ and /kem/ prefixes")]
    MultikeyOutsideKeysPath {
        /// the path of the key outside the reserved trees
        path: String,
    },

    /// An update under `/keys/` carries a value that is no public
    /// `Multikey`
    ///
    /// The keys rule holds every update under `/keys/` to a public
    /// `Multikey` value: a string, a binary value that decodes to no
    /// `Multikey`, and a nil value all reject on the rule.
    ///
    /// **Recovery**: encode the published key as one public `Multikey`.
    #[error("the update on {path:?} under /keys/ carries a value that is no public multikey")]
    KeysPathNotMultikey {
        /// the path of the non-key update
        path: String,
    },

    /// A `Multikey` under `/keys/` carries private key material
    ///
    /// The keys rule holds the store to public keys alone: a `Multikey`
    /// whose codec names a private key codec, or whose attributes carry
    /// private key material, rejects on the rule.
    ///
    /// **Recovery**: publish the public key of the pair, and keep the
    /// private key in the provider.
    #[error("the multikey at {path:?} carries private key material")]
    KeysPathPrivateKey {
        /// the path of the private key
        path: String,
    },

    /// A key publication under `/keys/` names no signing key
    ///
    /// The keys rule holds every published key to one signing key: the
    /// possession run proves the published key through its signing
    /// suite, and a `Multikey` whose public codec pairs with no signing
    /// suite, a KEM key and an X25519 key included, rejects on the rule.
    ///
    /// **Recovery**: publish a signing key whose suite the possession
    /// run serves.
    #[error("the multikey {codec} at {path:?} names no signing key")]
    KeysPathNotSigningKey {
        /// the path of the non-signing key
        path: String,
        /// the codec of the published key
        codec: multi_codec::Codec,
    },

    /// A delete op targets the `/keys/` prefix
    ///
    /// The keys rule binds the key store to publications alone: a delete
    /// under `/keys/` carries no publication whose possession the entry
    /// proves, so the rule rejects the op in every build.
    ///
    /// **Recovery**: publish a fresh key under `/keys/` instead of one
    /// delete of a standing key.
    #[error("the delete op on {path:?} under /keys/ rejects on the keys rule")]
    KeysPathDelete {
        /// the path of the delete op
        path: String,
    },

    /// The governing list carries no binding at `/keys` for one key
    /// publication
    ///
    /// An entry whose ops publish a key runs the possession proof of the
    /// published key through the binding at `/keys`, and a governing
    /// list that carries no binding there rejects on the keys rule.
    ///
    /// **Recovery**: publish the key over an entry whose governing list
    /// carries the binding at `/keys`.
    #[error("the governing list carries no binding at /keys for a key publication")]
    MissingKeysBinding,

    /// The binding at `/keys` is not the standing key-publication lock
    ///
    /// A key publication proves the possession of the published key
    /// through the standing key-publication lock, and a governing list
    /// that carries another lock at `/keys` rejects on the keys rule.
    ///
    /// **Recovery**: carry the standing key-publication lock at `/keys`.
    #[error("the binding at /keys is not the standing key-publication lock")]
    KeysBindingNotStanding,

    /// An update under `/kem/` carries a value that is no public
    /// `Multikey`
    ///
    /// The KEM rule holds every update under `/kem/` to a public KEM
    /// `Multikey` value: a string, a binary value that decodes to no
    /// `Multikey`, and a nil value all reject on the rule.
    ///
    /// **Recovery**: encode the published KEM key as one public
    /// `Multikey`.
    #[error("the update on {path:?} under /kem/ carries a value that is no public multikey")]
    KemPathNotMultikey {
        /// the path of the non-key update
        path: String,
    },

    /// A `Multikey` under `/kem/` carries private key material
    ///
    /// The KEM rule holds the tree to public keys alone: a `Multikey`
    /// whose codec names a private key codec rejects on the rule.
    ///
    /// **Recovery**: publish the public key of the pair, and keep the
    /// private key in the provider.
    #[error("the multikey at {path:?} under /kem/ carries private key material")]
    KemPathPrivateKey {
        /// the path of the private key
        path: String,
    },

    /// A key publication under `/kem/` names no KEM key of this build
    ///
    /// The KEM rule holds every published key under `/kem/` to the KEM
    /// public-key codecs the build's encapsulation gate seals to: a
    /// signing key, a plain X25519 key, and a KEM codec the active
    /// profile leaves out of its list, the X25519 hybrid rows under the
    /// `pqc` profile included, all reject on the rule.
    ///
    /// **Recovery**: publish a KEM public key whose codec the build's
    /// KEM list carries, and put a signing key under `/keys/`.
    #[error("the multikey {codec} at {path:?} names no KEM key of this build")]
    KemPathNotKemKey {
        /// the path of the non-KEM key
        path: String,
        /// the codec of the published key
        codec: multi_codec::Codec,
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
    /// The data payload of the value decodes to no `Multikey`
    ///
    /// The typed accessor of the keys ([the value
    /// multikey](crate::value::Value::as_multikey)) decodes the data
    /// payload as one `Multikey`, and a payload whose frames reject
    /// reports here.
    ///
    /// **Recovery**: encode the key in the multiformats `Multikey`
    /// frame the publication puts under `/keys/`.
    #[error("the data payload of the value decodes to no multikey")]
    NotMultikey,
}
