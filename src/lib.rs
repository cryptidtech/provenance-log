// SPDX-License-Identifier: Apache-2.0
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::use_self,
    clippy::uninlined_format_args,
    clippy::manual_string_new,
    clippy::missing_const_for_fn,
    clippy::doc_markdown,
    clippy::cast_possible_truncation,
    clippy::should_panic_without_expect,
    clippy::redundant_closure,
    clippy::redundant_clone,
    clippy::manual_let_else,
    clippy::match_same_arms,
    clippy::option_if_let_else,
    clippy::elidable_lifetime_names,
    clippy::explicit_iter_loop,
    clippy::too_long_first_doc_paragraph,
    clippy::return_self_not_must_use,
    clippy::unnecessary_wraps,
    clippy::too_many_lines,
    clippy::needless_else,
    clippy::needless_for_each,
    clippy::redundant_else,
    clippy::struct_field_names,
    clippy::collection_is_never_read,
    clippy::too_many_arguments
)]
//! # provenance-log - Authorized Provenance Logs over Two-Transcript Containers
//!
//! This crate provides a tamper-evident, cryptographically verifiable log
//! system for tracking state change over time. The authorization of one
//! entry is the run of two-transcript stack containers: the
//! entry-authorization lock of the committed `/entry` node, or the genesis
//! lock the VLAD carries, plus one key-publication leaf lock per
//! key-publishing op. Every run is a `Multiproof` the crate's
//! own contexts evaluate over the committed and proposed node states.
//!
//! ## Features
//!
//! - **Cryptographic Verification**: Each entry is linked via content-addressed multihashes
//! - **Lock Authorization**: Verifier transcripts authorize state transitions
//! - **Canonical Merged Locks**: The build order of an entry runs the prover
//!   transcripts of the locks the entry evaluates
//! - **Efficient Traversal**: Lipmaa links provide O(log n) random access to
//!   historical entries
//! - **Name-Path Namespace**: Entries carry ops that modify a node tree
//! - **One-Time Ledger**: The stateful-key leaf positions each entry's runs
//!   consumed thread through the verification, and the site persists the
//!   positions the admission grew
//! - **Forking Support**: Multiple logs can share history via VLAD identifiers
//!
//! ## The Verification of an Entry
//!
//! A log replays its entries in sequence-number order, from an empty
//! replay state and an empty ledger. Every entry runs in this order, and
//! the first failure rejects it:
//!
//! 1. the entry-authorization run: the committed `/entry` lock, or the
//!    genesis lock of the VLAD for a genesis entry
//! 2. one leaf run per key-publishing op, over the lock the proposed
//!    state binds at the path of the op
//! 3. the locks rule: `Entry.locks` carries exactly the evaluated locks
//! 4. the ops of the entry, which the replay state applies
//!
//! [`Log::verify`] reports one item per entry: the check count of the
//! entry-authorization run, the entry, the state the ops leave, and the
//! one-time positions the runs consumed. [`Log::try_append`](crate::log::Log) re-verifies the
//! whole log over a copy with the entry inserted, seeds the appended
//! entry's runs from the threaded ledger and the site's committed record,
//! and commits the entry only after every step passes.
//!
//! ## The Genesis Ceremony
//!
//! The canonical genesis ceremony mints the log's genesis set as one
//! construction: the two-leaf standing keys of the [`genesis::SUITE`]
//! suite, the ephemeral two-leaf pair of the genesis binding, the VLAD
//! identity commit over the genesis lock, the `t`-of-`n` recovery share
//! set, and the genesis entry, which the log replay validates before
//! anything returns. An aborted ceremony publishes nothing. The
//! [`genesis`] module carries the entry point [`genesis::run`] and the
//! returned [`Genesis`] set, and [`genesis::record_recovery_share`]
//! records a consumed recovery-share leaf.
//!
//! ## Security
//!
//! This crate implements several security measures:
//!
//! - **Resource Limits**: Configurable limits on entry count, operations per entry, and proof sizes
//! - **Codec Allowlists**: The provider gates every signature codec by the protocol purpose
//! - **One-Time Leaf Rules**: Distinct leaves in one run, no reuse, and record-before-release
//! - **Input Validation**: All key paths, operation counts, and data sizes are validated
//!
//! See the [`limits`] module for specific resource constraints.
//!
//! ## Thread Safety
//!
//! All public types in this crate are `Send` and `Sync` where their underlying data structures
//! permit. `Entry` and `Log` types can be safely shared across threads.
#![warn(missing_docs)]
#![deny(
    trivial_casts,
    trivial_numeric_casts,
    unused_import_braces,
    unused_qualifications
)]

// The `Serialize` and `Deserialize` impls of the wire types do not depend
// on the wire form, so they need exactly one wire form: a build with
// `serde` and neither or both of `multiformats` and `vbare` does not
// compile.
#[cfg(all(
    feature = "serde",
    not(any(feature = "multiformats", feature = "vbare"))
))]
compile_error!(
    "the `serde` feature needs one wire form: enable the `multiformats` or the `vbare` feature"
);

#[cfg(all(feature = "serde", feature = "multiformats", feature = "vbare"))]
compile_error!(
    "the `serde` feature takes one wire form: enable the `multiformats` or the `vbare` feature, not both"
);

/// Resource limits for security
pub mod limits {
    /// Maximum number of operations permitted per entry
    pub const MAX_OPS_PER_ENTRY: usize = 1000;

    /// Maximum number of lock containers permitted per entry
    pub const MAX_LOCKS_PER_ENTRY: usize = 100;

    /// Maximum number of entries permitted per log
    pub const MAX_ENTRIES_PER_LOG: usize = 1_000_000;

    /// Maximum proof size in bytes per proof (10 MB)
    pub const MAX_PROOF_SIZE: usize = 10 * 1024 * 1024;

    /// Maximum number of named proofs per entry
    pub const MAX_PROOFS_PER_ENTRY: usize = 16;

    /// Maximum key path length in characters
    pub const MAX_KEY_PATH_LENGTH: usize = 1024;

    /// Maximum key path depth (number of separators)
    pub const MAX_KEY_PATH_DEPTH: usize = 32;
}

/// The shared interpreter of the three validation kinds
pub mod context;

/// The wire form record of the crate's wire types
pub mod wire;

/// The wire forms and the serde traits of the crate's wire types
pub mod serde;

/// The instruction set and the engine of the locks of the log
pub mod engine;
pub use engine::{LockInstruction, PlogEngine};

/// Provenance log entry related functions
pub mod entry;
pub use entry::{BuildInputs, EncodedEntry, Entry};

/// The binding list of an entry and the canonical locks of the log
pub mod lock;
pub use lock::{LockBinding, ProofName};

/// The winner ladder of competing entries
pub mod ladder;

/// The name-path nodes of the log namespace
pub mod node;

/// Errors produced by this library
pub mod error;
pub use error::{Error, GenesisError};

/// The canonical genesis ceremony of the log
///
/// The module's entry point mints the whole genesis set as one
/// construction and validates it before anything returns.
pub mod genesis;
pub use genesis::{Genesis, SUITE as GENESIS_SUITE, record_recovery_share};

/// Key-path used in the Kvp
pub mod key;
pub use key::Key;

/// Lipmaa numbering for sequence numbers
pub mod lipmaa;
pub use lipmaa::Lipmaa;

/// Provenance log related functions
pub mod log;
pub use log::{EncodedLog, Log};

/// Ops for the plog virtual namespace
pub mod op;
pub use op::{Op, OpId};

/// The virtual key-value pair store
pub mod pairs;
pub use pairs::{Kvp, OneTimePairs};

/// The structural acceptance gate of a proposed entry
pub mod proposal;
pub use proposal::gate;

/// Entry Value related functions
pub mod value;
pub use value::{Value, ValueId};

/// The proof data of one entry and its verification
pub mod proof;

/// The runtime crypto provider of the log and the container user
pub mod provider;
pub use provider::{PassDetail, PassDetailled};

/// Type-safe wrappers
pub mod types;
pub use types::{CheckCount, Pass, SeqNo, StackValue, Version};

/// The canonical locks of the log
pub mod transcripts;

/// Prelude module for convenient imports
///
/// This module re-exports all commonly used types and traits from this crate,
/// along with essential dependencies from the `multi-*` ecosystem.
///
/// # Usage
///
/// ```rust
/// use provenance_log::prelude::*;
///
/// // Now you have access to all major types:
/// // Entry, Log, Key, Value, Op, SeqNo, Version
/// // Plus encoding utilities: Base, Codec, BaseEncoded
/// ```
pub mod prelude {
    pub use super::*;
    /// Re-exports from multi-base for encoding support
    pub use multi_base::Base;
    /// Re-exports from multi-codec for codec support
    pub use multi_codec::Codec;
    /// Re-exports from multi-util for base encoding utilities
    pub use multi_util::BaseEncoded;
}
