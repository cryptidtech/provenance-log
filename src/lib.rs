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
    clippy::collection_is_never_read
)]
//! # provenance-log - Container-Authorized Cryptographic Provenance Logs
//!
//! This crate provides a tamper-evident, cryptographically verifiable log
//! system for tracking state changes over time. Each entry in the log
//! represents a state transition that must be cryptographically authorized
//! through the multi-proof statement protocol: the entry's unlock container
//! pairs with the governing lock containers in a two-stage executor run.
//!
//! ## Features
//!
//! - **Cryptographic Verification**: Each entry is linked via content-addressed multihashes
//! - **Container Authorization**: Lock and unlock multiproof containers control state transitions
//! - **Efficient Traversal**: Lipmaa links provide O(log n) random access to historical entries
//! - **Virtual Key-Value Store**: Entries contain operations that modify a virtual namespace
//! - **Delegation Support**: Fine-grained authority delegation via hierarchical key paths
//! - **Forking Support**: Multiple logs can share history via VLAD identifiers
//!
//! ## Basic Usage
//!
//! ```rust,no_run
//! use multi_codec::Codec;
//! use multi_hash::Multihash;
//! use multi_key::{Builder as KeyBuilder, Multikey};
//! use multi_proof::{Multiproof, SuppliedValues};
//! use multi_trait::Null as _;
//! use multi_vlad::{Vlad, vlad};
//! use provenance_log::{Key, Op, SeqNo, Value, container, entry, log, proposal_position};
//!
//! // The author key that the log's ops publish and the pairing resolves
//! let author: Multikey = KeyBuilder::new(Codec::MlDsa65Priv)
//!     .with_key_bytes(&[0x07u8; 32])
//!     .try_build()
//!     .unwrap();
//!
//! // Mint the VLAD (Verifiable Log Address) over its first-lock container:
//! // a throwaway seqno-0 position composes over the null VLAD, the
//! // canonical root lock seals over it with the log's message as the lock
//! // comment, and the VLAD mint signs the container bytes commit
//! let seed = entry::Builder::default()
//!     .with_vlad(&Vlad::null())
//!     .with_seqno(SeqNo::FIRST)
//!     .with_ops(&[])
//!     .with_unlock(&Multiproof::default())
//!     .try_build(|_| Ok(std::collections::BTreeMap::new()))
//!     .unwrap();
//! let seed_position = proposal_position(&seed, &Vlad::null(), &Multihash::default())
//!     .unwrap();
//! let root_lock = container::seal_lock(
//!     &container::canonical_verifier_program(),
//!     "ml-dsa-65-v1",
//!     &seed_position.position(),
//!     None,
//!     Some("hello log"),
//! )
//! .unwrap();
//! let vlad = vlad::Builder::default()
//!     .with_signing_key(&author)
//!     .with_message(&Vec::from(root_lock.clone()))
//!     .try_build()
//!     .unwrap();
//!
//! // The first lock is the container the VLAD signed, read back from its
//! // message; the log builder seeds the same container from the message
//! let first_lock = container::first_lock(&vlad).unwrap();
//!
//! // Stage the genesis entry over a placeholder unlock: the staged build
//! // composes the position the unlock container seals
//! let author_public: Vec<u8> = Vec::from(
//!     multi_key::ViewBuilder::new(&author)
//!         .conv()
//!         .build()
//!         .unwrap()
//!         .to_public_key()
//!         .unwrap(),
//! );
//! let ops = [
//!     Op::Update(Key::try_from("/vlad/key").unwrap(), Value::Data(author_public.clone())),
//!     Op::Update(Key::try_from("/keys/primary").unwrap(), Value::Data(author_public)),
//!     Op::Update(Key::try_from("/data").unwrap(), Value::Str("hello".into())),
//! ];
//! let staged = entry::Builder::default()
//!     .with_vlad(&vlad)
//!     .with_seqno(SeqNo::FIRST)
//!     .with_ops(&ops)
//!     .with_unlock(&Multiproof::default())
//!     .try_build(|_| Ok(std::collections::BTreeMap::new()))
//!     .unwrap();
//! let update = proposal_position(&staged, &vlad, &Multihash::default()).unwrap();
//!
//! // Mint the unlock container over the governing first lock: the mint
//! // returns the prover container, the authorization material the entry's
//! // proofs map carries at the entry/ name, and the advanced key of a
//! // stateful signing codec
//! let unlock =
//!     container::build_unlock(&author, &first_lock, &update, &SuppliedValues::new())
//!         .unwrap();
//!
//! // Rebuild the entry around the mint: the unlock field carries the
//! // prover container and the proofs map carries the material
//! let genesis = entry::Builder::default()
//!     .with_vlad(&vlad)
//!     .with_seqno(SeqNo::FIRST)
//!     .with_ops(&ops)
//!     .with_locks(std::slice::from_ref(&first_lock))
//!     .with_unlock(&unlock.unlock)
//!     .try_build(|_| {
//!         Ok(std::collections::BTreeMap::from([(
//!             "entry/".to_string(),
//!             unlock.material.clone(),
//!         )]))
//!     })
//!     .unwrap();
//!
//! // Build a log containing the entry
//! let log = log::Builder::new()
//!     .with_vlad(&vlad)
//!     .append_entry(&genesis)
//!     .try_build()
//!     .unwrap();
//!
//! // Verify all entries in the log
//! for result in log.verify() {
//!     match result {
//!         Ok((run_count, entry, kvp)) => {
//!             println!("Entry #{} verified with {} pairing runs", entry.seqno(), run_count);
//!         }
//!         Err(e) => {
//!             eprintln!("Verification failed: {}", e);
//!             break;
//!         }
//!     }
//! }
//! ```
//!
//! ## The Genesis Ceremony
//!
//! The canonical genesis ceremony mints the log-foot genesis as one
//! construction: the two-leaf standing keys of the crate's `GENESIS_SUITE`
//! suite, the ephemeral two-leaf pair of the genesis binding, the VLAD
//! identity commit over the canonical genesis verifier container, the t-of-n
//! recovery share set, and the genesis entry the structural gate and the
//! first-lock run validate before anything returns. An aborted ceremony
//! publishes nothing. The [`genesis`] module carries the entry point `run`
//! and the returned [`Genesis`] set, [`record_recovery_share`] records a
//! consumed recovery-share leaf, and the `genesis` example target walks the
//! ceremony plus its replay.
//!
//! ## Security
//!
//! This crate implements several security measures:
//!
//! - **Resource Limits**: Configurable limits on entry count, operations per entry, and proof sizes
//! - **Statement Bounds**: Every authorization pairing runs through the multi-proof executor's
//!   fail-closed statement rules and program caps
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

/// The multiproof container carriers of the entry's lock and unlock fields
pub mod container;
pub use container::{
    build_unlock, canonical_verifier_program, decode_verifier_payload, encode_verifier_payload,
    first_lock, run_two_stage, seal_lock, RunOutcome, RUN_NAMESPACE,
};

/// Provenance log entry related functions
pub mod entry;
pub use entry::{EncodedEntry, Entry};

/// Errors produced by this library
pub mod error;
pub use error::{Error, GenesisError};

/// The canonical genesis ceremony of the container-era genesis class
///
/// The module's entry point mints the whole genesis set as one
/// construction and validates it before anything returns.
pub mod genesis;
pub use genesis::{record_recovery_share, Genesis, SUITE as GENESIS_SUITE};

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
pub use proposal::{gate, proposal_position, GateOutcome, ProposalInputs};

/// Entry Value related functions
pub mod value;
pub use value::{Value, ValueId};

/// Type-safe wrappers
pub mod types;
pub use types::{SeqNo, Version};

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
/// // Entry, Log, Key, Value, Op, container, SeqNo, Version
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
