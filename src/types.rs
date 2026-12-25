// SPDX-License-Identifier: Apache-2.0
//! Type-safe wrappers for provenance log primitives
//!
//! This module provides newtype wrappers around primitive types to ensure type safety
//! and prevent accidental misuse of raw integers as sequence numbers or versions.

use crate::Lipmaa;
use crate::provider::PassDetail;
use std::fmt;

/// Sequence number newtype for type safety
///
/// A `SeqNo` represents the position of an entry within a provenance log. Sequence numbers
/// start at 0 and increment by 1 for each new entry. They provide temporal ordering and
/// are used to coordinate Lipmaa link calculations for efficient log traversal.
///
/// # Thread Safety
///
/// `SeqNo` is `Send + Sync` as it contains only a `u64`.
///
/// # Examples
///
/// ```
/// use provenance_log::SeqNo;
///
/// let first = SeqNo::FIRST;
/// assert_eq!(first.as_u64(), 0);
///
/// let second = first.next();
/// assert_eq!(second.as_u64(), 1);
///
/// // Check if a sequence number is a Lipmaa link point
/// if second.is_lipmaa() {
///     println!("This entry should have a Lipmaa back-link");
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SeqNo(u64);

impl SeqNo {
    /// Create a new sequence number
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Get the raw u64 value
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    /// Get the next sequence number
    pub const fn next(&self) -> Self {
        Self(self.0.saturating_add(1))
    }

    /// Check if this sequence number is a Lipmaa link point
    pub fn is_lipmaa(&self) -> bool {
        self.0.is_lipmaa()
    }

    /// Calculate the Lipmaa link target for this sequence number
    ///
    /// Returns the sequence number this entry should link back to via its Lipmaa link.
    /// For entries where `is_lipmaa()` is false, this still returns a valid number
    /// but the entry doesn't need to store a Lipmaa link.
    pub fn lipmaa(&self) -> Self {
        Self(self.0.lipmaa())
    }

    /// The first sequence number (0)
    pub const FIRST: Self = Self(0);
}

impl From<u64> for SeqNo {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<SeqNo> for u64 {
    fn from(seqno: SeqNo) -> Self {
        seqno.0
    }
}

impl fmt::Display for SeqNo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Entry/Log version newtype for type safety
///
/// A `Version` tracks the format version of entries and logs to enable future
/// upgrades. The current (and only supported) version is 9; entries carry
/// the name-value store, the full binding list, the proof-name keys, the
/// CID-form links, and the VLAD address in place of the VLAD, and version
/// 8 and earlier reject at decode.
///
/// # Thread Safety
///
/// `Version` is `Send + Sync` as it contains only a `u64`.
///
/// # Examples
///
/// ```
/// use provenance_log::Version;
///
/// let current = Version::CURRENT;
/// assert_eq!(current.as_u64(), 9);
/// assert!(current.is_supported());
///
/// // Check if a version is supported
/// let version_8 = Version::new(8);
/// assert!(!version_8.is_supported());
///
/// let future_version = Version::new(99);
/// assert!(!future_version.is_supported());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version(u64);

impl Version {
    /// The current supported version
    ///
    /// The current wire carries the name-value store with the full
    /// binding list of the log: the locks section of an entry names every
    /// binding of the log after the entry, the proofs section keys on
    /// the proof-name set, the links carry CIDs, the identity field
    /// carries the VLAD address CID in place of the VLAD, the genesis
    /// entry carries the identity commit at the `vlad` proof name, and
    /// version 8 and earlier entries reject at decode.
    pub const CURRENT: Self = Self(9);

    /// Create a new version
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Get the raw u64 value
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    /// Check if this version is supported
    ///
    /// Only the current version is supported, and any other version
    /// rejects at entry decode and entry and log build time.
    pub const fn is_supported(&self) -> bool {
        self.0 == Self::CURRENT.0
    }
}

impl Default for Version {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl From<u64> for Version {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<Version> for u64 {
    fn from(version: Version) -> Self {
        version.0
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Check count newtype for the plain-check semantics of a verifier run
///
/// A `CheckCount` counts the plain checks that a verifier run executed
/// before it passed. The winner ladder of competing entries ranks them by
/// it: the entry whose entry-authorization run gives the lowest check
/// count wins.
///
/// # Thread Safety
///
/// `CheckCount` is `Send + Sync` as it contains only a `u32`.
///
/// # Examples
///
/// ```
/// use provenance_log::CheckCount;
///
/// let count = CheckCount::new(2);
/// assert_eq!(count.as_u32(), 2);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CheckCount(u32);

impl CheckCount {
    /// The highest count a run may reach before it becomes an error
    pub const MAX: Self = Self(256);

    /// Create a new check count
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Get the raw u32 value
    pub const fn as_u32(&self) -> u32 {
        self.0
    }

    /// The count after one more plain check, or `None` above the cap
    pub const fn increment(&self) -> Option<Self> {
        if self.0 >= Self::MAX.0 {
            None
        } else {
            Some(Self(self.0 + 1))
        }
    }
}

/// The pass of one verifier run
///
/// A pass carries the check count the run reached at its first passing
/// plain check, and the detail of that check. The detail of a check
/// names the public key the check spoke for, the scheme class of its
/// proof codec, and the one-time leaf the check consumed. A check with
/// no key material carries no detail, and the verification of an entry
/// rejects an authorization pass with no detail.
///
/// # Examples
///
/// ```
/// use provenance_log::{CheckCount, Pass};
///
/// let pass = Pass {
///     count: CheckCount::new(0),
///     detail: None,
/// };
/// assert_eq!(pass.count.as_u32(), 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pass {
    /// the check count of the run at the passing check
    pub count: CheckCount,
    /// the detail of the passing check
    pub detail: Option<PassDetail>,
}

/// One value of the interpreter stack of a run
///
/// A stack value is a byte string, the challenge output of one squeeze
/// with its tag, the result of a failed plain check, or the result of a
/// passed plain check with the count it reached.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StackValue {
    /// a byte string
    Bytes(Vec<u8>),
    /// the challenge bytes of one squeeze of the same run
    Challenge(Vec<u8>),
    /// the result of a failed plain check
    Failed,
    /// the result of a passed plain check, with its check count
    Success(CheckCount),
}
