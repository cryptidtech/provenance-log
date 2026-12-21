// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of [`Log`]
//!
//! Present only with the `vbare` feature. One sealed log is the schema
//! version as a little-endian `u16` of two bytes, and then the BARE
//! body of the `log` schema: the version, the sealed bytes of the
//! VLAD, the sealed bytes of the foot and head links, and one record
//! per entry, whose link carries the sealed bytes of the entry link
//! and whose entry carries the sealed bytes of the entry, in the
//! ascending link order of the entry map.

use ::vbare::{DecodeError, Encode};
use multi_hash::Multihash;
use multi_trait::Null as _;
use multi_util::serde::vbare::{VbareValue as _, WireError};
use multi_vlad::Vlad;

use crate::entry::Entry;
use crate::limits::MAX_ENTRIES_PER_LOG;
use crate::log::{Entries, Log};
use crate::types::Version;

use super::{LogVersioned, SCHEMA_VERSION, Versioned as _, log_v1};

/// the sealed VBARE bytes of one log
///
/// The link of one record is the sealed bytes of the multihash of the
/// entry map, whose digest the entry wire carries: the record links,
/// whose digests the entry address rule fixes, ride their own sealed
/// bytes, so the vbare log of an entry carries the same links in the
/// vbare-only build and the both-forms build.
pub fn seal(log: &Log) -> Vec<u8> {
    let body = log_v1::Log {
        version: log.version.as_u64(),
        vlad: multi_util::serde::vbare::VbareValue::seal(&log.vlad).into(),
        foot: multi_util::serde::vbare::VbareValue::seal(&log.foot).into(),
        head: multi_util::serde::vbare::VbareValue::seal(&log.head).into(),
        entries: log
            .entries
            .iter()
            .map(|(link, entry)| log_v1::LogRecord {
                link: multi_util::serde::vbare::VbareValue::seal(link).into(),
                entry: multi_util::serde::vbare::VbareValue::seal(entry).into(),
            })
            .collect(),
    };
    let mut sealed = Vec::with_capacity(LogVersioned::sealed_len(&body));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    body.encode(&mut sealed);
    sealed
}

/// the core log of one sealed VBARE message, which carries exactly the
/// message
///
/// # Errors
///
/// Reports the version, the VLAD rule, the cap of the entries, the
/// sealed forms of the nested types, and the duplicate-entry rule.
pub fn open(bytes: &[u8]) -> Result<Log, WireError> {
    let body = LogVersioned::decode(::vbare::Bytes::copy_from_slice(bytes))?;
    let version = Version::new(body.version);
    if !version.is_supported() {
        return Err(rejected(format!(
            "the log version {} is not the current version",
            body.version
        )));
    }
    // the vlad, which the log rules hold to a real identifier
    let vlad = Vlad::open(&body.vlad)?;
    if vlad.is_null() {
        return Err(rejected("the log carries the null vlad"));
    }
    let foot = Multihash::open(&body.foot)?;
    let head = Multihash::open(&body.head)?;
    if body.entries.len() > MAX_ENTRIES_PER_LOG {
        return Err(rejected(format!(
            "the log carries {} entries against the cap of {MAX_ENTRIES_PER_LOG}",
            body.entries.len()
        )));
    }
    let mut entries = Entries::new();
    for record in &body.entries {
        let link = Multihash::open(&record.link)?;
        let entry = Entry::open(&record.entry)?;
        if entries.insert(link, entry).is_some() {
            return Err(rejected(
                "the log carries the same entry link on two records",
            ));
        }
    }
    Ok(Log {
        form: crate::wire::WireForm::Vbare,
        version,
        vlad,
        foot,
        head,
        entries,
        consumed_one_time: Vec::new(),
    })
}

/// the rejection of one body rule of the sealed form
fn rejected(detail: impl std::fmt::Display) -> WireError {
    WireError::Decode(DecodeError::conversion(anyhow::anyhow!("{detail}")))
}
