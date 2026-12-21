// SPDX-License-Identifier: Apache-2.0

//! The multiformats wire form of [`Log`]
//!
//! Present only with the `multiformats` feature. One multiformats log
//! is the varuint of the
//! [the provenance-log-entry codec](multi_codec::Codec::ProvenanceLogEntry)
//! code, then the version, the VLAD, the framed foot link, the framed
//! head link, and the entries, in the link order of the map. The
//! framing code of this module is the wire the known-answer vectors
//! pin, and it moves here out of the core type file untouched.

use crate::entry::{Entry, SIGIL};
use crate::error::LogError;
use crate::limits::MAX_ENTRIES_PER_LOG;
use crate::log::Entries;
use crate::types::Version;
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_trait::Null as _;
use multi_trait::{EncodeIntoBuffer, TryDecodeFrom};
use multi_util::Varuint;
use multi_vlad::Vlad;

/// the complete canonical wire of the log into one buffer
///
/// The links and the VLAD frame per the form of the log, and the
/// entries frame per their own form.
pub fn encode_into_buffer(log: &crate::log::Log, v: &mut Vec<u8>) {
    let form = log.form;
    // add in the provenance log sigil
    u64::from(SIGIL).encode_into_buffer(v);
    // add in the version
    Varuint(log.version.as_u64()).encode_into_buffer(v);
    // add in the vlad
    v.extend_from_slice(&form.vlad_bytes(&log.vlad));
    // add in the foot link, the canonical multihash encoding
    v.extend_from_slice(&form.link_bytes(&log.foot));
    // add in the head link, the canonical multihash encoding
    v.extend_from_slice(&form.link_bytes(&log.head));
    // add in the entry count
    Varuint(log.entries.len()).encode_into_buffer(v);
    // add in the entries, in the ascending link order of the map
    log.entries.iter().for_each(|(link, entry)| {
        v.extend_from_slice(&form.link_bytes(link));
        entry.encode_into_buffer(v);
    });
}

/// the decoded log of one canonical multiformats log wire, and the
/// bytes after it
///
/// # Errors
///
/// Reports the log framing, the cap, and the duplicate-entry
/// rejections of the wire.
pub fn parse(bytes: &[u8]) -> Result<(crate::log::Log, &[u8]), crate::Error> {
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
        crate::log::Log {
            form: crate::wire::WireForm::Multiformats,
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
