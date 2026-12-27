// SPDX-License-Identifier: Apache-2.0

//! The multiformats form of [`Log`]
//!
//! One multiformats log
//! is the varuint of the
//! [the provenance-log-entry codec](multi_codec::Codec::ProvenanceLogEntry)
//! code, then the version, the VLAD, the foot link CID, the
//! head link CID, and the entries, in the link order of the map. The
//! framing code of this module is the wire the known-answer vectors
//! pin, and it moves here out of the core type file untouched.

use crate::entry::SIGIL;
use crate::error::LogError;
use crate::limits::MAX_ENTRIES_PER_LOG;
use crate::log::Entries;
use crate::types::Version;
use multi_cid::Cid;
use multi_codec::Codec;
use multi_trait::Null as _;
use multi_trait::{EncodeInto as _, EncodeIntoBuffer, TryDecodeFrom};
use multi_util::Varuint;
use multi_vlad::Vlad;

/// the complete canonical wire of the log into one buffer
///
/// The links frame per the canonical CID encoding, and the
/// entries frame through the canonical entry encoding.
pub fn encode_into_buffer(log: &crate::log::Log, v: &mut Vec<u8>) {
    // add in the provenance log sigil
    u64::from(SIGIL).encode_into_buffer(v);
    // add in the version
    Varuint(log.version.as_u64()).encode_into_buffer(v);
    // add in the vlad
    v.extend_from_slice(&log.vlad.encode_into());
    // add in the foot link, the canonical CID encoding
    log.foot.encode_into_buffer(v);
    // add in the head link, the canonical CID encoding
    log.head.encode_into_buffer(v);
    // add in the entry count
    Varuint(log.entries.len()).encode_into_buffer(v);
    // add in the entries, in the ascending link order of the map
    log.entries.iter().for_each(|(link, entry)| {
        link.encode_into_buffer(v);
        entry.encode_into_buffer(v);
    });
}

/// the decoded log of one canonical multiformats log wire, and the
/// bytes after it
///
/// # Errors
///
/// Reports the log framing, the cap, and the canonical-entry-order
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
    let (foot, ptr) = Cid::try_decode_from(ptr)?;
    // decode the head link
    let (head, ptr) = Cid::try_decode_from(ptr)?;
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
        let mut previous: Option<Cid> = None;
        for _ in 0..*num_entries {
            let (link, entry_ptr) = Cid::try_decode_from(p)?;
            // the canonical entry order of the map is the ascending
            // link order: the wire carries the entries in the order
            // the map iterates, so a link at or below the link before
            // it rejects with the order rejection
            if let Some(previous) = &previous
                && &link <= previous
            {
                return Err(LogError::UnorderedLinks.into());
            }
            previous = Some(link.clone());
            // the framed form of the entry: the complete decode of one
            // entry frame, whose remainder carries the next entry
            let (entry, entry_ptr) = crate::serde::multiformats::entry::parse(entry_ptr)?;
            entries.insert(link, entry);
            p = entry_ptr;
        }
        (entries, p)
    };
    let mut decoded = crate::log::Log {
        version,
        vlad,
        foot,
        head,
        entries,
        consumed_one_time: Vec::new(),
        verified_chain: None,
    };
    decoded.rebuild_one_time_record()?;
    Ok((decoded, ptr))
}
