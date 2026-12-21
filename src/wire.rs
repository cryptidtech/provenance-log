// SPDX-License-Identifier: Apache-2.0

//! The canonical wire bytes the log runtime hashes and reads
//!
//! The serde module frames [the entry](crate::Entry), [the op](crate::Op),
//! [the value](crate::Value), [the binding](crate::LockBinding), and
//! [`Log`] in the canonical multiformats sigil frames, whose bytes the
//! known-answer vectors pin. The helpers of this module name those byte
//! forms where the runtime touches them: the container wire the lock
//! addresses hash and the VLAD commits sign, the link frames of an entry
//! or a log, and the null link of a genesis entry.
//!
//! [`Entry`]: crate::Entry
//! [`Log`]: crate::Log

use multi_hash::Multihash;
use multi_trait::TryDecodeFrom as _;

use crate::error::Error;
use crate::proof::Multiproof;

/// the canonical wire bytes of one container: the frame the VLAD
/// commit signs, the lock addresses hash, and the lock rides carry
#[must_use]
pub fn container_wire(container: &Multiproof) -> Vec<u8> {
    container.encode()
}

/// the message bytes of the VLAD that commits one container
///
/// The front of the message is the sigil header the container-form
/// check of the VLAD reads, and the container frame rides behind it,
/// so the combined-signature check of a genesis entry binds the same
/// canonical bytes [the container wire](container_wire) carries.
#[must_use]
pub fn vlad_message_bytes(container: &Multiproof) -> Vec<u8> {
    container.encode()
}

/// the frame bytes of one entry or log link, the canonical multiformats
/// encoding of the multihash
#[must_use]
pub(crate) fn link_bytes(link: &Multihash) -> Vec<u8> {
    Vec::from(link)
}

/// the byte form of the null link: the frame bytes of the null multihash
#[must_use]
pub(crate) fn null_link() -> Vec<u8> {
    Vec::from(&Multihash::default())
}

/// the multihash of one link frame, and the bytes after it
///
/// The multiformats frame decodes sequentially, and the readable
/// serializer of the serde form reads the ride links alone.
///
/// # Errors
///
/// Reports the multihash rejection for a frame that decodes no
/// multihash.
pub(crate) fn parse_link(bytes: &[u8]) -> Result<(Multihash, &[u8]), Error> {
    Ok(Multihash::try_decode_from(bytes)?)
}
