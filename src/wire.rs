// SPDX-License-Identifier: Apache-2.0

//! The canonical wire bytes the log runtime hashes and reads
//!
//! The serde module frames [the entry](crate::Entry), [the op](crate::Op),
//! [the value](crate::Value), [the binding](crate::LockBinding), and
//! [`Log`] in the canonical multiformats sigil frames, whose bytes the
//! known-answer vectors pin. The helpers of this module name the byte
//! forms the runtime touches on its own: the container wire the lock
//! addresses hash and the VLAD commit signs. The entry and log links
//! carry CIDs, whose canonical multiformats bytes the
//! [`multi-cid`](multi_cid) multiformats form encodes and decodes.
//!
//! [`Entry`]: crate::Entry
//! [`Log`]: crate::Log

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

/// the VLAD builder of the log: the multi-vlad builder over the address
/// digest codec of the build
///
/// The verification rebuilds the VLAD of a log from the identity commit
/// the genesis entry carries, under [the address digest
/// codec](crate::entry::ADDRESS_DIGEST_CODEC) of the build, so a VLAD
/// minted under another commit digest codec names no log this build
/// verifies. Every VLAD of a log mints through this builder, or through
/// the genesis ceremony, which uses it.
#[must_use]
pub fn vlad_builder() -> multi_vlad::Builder {
    multi_vlad::Builder::default().with_commit_codec(crate::entry::ADDRESS_DIGEST_CODEC)
}
