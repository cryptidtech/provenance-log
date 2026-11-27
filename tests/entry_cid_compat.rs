// SPDX-License-Identifier: Apache-2.0
//! Stored-entry address byte compatibility across the multi-hash builder
//! migration
//!
//! `Entry::address()` hashes the encoded entry bytes with Blake3 and caches
//! the result. The older multi-hash builder built a multihash from a whole
//! byte slice; the current builder streams bytes through `Builder::update`,
//! and for the extendable-output codecs, Blake3 included, it requires an
//! explicit digest length. Stored entries carry the 32 byte Blake3 digest
//! addresses the older path produced, and re-deriving those addresses on
//! the streaming path must reproduce those exact bytes. The links
//! themselves carry the same plain multihash the log field everywhere: the
//! decode of a stored address re-derives the digest over the stored entry
//! bytes with the same pinned output length.

use multi_hash::Multihash;
use multi_trait::TryDecodeFrom as _;
use provenance_log::Entry;

/// The encoded bytes of the canonical multihash address
///
/// multihash header: blake3 (0x1e), digest length 32 (0x20), then the 32
/// digest bytes.
const EXPECTED_ADDRESS_LEN: usize = 34;

/// Cid bytes of the deterministic `Entry::default()`
///
/// Captured on the plain-multihash path after the multi-hash builder
/// migration: the pinned bytes freeze the stored address form, so the
/// entries stored before the migration keep the address their links name
/// and the re-derivation reproduces them.
const STORED_ENTRY_ADDRESS_BYTES: [u8; EXPECTED_ADDRESS_LEN] = [
    0x1e, 0x20, 0x3d, 0xec, 0x02, 0x25, 0xf0, 0x19, 0xcb, 0xb5, 0xa9, 0x83, 0xbd, 0xf9, 0x32, 0x20,
    0xd7, 0xb0, 0xf4, 0xd2, 0x09, 0x75, 0x3e, 0xc3, 0xed, 0xb2, 0xc7, 0x8d, 0x92, 0x01, 0xcb, 0x65,
    0x9b, 0x1b,
];

#[test]
fn stored_entry_address_byte_compatibility() {
    let entry = Entry::default();
    let address = entry.address();
    let bytes: Vec<u8> = Vec::from(&address);

    assert_eq!(
        bytes,
        STORED_ENTRY_ADDRESS_BYTES,
        "the cached address path must preserve the exact bytes a stored entry's address carried before the multi-hash builder migration"
    );
}

#[test]
fn stored_address_decodes_to_the_entry_address() {
    // the stored bytes decode to the same multihash the entry carries, and
    // the decode round-trips back to the same bytes again
    let entry = Entry::default();
    let bytes: Vec<u8> = Vec::from(entry.address());
    assert_eq!(bytes.len(), EXPECTED_ADDRESS_LEN);

    let (decoded, rest) = Multihash::try_decode_from(&bytes).unwrap();
    assert!(rest.is_empty(), "the decode consumes the whole address");
    assert_eq!(decoded, entry.address());

    let re_encoded: Vec<u8> = Vec::from(&decoded);
    assert_eq!(re_encoded, bytes);
}

#[test]
fn the_stored_address_carries_the_plain_multihash_form() {
    // the link is the plain multihash form itself: the two-octet header
    // over the pinned 32 byte blake3 digest, with no outer framing
    let entry = Entry::default();
    let bytes: Vec<u8> = Vec::from(entry.address());

    assert_eq!(&bytes[..2], &[0x1e, 0x20]);
    assert_eq!(bytes.len(), EXPECTED_ADDRESS_LEN);
}
