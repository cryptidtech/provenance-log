// SPDX-License-Identifier: Apache-2.0

//! The content addresses of the lock containers
//!
//! A lock address ([lock address](crate::node::LockAddress)) is the 66-byte multihash digest of
//! one canonical lock byte sequence. The resolver of the run context
//! ([`crate::context`]) matches a public value of the
//! `/locks/<hex>` name form against the addresses of the carried
//! containers, and the fork rule of the ladder ranks the candidates of
//! one competition through the same address form.

use crate::error::OpError;
use crate::proof::Multiproof;
use multi_codec::Codec;
use multi_hash::{Builder, Multihash};
#[cfg(not(feature = "multiformats"))]
use multi_util::CodecInfo as _;
use std::fmt;

/// the digest byte count of one lock address
const LOCK_ADDRESS_DIGEST_LEN: usize = 64;

/// the prefix byte count of one lock address: the multihash carries the
/// codec id and the digest length as the two leading octets
const LOCK_ADDRESS_PREFIX_LEN: usize = 2;

/// the total byte count of one lock address
const LOCK_ADDRESS_LEN: usize = LOCK_ADDRESS_PREFIX_LEN + LOCK_ADDRESS_DIGEST_LEN;

/// the lowercase hex digit table of the address name form
const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

/// the digest of the canonical lock bytes: a 66-byte multihash
///
/// The address carries the full multihash framing: the two prefix octets
/// name the codec and the 64-byte output length, and the digest is the
/// 64-byte blake3 output of the bytes under the default build and the
/// SHA2-512 digest under the `fips` build.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockAddress(Vec<u8>);

/// the multihash of one canonical lock byte sequence
///
/// The builder validates the 64-byte output before the squeeze on both
/// codecs the builds of this crate select. A rejection can only name a
/// hash-family feature set outside the dependency graph of this crate,
/// so the infallible [`LockAddress::digest`] reports such a rejection
/// visibly through the framing of the null multihash instead of a wrong
/// digest of the same framing.
///
/// # Errors
///
/// Returns the multihash rejection of the builder.
fn lock_multihash(canonical: &[u8]) -> Result<Multihash, multi_hash::Error> {
    #[cfg(feature = "fips")]
    {
        let mut builder = Builder::new(Codec::Sha2512)?;
        builder.update(canonical);
        builder.try_build()
    }
    #[cfg(not(feature = "fips"))]
    {
        let mut builder = Builder::new(Codec::Blake3)?;
        builder.update(canonical);
        builder.output_len(LOCK_ADDRESS_DIGEST_LEN);
        builder.try_build()
    }
}

/// the full multihash framing of one digest
///
/// The framing carries the codec varuint, the digest length varuint,
/// and the digest bytes, the byte form the multiformats module of
/// multi-hash produces, so the address holds the same framing in every
/// form of the build.
fn framed_bytes(multihash: &Multihash) -> Vec<u8> {
    #[cfg(feature = "multiformats")]
    return Vec::from(multihash);
    #[cfg(not(feature = "multiformats"))]
    {
        use multi_trait::EncodeIntoBuffer as _;
        let bytes = multihash.as_ref();
        let mut out = Vec::with_capacity(4 + bytes.len());
        u64::from(multihash.codec()).encode_into_buffer(&mut out);
        u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .encode_into_buffer(&mut out);
        out.extend_from_slice(bytes);
        out
    }
}

impl LockAddress {
    /// the address of one canonical lock byte sequence
    ///
    /// The digest runs through blake3 at the 64-byte output under the
    /// default build and through SHA2-512 under the `fips` build, so the
    /// address carries the two multihash prefix octets and a 64-byte
    /// digest, 66 bytes in total.
    #[must_use]
    pub fn digest(canonical: &[u8]) -> Self {
        // The two codecs above validate the 64-byte output on the builder
        // path, so the fallback framing of this step names a build form
        // the tests of this module reject loudly: its byte length falls
        // out of the 66-byte address form, and every consumer of the
        // address bytes validates the length.
        Self(framed_bytes(&lock_multihash(canonical).unwrap_or_default()))
    }

    /// the address of one verifiable lock container, in the wire form
    ///
    /// The digest runs over the canonical container bytes of the form,
    /// so one container carries one address per form: the address of a
    /// vbare log's lock hashes the sealed bytes, and the address of the
    /// same container in a multiformats log hashes the multiformats
    /// frame.
    ///
    /// # Errors
    ///
    /// Reports [`OpError::InvalidEncoding`] when the multihash of the
    /// canonical lock bytes rejects.
    pub fn of_lock(lock: &Multiproof, form: crate::wire::WireForm) -> Result<Self, OpError> {
        let canonical = form
            .container_wire(lock)
            .map_err(|why| OpError::InvalidEncoding {
                reason: format!("the lock container does not wire: {why}"),
            })?;
        let mh = lock_multihash(&canonical).map_err(|why| OpError::InvalidEncoding {
            reason: format!("the lock multihash rejected: {why}"),
        })?;
        Ok(Self(framed_bytes(&mh)))
    }

    /// the address of one byte sequence of the address length, or not
    fn from_bytes(address: Vec<u8>) -> Option<Self> {
        if address.len() == LOCK_ADDRESS_LEN {
            Some(Self(address))
        } else {
            None
        }
    }

    /// the complete address bytes
    ///
    /// The form is one multihash: the two prefix octets and the 64-byte
    /// digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// the 64 digest bytes after the multihash prefix
    #[must_use]
    pub fn digest_bytes(&self) -> &[u8] {
        &self.0[LOCK_ADDRESS_PREFIX_LEN..]
    }

    /// the lowercase hex of the address bytes: the `/locks/` name form
    #[must_use]
    pub fn hex(&self) -> String {
        let mut out = String::with_capacity(self.0.len() * 2);
        for byte in &self.0 {
            out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// the address of one lowercase or uppercase hex name, or not
    ///
    /// The inverse of [`LockAddress::hex`]: the name must decode to
    /// exactly 66 bytes.
    #[must_use]
    pub fn from_hex(hex: &str) -> Option<Self> {
        let bytes = hex.as_bytes();
        if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
            return None;
        }
        let mut address = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.as_chunks::<2>().0 {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            address.push(u8::try_from(high * 16 + low).ok()?);
        }
        Self::from_bytes(address)
    }
}

impl fmt::Display for LockAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

impl fmt::Debug for LockAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

#[cfg(test)]
mod tests {
    use super::LockAddress;
    use crate::engine::LockInstruction;
    use crate::proof::{Family, Purpose};
    use multi_proof::{Builder, PublicValue};
    use multi_transcript::ValueIndex;

    /// a small container of the log purpose, for the lock digest
    fn container() -> crate::proof::Multiproof {
        Builder::<Purpose, Family, crate::engine::PlogEngine>::engine(
            Purpose::EventAuthorization,
            Family::Signature,
        )
        .public_values(vec![
            PublicValue::Bytes(b"entry".to_vec()),
            PublicValue::Bytes(b"sign-message".to_vec()),
            PublicValue::Bytes(b"c".to_vec()),
            PublicValue::Bytes(vec![0x07; 16]),
        ])
        .verifier(vec![
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(2)),
            LockInstruction::Push(ValueIndex::new(3)),
            LockInstruction::CheckDetachedSignature,
        ])
        .try_build()
        .unwrap()
    }

    #[test]
    fn test_address_digest_carries_the_66_byte_form() {
        let address = LockAddress::digest(b"abc");
        assert_eq!(address.as_bytes().len(), 66);
        assert_eq!(address.digest_bytes().len(), 64);
        assert_eq!(address.digest_bytes(), &address.as_bytes()[2..]);
    }

    #[test]
    fn test_address_hex_round_trip() {
        let address = LockAddress::digest(b"test lock 1");
        let name = address.hex();
        assert_eq!(name.len(), 132);
        assert_eq!(LockAddress::from_hex(&name), Some(address.clone()));
        assert_eq!(address.to_string(), name);
        assert_eq!(format!("{address:?}"), name);
        // the uppercase form decodes, and short and odd forms reject
        assert!(LockAddress::from_hex(&name.to_uppercase()).is_some());
        assert!(LockAddress::from_hex("").is_none());
        assert!(LockAddress::from_hex("de").is_none());
        assert!(LockAddress::from_hex(&name[..130]).is_none());
        assert!(LockAddress::from_hex(&name[..131]).is_none());
    }

    #[test]
    fn test_of_lock_digest_matches_the_canonical_bytes() {
        let container = container();
        #[cfg(feature = "multiformats")]
        {
            let canonical = crate::wire::WireForm::Multiformats
                .container_wire(&container)
                .expect("the container of the test wires");
            let direct = LockAddress::digest(&canonical);
            // the fallible surface carries the same address on the run
            assert_eq!(
                LockAddress::of_lock(&container, crate::wire::WireForm::Multiformats)
                    .unwrap()
                    .as_bytes(),
                direct.as_bytes()
            );
        }
        #[cfg(feature = "vbare")]
        {
            let canonical = crate::wire::WireForm::Vbare
                .container_wire(&container)
                .expect("the container of the test wires");
            let direct = LockAddress::digest(&canonical);
            // the fallible surface carries the same address on the run
            assert_eq!(
                LockAddress::of_lock(&container, crate::wire::WireForm::Vbare)
                    .unwrap()
                    .as_bytes(),
                direct.as_bytes()
            );
        }
    }
}
