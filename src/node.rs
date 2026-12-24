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
use multi_trait::TryDecodeFrom as _;
use multi_util::CodecInfo as _;
use std::fmt;

/// the digest byte count of one lock address
const LOCK_ADDRESS_DIGEST_LEN: usize = 64;

/// the prefix byte count of one lock address: the multihash carries the
/// codec id and the digest length as the two leading octets
const LOCK_ADDRESS_PREFIX_LEN: usize = 2;

/// the total byte count of one lock address
const LOCK_ADDRESS_LEN: usize = LOCK_ADDRESS_PREFIX_LEN + LOCK_ADDRESS_DIGEST_LEN;

/// the multihash codec of one lock address digest
///
/// The digest of the canonical lock bytes carries this hashing codec:
/// the 64-byte blake3 output under the default build, and the SHA2-512
/// digest under the `fips` build.
#[cfg(feature = "fips")]
const LOCK_ADDRESS_HASH_CODEC: Codec = Codec::Sha2512;
#[cfg(not(feature = "fips"))]
const LOCK_ADDRESS_HASH_CODEC: Codec = Codec::Blake3;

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
        let mut builder = Builder::new(LOCK_ADDRESS_HASH_CODEC)?;
        builder.update(canonical);
        builder.try_build()
    }
    #[cfg(not(feature = "fips"))]
    {
        let mut builder = Builder::new(LOCK_ADDRESS_HASH_CODEC)?;
        builder.update(canonical);
        builder.output_len(LOCK_ADDRESS_DIGEST_LEN);
        builder.try_build()
    }
}

/// the complete multihash of one address byte form, or not
///
/// The address bytes carry exactly one multihash: the prefix codec of
/// the build's lock digest, a 64-byte digest, and no bytes behind the
/// multihash and no framing that re-encodes to other bytes, so every
/// accepted form is the canonical one the [digest](LockAddress::digest)
/// and [the container forms](LockAddress::of_lock) write.
fn address_multihash(address: &[u8]) -> Option<Multihash> {
    let (multihash, rest) = Multihash::try_decode_from(address).ok()?;
    if !rest.is_empty()
        || multihash.codec() != LOCK_ADDRESS_HASH_CODEC
        || multihash.as_ref().len() != LOCK_ADDRESS_DIGEST_LEN
        || Vec::from(&multihash) != address
    {
        return None;
    }
    Some(multihash)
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
        Self(Vec::from(&lock_multihash(canonical).unwrap_or_default()))
    }

    /// the address of one verifiable lock container
    ///
    /// The digest runs over the canonical container bytes, so one
    /// container always carries one address.
    ///
    /// # Errors
    ///
    /// Reports [`OpError::InvalidEncoding`] when the multihash of the
    /// canonical lock bytes rejects.
    pub fn of_lock(lock: &Multiproof) -> Result<Self, OpError> {
        let canonical = lock.encode();
        let mh = lock_multihash(&canonical).map_err(|why| OpError::InvalidEncoding {
            reason: format!("the lock multihash rejected: {why}"),
        })?;
        Ok(Self(Vec::from(&mh)))
    }

    /// the address of one byte sequence of the address form, or not
    ///
    /// The bytes must decode as one complete multihash whose prefix
    /// codec is the build's lock hash codec, whose digest carries the
    /// 64-byte address length, and whose framing re-encodes to the same
    /// bytes: the byte form the address construction accepts is the
    /// canonical one.
    fn from_bytes(address: Vec<u8>) -> Option<Self> {
        if address.len() != LOCK_ADDRESS_LEN {
            return None;
        }
        address_multihash(&address).map(|_| Self(address))
    }

    /// the multihash of the address bytes
    ///
    /// The address carries one complete multihash: the prefix codec of
    /// the build's lock digest, and the 64-byte digest. The accessor
    /// decodes the framing, and a rejection reports the degenerate
    /// fallback form of the infallible [digest](Self::digest): every
    /// byte-accepting construction validates the multihash form at the
    /// accept, so an address whose bytes decode carries the form.
    ///
    /// # Errors
    ///
    /// Reports [`OpError::InvalidEncoding`] when the multihash framing
    /// of the address bytes rejects.
    pub fn multihash(&self) -> Result<Multihash, OpError> {
        address_multihash(&self.0).ok_or_else(|| OpError::InvalidEncoding {
            reason: "the address bytes carry no lock multihash form".to_owned(),
        })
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
    /// The inverse of [`LockAddress::hex`]: the name must decode to the
    /// 66-byte canonical multihash form of the address.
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
    use super::{LOCK_ADDRESS_DIGEST_LEN, LOCK_ADDRESS_HASH_CODEC, LOCK_ADDRESS_LEN, LockAddress};
    use crate::engine::LockInstruction;
    use crate::proof::{Family, Purpose};
    use multi_proof::{Builder, PublicValue};
    use multi_transcript::ValueIndex;
    use multi_util::CodecInfo as _;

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
        let canonical = crate::wire::container_wire(&container);
        let direct = LockAddress::digest(&canonical);
        // the fallible surface carries the same address on the run
        assert_eq!(
            LockAddress::of_lock(&container).unwrap().as_bytes(),
            direct.as_bytes()
        );
    }

    #[test]
    fn test_address_multihash_carries_the_build_lock_codec() {
        let address = LockAddress::digest(b"abc");
        // the accessor reads the multihash the digest framed
        let multihash = address.multihash().expect("the address multihash decodes");
        assert_eq!(multihash.codec(), LOCK_ADDRESS_HASH_CODEC);
        assert_eq!(multihash.as_ref().len(), LOCK_ADDRESS_DIGEST_LEN);
        // the byte-decoding paths accept the same canonical bytes
        let hex = address.hex();
        assert_eq!(LockAddress::from_hex(&hex), Some(address));
    }

    #[test]
    fn test_address_bytes_reject_the_foreign_multihash_form() {
        // one multihash over the foreign hashing codec carries the same
        // digest length, and the address form of it still rejects
        #[cfg(feature = "fips")]
        let foreign_codec = multi_codec::Codec::Blake3;
        #[cfg(not(feature = "fips"))]
        let foreign_codec = multi_codec::Codec::Sha2512;
        let mut builder = multi_hash::Builder::new(foreign_codec).expect("the hash codec resolves");
        builder.update([7u8; 32]);
        builder.output_len(LOCK_ADDRESS_DIGEST_LEN);
        let foreign = builder.try_build().expect("the foreign multihash builds");
        assert_eq!(
            LockAddress::from_bytes(Vec::from(&foreign)),
            None,
            "the foreign codec rejects"
        );
        // the address byte form that one digest byte truncates rejects
        let address = LockAddress::digest(b"abc");
        let short = address.as_bytes()[..LOCK_ADDRESS_LEN - 1].to_vec();
        assert_eq!(LockAddress::from_bytes(short), None);
        // an address carried over the foreign bytes reports the
        // rejection the accessor holds, and the accepted form keeps its
        // multihash
        let degenerate = LockAddress(Vec::from(&foreign));
        assert!(matches!(
            degenerate.multihash(),
            Err(crate::error::OpError::InvalidEncoding { .. })
        ));
        assert!(address.multihash().is_ok());
    }
}
