// SPDX-License-Identifier: Apache-2.0

//! The signature glue of the provider
//!
//! The glue owns the Multisig framing the provider's signature methods
//! share: the framing the check methods decode and canonically
//! re-encode, the pairing table between a signature codec and the public
//! key codecs its algorithm accepts, the low-`s` bound the ECDSA codecs
//! enforce on the verify side and normalize on the sign side, the leaf
//! index a stateful signature consumes, and the map from a held key's
//! codec to the signing codec the provider derives. The cryptographic
//! verify and sign themselves ride the multi-key views the provider
//! dispatches over.
//!
//! ## Curve orders
//!
//! The low-`s` bound keeps its curve orders as big-endian byte arrays. A
//! signature component `s` is in the lower half exactly when
//! `1 <= s <= n/2`, the comparison the underlying crates apply (`s >
//! n >> 1` is high). The constants are the verified P-256, P-384, and
//! P-521 orders (NIST SP 800-186) and the secp256k1 order (SECG SEC 2),
//! each shifted right by one bit.

use multi_codec::Codec;
use multi_key::error::VerifyError;
use multi_key::{Multikey, ViewBuilder as KeyViewBuilder};
use multi_sig::ViewBuilder as MultisigViewBuilder;
use multi_sig::{AttrId, Multisig};
use multi_trait::TryDecodeFrom;
use multi_util::CodecInfo;

use super::ProviderError;

/// the lower half of the P-256 curve order
pub const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// the lower half of the P-384 curve order
pub const P384_HALF_ORDER: [u8; 48] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
];

/// the lower half of the P-521 curve order
pub const P521_HALF_ORDER: [u8; 66] = [
    0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xfd, 0x28, 0xc3, 0x43, 0xc1, 0xdf, 0x97, 0xcb, 0x35, 0xbf, 0xe6, 0x00, 0xa4, 0x7b, 0x84,
    0xd2, 0xe8, 0x1d, 0xda, 0xe4, 0xdc, 0x44, 0xce, 0x23, 0xd7, 0x5d, 0xb7, 0xdb, 0x8f, 0x48, 0x9c,
    0x32, 0x04,
];

/// the full curve order of P-256, the minuend of the sign-side low-`s`
/// normalization (`s' = n - s`)
pub const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// the full curve order of P-384
pub const P384_ORDER: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// the full curve order of P-521
pub const P521_ORDER: [u8; 66] = [
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xfa, 0x51, 0x86, 0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09,
    0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f, 0xb7, 0x1e, 0x91, 0x38,
    0x64, 0x09,
];

/// the lower half of the secp256k1 curve order
pub const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// the full curve order of secp256k1
pub const SECP256K1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// whether the signature codec consumes a leaf per signature: the XMSS and
/// Lamport-Merkle codecs
#[must_use]
pub const fn is_stateful_codec(codec: Codec) -> bool {
    matches!(
        codec,
        Codec::XmssSha210256Msig
            | Codec::XmssSha216256Msig
            | Codec::XmssSha220256Msig
            | Codec::LamportMerkleSha3512Sig
            | Codec::LamportMerkleSha3384Sig
            | Codec::LamportMerkleSha3256Sig
            | Codec::LamportMerkleSha2512Sig
            | Codec::LamportMerkleSha2384Sig
            | Codec::LamportMerkleSha2256Sig
            | Codec::LamportMerkleBlake2B512Sig
            | Codec::LamportMerkleBlake2S256Sig
            | Codec::LamportMerkleBlake3256Sig
            | Codec::LamportMerkleBlake3512Sig
            | Codec::LamportMerkleShake128Sig
            | Codec::LamportMerkleShake256Sig
    )
}

/// the public-key codecs the signature codec's signing algorithm accepts
///
/// The exact codec the algorithm signs for, or the codec family for RSA:
/// every RSA size signs RSASSA-PKCS1-v1_5 over SHA-256 (`rs256-msig`),
/// while every other algorithm is one public-key codec. Codecs outside
/// the registered signature suites map to an empty list, which reports
/// [`ProviderError::CodecNotRegistered`] at the pairing consult.
#[must_use]
pub const fn acceptable_key_codecs(proof: Codec) -> &'static [Codec] {
    match proof {
        Codec::XmssSha210256Msig => &[Codec::XmssSha210256Pub],
        Codec::XmssSha216256Msig => &[Codec::XmssSha216256Pub],
        Codec::XmssSha220256Msig => &[Codec::XmssSha220256Pub],
        Codec::MlDsa65Msig => &[Codec::MlDsa65Pub],
        Codec::MlDsa87Msig => &[Codec::MlDsa87Pub],
        Codec::SlhDsaSha2128FMsig => &[Codec::SlhDsaSha2128FPub],
        Codec::SlhDsaSha2128SMsig => &[Codec::SlhDsaSha2128SPub],
        Codec::SlhDsaSha2192FMsig => &[Codec::SlhDsaSha2192FPub],
        Codec::SlhDsaSha2192SMsig => &[Codec::SlhDsaSha2192SPub],
        Codec::SlhDsaSha2256FMsig => &[Codec::SlhDsaSha2256FPub],
        Codec::SlhDsaSha2256SMsig => &[Codec::SlhDsaSha2256SPub],
        Codec::SlhDsaShake128FMsig => &[Codec::SlhDsaShake128FPub],
        Codec::SlhDsaShake128SMsig => &[Codec::SlhDsaShake128SPub],
        Codec::SlhDsaShake192FMsig => &[Codec::SlhDsaShake192FPub],
        Codec::SlhDsaShake192SMsig => &[Codec::SlhDsaShake192SPub],
        Codec::SlhDsaShake256FMsig => &[Codec::SlhDsaShake256FPub],
        Codec::SlhDsaShake256SMsig => &[Codec::SlhDsaShake256SPub],
        Codec::Mayo1Msig => &[Codec::Mayo1Pub],
        Codec::Mayo3Msig => &[Codec::Mayo3Pub],
        Codec::Mayo5Msig => &[Codec::Mayo5Pub],
        Codec::FnDsa512Msig => &[Codec::FnDsa512Pub],
        Codec::FnDsa1024Msig => &[Codec::FnDsa1024Pub],
        Codec::LamportMerkleSha3512Sig => &[Codec::LamportMerkleSha3512Pub],
        Codec::LamportMerkleSha3384Sig => &[Codec::LamportMerkleSha3384Pub],
        Codec::LamportMerkleSha3256Sig => &[Codec::LamportMerkleSha3256Pub],
        Codec::LamportMerkleSha2512Sig => &[Codec::LamportMerkleSha2512Pub],
        Codec::LamportMerkleSha2384Sig => &[Codec::LamportMerkleSha2384Pub],
        Codec::LamportMerkleSha2256Sig => &[Codec::LamportMerkleSha2256Pub],
        Codec::LamportMerkleBlake2B512Sig => &[Codec::LamportMerkleBlake2B512Pub],
        Codec::LamportMerkleBlake2S256Sig => &[Codec::LamportMerkleBlake2S256Pub],
        Codec::LamportMerkleBlake3256Sig => &[Codec::LamportMerkleBlake3256Pub],
        Codec::LamportMerkleBlake3512Sig => &[Codec::LamportMerkleBlake3512Pub],
        Codec::LamportMerkleShake128Sig => &[Codec::LamportMerkleShake128Pub],
        Codec::LamportMerkleShake256Sig => &[Codec::LamportMerkleShake256Pub],
        Codec::EddsaMsig => &[Codec::Ed25519Pub],
        Codec::Es256KMsig => &[Codec::Secp256K1Pub],
        Codec::Es256Msig => &[Codec::P256Pub],
        Codec::Es384Msig => &[Codec::P384Pub],
        Codec::Es521Msig => &[Codec::P521Pub],
        Codec::Rs256Msig => &[Codec::Rsa2048Pub, Codec::Rsa3072Pub, Codec::Rsa4096Pub],
        Codec::XeddsaMsig => &[Codec::X25519Pub],
        _ => &[],
    }
}

/// the pairing consult of one signature object against one public key
///
/// The consult returns the signature codec the check methods gate on: the
/// codec that pairs with the public key's algorithm, or the
/// [`ProviderError`] of a codec outside the registered signature suites
/// or of a codec that pairs with no key algorithm of the public key.
///
/// # Errors
///
/// Reports [`ProviderError::CodecNotRegistered`] when the signature
/// codec names no registered suite, and
/// [`ProviderError::AlgorithmMismatch`] when the codec's algorithm does not
/// accept the public key's codec.
pub fn pair(ms: &Multisig, public: &Multikey) -> Result<Codec, ProviderError> {
    let codec = ms.codec();
    let acceptable = acceptable_key_codecs(codec);
    if acceptable.is_empty() {
        return Err(ProviderError::CodecNotRegistered(codec));
    }
    if !acceptable.contains(&public.codec()) {
        return Err(ProviderError::AlgorithmMismatch {
            signature: codec,
            key: public.codec(),
        });
    }
    Ok(codec)
}

/// the low-`s` facts of an ECDSA codec: the full curve order, its lower
/// half, and the byte offset of the `s` component in the `r || s`
/// signature form, or `None` for codecs without a bound to enforce
const fn low_s_facts(proof: Codec) -> Option<(&'static [u8], &'static [u8], usize)> {
    match proof {
        Codec::Es256Msig => Some((&P256_ORDER, &P256_HALF_ORDER, 32)),
        Codec::Es384Msig => Some((&P384_ORDER, &P384_HALF_ORDER, 48)),
        Codec::Es521Msig => Some((&P521_ORDER, &P521_HALF_ORDER, 66)),
        Codec::Es256KMsig => Some((&SECP256K1_ORDER, &SECP256K1_HALF_ORDER, 32)),
        _ => None,
    }
}

/// the raw signature-data attribute of a decoded Multisig
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] when the signature carries no
/// signature-data attribute.
fn sig_data(ms: &Multisig) -> Result<Vec<u8>, ProviderError> {
    let view = MultisigViewBuilder::new(ms)
        .data()
        .build()
        .map_err(|e| ProviderError::Signature(e.to_string()))?;
    view.sig_bytes()
        .map_err(|e| ProviderError::Signature(e.to_string()))
}

/// reject a signature whose `s` component is not in the lower half of its
/// curve order
///
/// The signature data is the fixed-width `r || s` big-endian form the
/// signing stack emits. A signature shorter than `r || s` rejects before
/// the scalar split, and a high-`s` component rejects with the named
/// error.
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] for a short signature, an `s`
/// component above `floor(n/2)`, and a signature that carries no
/// signature data at all.
pub fn reject_high_s(proof: Codec, ms: &Multisig) -> Result<(), ProviderError> {
    let Some((_, half, scalar_len)) = low_s_facts(proof) else {
        return Ok(());
    };
    let sig_data = sig_data(ms)?;
    if sig_data.len() != 2 * scalar_len {
        return Err(ProviderError::Signature(
            "signature data does not have the r||s length of the codec".to_string(),
        ));
    }
    let s = &sig_data[scalar_len..];
    if s > half {
        return Err(ProviderError::Signature(
            "signature s is not in the lower half of the curve order".to_string(),
        ));
    }
    Ok(())
}

/// normalize an ECDSA signature of a bound codec into its low-`s` form
///
/// The sign side of [`reject_high_s`]: when the `s` component of the
/// `r || s` signature data sits in the upper half of the curve order, it
/// is replaced in place with `s' = n - s`, the algebraically equivalent
/// component the low-`s` bound verifies. Codecs without a bound pass
/// through unchanged. secp256k1 signatures never need this: their stack
/// already emits the low-`s` form only.
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] when the signature data does not
/// have exactly the `r || s` length of the codec, and for an `s`
/// component at or above the curve order, which no curve signature can
/// carry.
fn normalize_low_s(proof: Codec, raw: &mut [u8]) -> Result<(), ProviderError> {
    let Some((order, half, scalar_len)) = low_s_facts(proof) else {
        return Ok(());
    };
    if raw.len() != 2 * scalar_len {
        return Err(ProviderError::Signature(
            "signature data does not have the r||s length of the codec".to_string(),
        ));
    }
    let s = &mut raw[scalar_len..];
    if &*s > half {
        // a component at or above the curve order names no curve scalar: a
        // freshly signed component is always below it, so this is caller
        // misuse, not a form to normalize
        if &*s >= order {
            return Err(ProviderError::Signature(
                "signature s is at or above the curve order".to_string(),
            ));
        }
        let normalized = big_endian_sub(order, s);
        s.copy_from_slice(&normalized);
    }
    Ok(())
}

/// normalize a signed Multisig's ECDSA `s` component into the low-`s`
/// form, in place on its signature-data attribute
///
/// Only the Es256, Es384, Es521, and Es256K codecs carry a bound. The
/// signature data of every other codec passes through unchanged, and the
/// rest of the signature object keeps its attribute set, so the object
/// still canonically re-encodes.
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] when the signature carries no
/// signature-data attribute, and the named form and bound errors the
/// in-place low-`s` normalization reports otherwise.
pub fn normalize_into_signature(signed: &mut Multisig, proof: Codec) -> Result<(), ProviderError> {
    let mut data = sig_data(signed)?;
    normalize_low_s(proof, &mut data)?;
    signed.attributes.insert(AttrId::SigData, data);
    Ok(())
}

/// big-endian subtraction `minuend - subtrahend` over equal-length slices
///
/// Both slices have the same length, and the caller subtracts a value
/// strictly below the minuend, so the final borrow is always zero.
fn big_endian_sub(minuend: &[u8], subtrahend: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; minuend.len()];
    let mut borrow = 0u16;
    for i in (0..minuend.len()).rev() {
        let take = u16::from(subtrahend[i]) + borrow;
        let mut difference = u16::from(minuend[i]);
        borrow = 0;
        if difference < take {
            difference += 0x100;
            borrow = 1;
        }
        difference -= take;
        // the wrap case keeps the difference inside one byte, so the low
        // little-endian octet carries the result byte
        out[i] = difference.to_le_bytes()[0];
    }
    out
}

/// the leaf index a stateful signature consumed
///
/// The XMSS codecs carry the consumed leaf index as the four-octet
/// big-endian header of their signature data, the form the
/// cryptographic verify opens around, and their unauthenticated
/// `sig-index` attribute must name it: an XMSS signature whose
/// attribute names a leaf the data does not carry rejects instead of
/// spending the attribute's leaf. The Lamport-Merkle codecs frame it
/// as the second byte of the signature-data form `[depth, index, ...]`.
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] for a stateful signature whose
/// index does not read: an XMSS signature without the index attribute,
/// with a body shorter than its framed header, or whose attribute and
/// its bytes name different leaves, and a Merkle signature shorter
/// than its framed header.
pub fn stateful_leaf_index(codec: Codec, ms: &Multisig) -> Result<u64, ProviderError> {
    if matches!(
        codec,
        Codec::XmssSha210256Msig | Codec::XmssSha216256Msig | Codec::XmssSha220256Msig
    ) {
        // the leaf index the signature carries is the four-octet
        // big-endian header of the signature data, whose bytes the proof
        // binds: the cryptographic verify opens the form around the
        // index the bytes carry, and the ledger reads that index alone.
        // The SigIndex attribute is an unauthenticated attribute, so the
        // check holds it to equality with the index the bytes name: an
        // attribute whose leaf the bytes do not name rejects instead of
        // spending a leaf the proof never covered
        let Some(signed) = ms.sig_index() else {
            return Err(ProviderError::Signature(
                "stateful signature without its leaf index".to_string(),
            ));
        };
        let data = sig_data(ms)?;
        let Some(header) = data.get(0..4) else {
            return Err(ProviderError::Signature(
                "xmss signature is shorter than its framed header".to_string(),
            ));
        };
        let index = u64::from(u32::from_be_bytes([
            header[0], header[1], header[2], header[3],
        ]));
        if u64::from(signed) != index {
            return Err(ProviderError::Signature(
                "stateful signature whose leaf index rides outside its bytes".to_string(),
            ));
        }
        return Ok(index);
    }
    let data = sig_data(ms)?;
    let Some(&index) = data.get(1) else {
        return Err(ProviderError::Signature(
            "merkle signature is shorter than its framed header".to_string(),
        ));
    };
    // byte 0 is the Merkle depth and byte 1 the consumed leaf index. The
    // depth
    // agreements run as the cryptographic verify's own cross-checks, which
    // ride the check after the ledger records the index
    Ok(u64::from(index))
}

/// decode one signature object and enforce its canonical framing
///
/// The Multisig decodes completely, its framing carries no trailing
/// bytes, and the decoded object re-encodes to exactly the input bytes,
/// which rejects every non-canonical framing the decoder tolerates.
///
/// # Errors
///
/// Reports [`ProviderError::CodecDecode`] for a malformed, trailing, or
/// non-canonical signature framing.
pub fn decode_multisig(bytes: &[u8]) -> Result<Multisig, ProviderError> {
    let (ms, rest) = Multisig::try_decode_from(bytes)
        .map_err(|_| ProviderError::CodecDecode("signature framing"))?;
    if !rest.is_empty() {
        return Err(ProviderError::CodecDecode("signature framing"));
    }
    if Vec::<u8>::from(&ms) != bytes {
        return Err(ProviderError::CodecDecode("signature framing"));
    }
    Ok(ms)
}

/// the wire bytes of one signature object
///
/// The `sign` outputs of the provider ride the canonical multiformats
/// sigil frame.
pub fn multisig_wire_bytes(ms: &Multisig) -> Vec<u8> {
    Vec::<u8>::from(ms)
}

/// the cryptographic verify of a signature object against a public key
///
/// The verify views decide the outcome: a cryptographic rejection reports
/// `false` in the result and every other failure reports its error.
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] when the verify views cannot
/// serve the key or the signature object.
pub fn crypto_verify(
    public: &Multikey,
    ms: &Multisig,
    message: Option<&[u8]>,
) -> Result<bool, ProviderError> {
    let view = KeyViewBuilder::new(public)
        .verify()
        .build()
        .map_err(|e| ProviderError::Signature(e.to_string()))?;
    match view.verify(ms, message) {
        Ok(()) => Ok(true),
        Err(multi_key::Error::Verify(VerifyError::BadSignature(_))) => Ok(false),
        Err(e) => Err(ProviderError::Signature(e.to_string())),
    }
}

/// sign one message over a held key and normalize its bound codecs
///
/// The multi-key sign view of the held key produces the signature object.
/// the ECDSA codecs with a bound emit the low-`s` form the verify side
/// enforces.
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] for a key the sign views cannot
/// serve, and the named normalization errors.
pub fn sign(key: &Multikey, msg: &[u8]) -> Result<Multisig, ProviderError> {
    let view = KeyViewBuilder::new(key)
        .sign()
        .build()
        .map_err(|e| ProviderError::Signature(e.to_string()))?;
    let mut signed = view
        .sign(msg, false, None)
        .map_err(|e| ProviderError::Signature(e.to_string()))?;
    let proof = signed.codec();
    normalize_into_signature(&mut signed, proof)?;
    Ok(signed)
}

/// the signing codec a held key's codec derives
///
/// Every registered signing codec pairs with exactly one private key
/// codec through this map, and a key codec outside the registered
/// signature suites derives to `None`, which fails closed at the sign
/// consult. The X25519 codec derives to `None` too: the XEdDSA consult
/// of the suite rides the verify side alone, and the possession of an
/// X25519 key falls to the possession machinery of the build.
#[must_use]
pub const fn signing_codec_for_secret_key(codec: Codec) -> Option<Codec> {
    Some(match codec {
        Codec::XmssSha210256Priv => Codec::XmssSha210256Msig,
        Codec::XmssSha216256Priv => Codec::XmssSha216256Msig,
        Codec::XmssSha220256Priv => Codec::XmssSha220256Msig,
        Codec::LamportMerkleSha3512Priv => Codec::LamportMerkleSha3512Sig,
        Codec::LamportMerkleSha3384Priv => Codec::LamportMerkleSha3384Sig,
        Codec::LamportMerkleSha3256Priv => Codec::LamportMerkleSha3256Sig,
        Codec::LamportMerkleSha2512Priv => Codec::LamportMerkleSha2512Sig,
        Codec::LamportMerkleSha2384Priv => Codec::LamportMerkleSha2384Sig,
        Codec::LamportMerkleSha2256Priv => Codec::LamportMerkleSha2256Sig,
        Codec::LamportMerkleBlake2B512Priv => Codec::LamportMerkleBlake2B512Sig,
        Codec::LamportMerkleBlake2S256Priv => Codec::LamportMerkleBlake2S256Sig,
        Codec::LamportMerkleBlake3256Priv => Codec::LamportMerkleBlake3256Sig,
        Codec::LamportMerkleBlake3512Priv => Codec::LamportMerkleBlake3512Sig,
        Codec::LamportMerkleShake128Priv => Codec::LamportMerkleShake128Sig,
        Codec::LamportMerkleShake256Priv => Codec::LamportMerkleShake256Sig,
        Codec::SlhDsaSha2128FPriv => Codec::SlhDsaSha2128FMsig,
        Codec::SlhDsaSha2128SPriv => Codec::SlhDsaSha2128SMsig,
        Codec::SlhDsaSha2192FPriv => Codec::SlhDsaSha2192FMsig,
        Codec::SlhDsaSha2192SPriv => Codec::SlhDsaSha2192SMsig,
        Codec::SlhDsaSha2256FPriv => Codec::SlhDsaSha2256FMsig,
        Codec::SlhDsaSha2256SPriv => Codec::SlhDsaSha2256SMsig,
        Codec::SlhDsaShake128FPriv => Codec::SlhDsaShake128FMsig,
        Codec::SlhDsaShake128SPriv => Codec::SlhDsaShake128SMsig,
        Codec::SlhDsaShake192FPriv => Codec::SlhDsaShake192FMsig,
        Codec::SlhDsaShake192SPriv => Codec::SlhDsaShake192SMsig,
        Codec::SlhDsaShake256FPriv => Codec::SlhDsaShake256FMsig,
        Codec::SlhDsaShake256SPriv => Codec::SlhDsaShake256SMsig,
        Codec::MlDsa65Priv => Codec::MlDsa65Msig,
        Codec::MlDsa87Priv => Codec::MlDsa87Msig,
        Codec::Mayo1Priv => Codec::Mayo1Msig,
        Codec::Mayo3Priv => Codec::Mayo3Msig,
        Codec::Mayo5Priv => Codec::Mayo5Msig,
        Codec::FnDsa512Priv => Codec::FnDsa512Msig,
        Codec::FnDsa1024Priv => Codec::FnDsa1024Msig,
        Codec::Ed25519Priv => Codec::EddsaMsig,
        Codec::P256Priv => Codec::Es256Msig,
        Codec::P384Priv => Codec::Es384Msig,
        Codec::P521Priv => Codec::Es521Msig,
        Codec::Secp256K1Priv => Codec::Es256KMsig,
        Codec::Rsa2048Priv | Codec::Rsa3072Priv | Codec::Rsa4096Priv | Codec::RsaPriv => {
            Codec::Rs256Msig
        }
        _ => return None,
    })
}

/// the signing codec a published key's codec derives
///
/// Every signing key codec pairs with its public key codec through this
/// map, and the possession run of a key publication proves the
/// published key through the signing codec the map names. A public
/// codec outside the signing suites derives to `None`, which the keys
/// rule of a key publication fails closed on: no public codec of the
/// KEM suites, the X25519 hybrid encryption suites, or the plain
/// X25519 suite joins the map, so a published KEM key and a published
/// X25519 key derive to `None` alike.
///
/// The `pqc` profile carries the post-quantum rows of the build alone:
/// the profile leaves the classical schemes out of every key view, so
/// the map drops the XMSS rows, the 256-bit Merkle-Lamport rows, and
/// the classical suite rows with them.
#[cfg(not(feature = "pqc"))]
#[must_use]
pub const fn signing_codec_for_public_key(codec: Codec) -> Option<Codec> {
    Some(match codec {
        Codec::XmssSha210256Pub => Codec::XmssSha210256Msig,
        Codec::XmssSha216256Pub => Codec::XmssSha216256Msig,
        Codec::XmssSha220256Pub => Codec::XmssSha220256Msig,
        Codec::LamportMerkleSha3512Pub => Codec::LamportMerkleSha3512Sig,
        Codec::LamportMerkleSha3384Pub => Codec::LamportMerkleSha3384Sig,
        Codec::LamportMerkleSha3256Pub => Codec::LamportMerkleSha3256Sig,
        Codec::LamportMerkleSha2512Pub => Codec::LamportMerkleSha2512Sig,
        Codec::LamportMerkleSha2384Pub => Codec::LamportMerkleSha2384Sig,
        Codec::LamportMerkleSha2256Pub => Codec::LamportMerkleSha2256Sig,
        Codec::LamportMerkleBlake2B512Pub => Codec::LamportMerkleBlake2B512Sig,
        Codec::LamportMerkleBlake2S256Pub => Codec::LamportMerkleBlake2S256Sig,
        Codec::LamportMerkleBlake3256Pub => Codec::LamportMerkleBlake3256Sig,
        Codec::LamportMerkleBlake3512Pub => Codec::LamportMerkleBlake3512Sig,
        Codec::LamportMerkleShake128Pub => Codec::LamportMerkleShake128Sig,
        Codec::LamportMerkleShake256Pub => Codec::LamportMerkleShake256Sig,
        Codec::SlhDsaSha2128FPub => Codec::SlhDsaSha2128FMsig,
        Codec::SlhDsaSha2128SPub => Codec::SlhDsaSha2128SMsig,
        Codec::SlhDsaSha2192FPub => Codec::SlhDsaSha2192FMsig,
        Codec::SlhDsaSha2192SPub => Codec::SlhDsaSha2192SMsig,
        Codec::SlhDsaSha2256FPub => Codec::SlhDsaSha2256FMsig,
        Codec::SlhDsaSha2256SPub => Codec::SlhDsaSha2256SMsig,
        Codec::SlhDsaShake128FPub => Codec::SlhDsaShake128FMsig,
        Codec::SlhDsaShake128SPub => Codec::SlhDsaShake128SMsig,
        Codec::SlhDsaShake192FPub => Codec::SlhDsaShake192FMsig,
        Codec::SlhDsaShake192SPub => Codec::SlhDsaShake192SMsig,
        Codec::SlhDsaShake256FPub => Codec::SlhDsaShake256FMsig,
        Codec::SlhDsaShake256SPub => Codec::SlhDsaShake256SMsig,
        Codec::MlDsa65Pub => Codec::MlDsa65Msig,
        Codec::MlDsa87Pub => Codec::MlDsa87Msig,
        Codec::Mayo1Pub => Codec::Mayo1Msig,
        Codec::Mayo3Pub => Codec::Mayo3Msig,
        Codec::Mayo5Pub => Codec::Mayo5Msig,
        Codec::FnDsa512Pub => Codec::FnDsa512Msig,
        Codec::FnDsa1024Pub => Codec::FnDsa1024Msig,
        Codec::Ed25519Pub => Codec::EddsaMsig,
        Codec::P256Pub => Codec::Es256Msig,
        Codec::P384Pub => Codec::Es384Msig,
        Codec::P521Pub => Codec::Es521Msig,
        Codec::Secp256K1Pub => Codec::Es256KMsig,
        Codec::Rsa2048Pub | Codec::Rsa3072Pub | Codec::Rsa4096Pub | Codec::RsaPub => {
            Codec::Rs256Msig
        }
        _ => return None,
    })
}

/// the signing codec a published key's codec derives in the `pqc` build:
/// the public counterpart of every post-quantum signature codec the
/// build's key-publication allowlist carries, in the row order of the
/// secret-key map
#[cfg(feature = "pqc")]
#[must_use]
pub const fn signing_codec_for_public_key(codec: Codec) -> Option<Codec> {
    Some(match codec {
        Codec::LamportMerkleSha3512Pub => Codec::LamportMerkleSha3512Sig,
        Codec::LamportMerkleSha3384Pub => Codec::LamportMerkleSha3384Sig,
        Codec::LamportMerkleSha2512Pub => Codec::LamportMerkleSha2512Sig,
        Codec::LamportMerkleSha2384Pub => Codec::LamportMerkleSha2384Sig,
        Codec::LamportMerkleBlake2B512Pub => Codec::LamportMerkleBlake2B512Sig,
        Codec::LamportMerkleBlake3512Pub => Codec::LamportMerkleBlake3512Sig,
        Codec::LamportMerkleShake256Pub => Codec::LamportMerkleShake256Sig,
        Codec::SlhDsaSha2128FPub => Codec::SlhDsaSha2128FMsig,
        Codec::SlhDsaSha2128SPub => Codec::SlhDsaSha2128SMsig,
        Codec::SlhDsaSha2192FPub => Codec::SlhDsaSha2192FMsig,
        Codec::SlhDsaSha2192SPub => Codec::SlhDsaSha2192SMsig,
        Codec::SlhDsaSha2256FPub => Codec::SlhDsaSha2256FMsig,
        Codec::SlhDsaSha2256SPub => Codec::SlhDsaSha2256SMsig,
        Codec::SlhDsaShake128FPub => Codec::SlhDsaShake128FMsig,
        Codec::SlhDsaShake128SPub => Codec::SlhDsaShake128SMsig,
        Codec::SlhDsaShake192FPub => Codec::SlhDsaShake192FMsig,
        Codec::SlhDsaShake192SPub => Codec::SlhDsaShake192SMsig,
        Codec::SlhDsaShake256FPub => Codec::SlhDsaShake256FMsig,
        Codec::SlhDsaShake256SPub => Codec::SlhDsaShake256SMsig,
        Codec::MlDsa65Pub => Codec::MlDsa65Msig,
        Codec::MlDsa87Pub => Codec::MlDsa87Msig,
        Codec::Mayo1Pub => Codec::Mayo1Msig,
        Codec::Mayo3Pub => Codec::Mayo3Msig,
        Codec::Mayo5Pub => Codec::Mayo5Msig,
        Codec::FnDsa512Pub => Codec::FnDsa512Msig,
        Codec::FnDsa1024Pub => Codec::FnDsa1024Msig,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the stateful set carries the XMSS and Lamport-Merkle codecs and
    /// nothing else
    #[test]
    fn test_is_stateful_codec() {
        assert!(is_stateful_codec(Codec::XmssSha210256Msig));
        assert!(is_stateful_codec(Codec::LamportMerkleSha3256Sig));
        assert!(is_stateful_codec(Codec::LamportMerkleBlake2S256Sig));
        assert!(!is_stateful_codec(Codec::MlDsa65Msig));
        assert!(!is_stateful_codec(Codec::Es256Msig));
        assert!(!is_stateful_codec(Codec::XeddsaMsig));
    }

    /// every pairing row serves its algorithm's key codecs
    #[test]
    fn test_acceptable_key_codecs_pairings() {
        assert_eq!(
            acceptable_key_codecs(Codec::MlDsa65Msig),
            &[Codec::MlDsa65Pub]
        );
        assert_eq!(acceptable_key_codecs(Codec::Es256Msig), &[Codec::P256Pub]);
        assert_eq!(
            acceptable_key_codecs(Codec::EddsaMsig),
            &[Codec::Ed25519Pub]
        );
        assert_eq!(
            acceptable_key_codecs(Codec::XeddsaMsig),
            &[Codec::X25519Pub]
        );
        assert_eq!(
            acceptable_key_codecs(Codec::Rs256Msig),
            &[Codec::Rsa2048Pub, Codec::Rsa3072Pub, Codec::Rsa4096Pub,][..]
        );
        assert_eq!(acceptable_key_codecs(Codec::Identity), []);
        assert_eq!(acceptable_key_codecs(Codec::X25519Pub), []);
    }

    /// the pairing consult reports the registered and unregistered codecs
    /// apart
    #[test]
    fn test_pair_reports_registered_and_pairing_apart() {
        let ml_dsa = derived_pub_multikey(Codec::MlDsa65Priv);
        let ms = multisig_with_sig(Codec::MlDsa65Msig, &[0x11u8; 8]);
        assert_eq!(pair(&ms, &ml_dsa).unwrap(), Codec::MlDsa65Msig);
        // a registered codec against the wrong algorithm rejects with a
        // named pairing error
        let ml_dsa87 = derived_pub_multikey(Codec::MlDsa87Priv);
        let err = pair(&ms, &ml_dsa87).unwrap_err();
        assert!(
            matches!(
                err,
                ProviderError::AlgorithmMismatch {
                    signature: Codec::MlDsa65Msig,
                    key: Codec::MlDsa87Pub,
                }
            ),
            "expected the named pairing rejection: {err:?}"
        );
        // a codec outside the registered suites rejects as unregistered
        let foreign = multisig_with_sig(Codec::Bls12381G1Mldsa65Msig, &[0x11u8; 8]);
        let err = pair(&foreign, &ml_dsa).unwrap_err();
        assert!(
            matches!(err, ProviderError::CodecNotRegistered(_)),
            "expected the unregistered rejection"
        );
    }

    /// s == floor(n/2) is low, s == floor(n/2) + 1 is high, per the
    /// is-high semantics of the underlying stack
    ///
    /// The `pqc` profile registers no `es256` suites, so the bound
    /// rides the standard build.
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_reject_high_s_bounds() {
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&P256_HALF_ORDER);
        reject_high_s(
            Codec::Es256Msig,
            &multisig_with_sig(Codec::Es256Msig, &data),
        )
        .unwrap();
        data[63] += 1;
        let err = reject_high_s(
            Codec::Es256Msig,
            &multisig_with_sig(Codec::Es256Msig, &data),
        )
        .unwrap_err();
        assert!(
            matches!(err, ProviderError::Signature(text) if text == "signature s is not in the lower half of the curve order"),
            "expected the named low-`s` rejection at the P-256 width"
        );

        let mut data = [0u8; 96];
        data[48..].copy_from_slice(&P384_HALF_ORDER);
        reject_high_s(
            Codec::Es384Msig,
            &multisig_with_sig(Codec::Es384Msig, &data),
        )
        .unwrap();
        data[95] += 1;
        assert!(
            reject_high_s(
                Codec::Es384Msig,
                &multisig_with_sig(Codec::Es384Msig, &data)
            )
            .is_err(),
            "expected the named low-`s` rejection at the P-384 width"
        );

        let mut data = [0u8; 132];
        data[66..].copy_from_slice(&P521_HALF_ORDER);
        reject_high_s(
            Codec::Es521Msig,
            &multisig_with_sig(Codec::Es521Msig, &data),
        )
        .unwrap();
        data[131] += 1;
        assert!(
            reject_high_s(
                Codec::Es521Msig,
                &multisig_with_sig(Codec::Es521Msig, &data)
            )
            .is_err(),
            "expected the named low-`s` rejection at the P-521 width"
        );

        // a maximal secp256k1 component is a high-`s` rejection on this side
        let high = [0xffu8; 64];
        let err = reject_high_s(
            Codec::Es256KMsig,
            &multisig_with_sig(Codec::Es256KMsig, &high),
        )
        .unwrap_err();
        assert!(
            matches!(err, ProviderError::Signature(text) if text == "signature s is not in the lower half of the curve order"),
            "expected the named low-`s` rejection at the secp256k1 width"
        );

        // the half-order boundary itself holds at the secp256k1 width too
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&SECP256K1_HALF_ORDER);
        reject_high_s(
            Codec::Es256KMsig,
            &multisig_with_sig(Codec::Es256KMsig, &data),
        )
        .unwrap();
        data[63] += 1;
        assert!(
            reject_high_s(
                Codec::Es256KMsig,
                &multisig_with_sig(Codec::Es256KMsig, &data),
            )
            .is_err(),
            "expected the named low-`s` rejection one past the secp256k1 half-order"
        );

        // codecs without a bound pass through
        reject_high_s(
            Codec::MlDsa65Msig,
            &multisig_with_sig(Codec::MlDsa65Msig, &data),
        )
        .unwrap();
    }

    /// data not exactly at the codec's r||s length rejects before the
    /// bound comparison
    ///
    /// The `pqc` profile registers no `es256` suites, so the form
    /// length rides the standard build.
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_reject_high_s_form_lengths() {
        for len in [63usize, 65, 32, 0] {
            let filler = vec![0x01; len];
            let short = multisig_with_sig(Codec::Es256Msig, &filler);
            let err = reject_high_s(Codec::Es256Msig, &short).unwrap_err();
            assert!(
                matches!(err, ProviderError::Signature(text) if text == "signature data does not have the r||s length of the codec"),
                "expected the named form-length rejection"
            );
        }
    }

    /// the sign-side normalization rounds a high component into the low
    /// form the verify side accepts
    ///
    /// The `pqc` profile registers no `es256` suites, so the
    /// normalization rides the standard build.
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_normalize_low_s_rounds() {
        // a low-s component passes through unchanged
        let mut data = [0x01u8; 64];
        normalize_low_s(Codec::Es256Msig, &mut data).unwrap();
        assert_eq!(data, [0x01u8; 64]);

        // the fixture component is the curve order minus one, the largest
        // value a curve signature can carry
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&P256_ORDER);
        data[63] -= 1;
        normalize_low_s(Codec::Es256Msig, &mut data).unwrap();
        // n - (n - 1) == 1: the normalized component is a single unit
        let mut unit = vec![0u8; 32];
        unit[31] = 1;
        assert_eq!(&data[32..], unit.as_slice());
        reject_high_s(
            Codec::Es256Msig,
            &multisig_with_sig(Codec::Es256Msig, &data),
        )
        .unwrap();

        // normalization is idempotent
        let before = data;
        normalize_low_s(Codec::Es256Msig, &mut data).unwrap();
        assert_eq!(data, before);

        // the secp256k1 codec normalizes against its own order
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&SECP256K1_ORDER);
        data[63] -= 1;
        normalize_low_s(Codec::Es256KMsig, &mut data).unwrap();
        let mut unit = vec![0u8; 32];
        unit[31] = 1;
        assert_eq!(&data[32..], unit.as_slice());
        reject_high_s(
            Codec::Es256KMsig,
            &multisig_with_sig(Codec::Es256KMsig, &data),
        )
        .unwrap();

        // a component at or above the curve order is caller misuse
        let mut data = [0u8; 64];
        data[32..].copy_from_slice(&P256_ORDER);
        let err = normalize_low_s(Codec::Es256Msig, &mut data).unwrap_err();
        assert!(
            matches!(err, ProviderError::Signature(text) if text == "signature s is at or above the curve order"),
            "expected the named at-or-above rejection"
        );

        // codecs without a bound pass through unchanged
        let mut unbound = [0xffu8; 64];
        normalize_low_s(Codec::EddsaMsig, &mut unbound).unwrap();
        assert_eq!(unbound, [0xffu8; 64]);
    }

    /// normalization rejects a component count that misses the codec form
    #[test]
    fn test_normalize_low_s_length_check() {
        let mut data = [0u8; 32];
        let err = normalize_low_s(Codec::Es256Msig, &mut data).unwrap_err();
        assert!(matches!(err, ProviderError::Signature(_)));
    }

    /// the big-endian subtraction holds its algebra across the widths
    #[test]
    fn test_big_endian_sub() {
        assert_eq!(big_endian_sub(&P256_ORDER, &P256_ORDER), vec![0u8; 32]);
        let one = {
            let mut v = vec![0u8; 32];
            v[31] = 1;
            v
        };
        let mut expected = P256_ORDER;
        expected[31] -= 1;
        assert_eq!(big_endian_sub(&P256_ORDER, &one), expected.to_vec());
        // borrow propagation across the whole width: n - half == half + 1,
        // which holds because all four orders are odd
        for (order, half) in [
            (&P256_ORDER[..], &P256_HALF_ORDER[..]),
            (&P384_ORDER[..], &P384_HALF_ORDER[..]),
            (&P521_ORDER[..], &P521_HALF_ORDER[..]),
            (&SECP256K1_ORDER[..], &SECP256K1_HALF_ORDER[..]),
        ] {
            let mut half_plus_one = Vec::from(half);
            *half_plus_one.last_mut().unwrap() += 1;
            assert_eq!(
                big_endian_sub(order, half),
                half_plus_one,
                "n - floor(n/2) must equal floor(n/2) + 1 for odd n"
            );
        }
    }

    /// the leaf index rides the XMSS attribute and the Merkle header
    ///
    /// The `pqc` profile drops both the stateful XMSS rows and the
    /// 256-bit Lamport rows the test drives.
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_stateful_leaf_index() {
        // an XMSS multisig without its sig-index attribute rejects with
        // the named error
        let ms = multi_sig::Builder::new(Codec::XmssSha210256Msig)
            .with_message_bytes(&[0u8; 32])
            .try_build()
            .unwrap();
        let err = stateful_leaf_index(Codec::XmssSha210256Msig, &ms).unwrap_err();
        assert!(
            matches!(err, ProviderError::Signature(text) if text == "stateful signature without its leaf index"),
            "expected the named index rejection"
        );

        // a Lamport-Merkle signature indexes from its framed header's
        // second byte: [depth, index, ...]
        let ms = multisig_with_sig(Codec::LamportMerkleBlake3256Sig, &[0x01, 0x03, 0xAA]);
        assert_eq!(
            stateful_leaf_index(Codec::LamportMerkleBlake3256Sig, &ms).unwrap(),
            3
        );
    }

    /// every held private key codec derives its registered signing codec
    #[test]
    fn test_signing_codec_for_secret_key() {
        assert_eq!(
            signing_codec_for_secret_key(Codec::XmssSha210256Priv).unwrap(),
            Codec::XmssSha210256Msig
        );
        assert_eq!(
            signing_codec_for_secret_key(Codec::LamportMerkleSha3256Priv).unwrap(),
            Codec::LamportMerkleSha3256Sig
        );
        assert_eq!(
            signing_codec_for_secret_key(Codec::SlhDsaShake192FPriv).unwrap(),
            Codec::SlhDsaShake192FMsig
        );
        assert_eq!(
            signing_codec_for_secret_key(Codec::MlDsa65Priv).unwrap(),
            Codec::MlDsa65Msig
        );
        assert_eq!(
            signing_codec_for_secret_key(Codec::Ed25519Priv).unwrap(),
            Codec::EddsaMsig
        );
        assert_eq!(
            signing_codec_for_secret_key(Codec::P256Priv).unwrap(),
            Codec::Es256Msig
        );
        assert_eq!(
            signing_codec_for_secret_key(Codec::Secp256K1Priv).unwrap(),
            Codec::Es256KMsig
        );
        assert_eq!(
            signing_codec_for_secret_key(Codec::Rsa3072Priv).unwrap(),
            Codec::Rs256Msig
        );
        // the X25519 codec names no signing codec: the XEdDSA sign
        // consult of the provider fails closed, and the possession of an
        // X25519 key falls to the possession machinery of the build
        assert!(signing_codec_for_secret_key(Codec::X25519Priv).is_none());
        assert!(signing_codec_for_secret_key(Codec::Mlkem768Priv).is_none());
        assert!(signing_codec_for_secret_key(Codec::LamportSha3256Priv).is_none());
        assert!(signing_codec_for_secret_key(Codec::Identity).is_none());
    }

    /// the signing codec a published key's codec derives
    #[test]
    fn test_signing_codec_for_public_key() {
        assert_eq!(
            signing_codec_for_public_key(Codec::LamportMerkleBlake3512Pub).unwrap(),
            Codec::LamportMerkleBlake3512Sig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::SlhDsaShake256SPub).unwrap(),
            Codec::SlhDsaShake256SMsig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::MlDsa87Pub).unwrap(),
            Codec::MlDsa87Msig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::Mayo3Pub).unwrap(),
            Codec::Mayo3Msig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::FnDsa1024Pub).unwrap(),
            Codec::FnDsa1024Msig
        );
        // every public codec of the KEM suites, the X25519 hybrid
        // encryption suites, and the plain X25519 suite derives to None
        assert!(signing_codec_for_public_key(Codec::Mlkem768Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::FrodoKem640AesPub).is_none());
        assert!(signing_codec_for_public_key(Codec::Sntrup761Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::X25519Mlkem768Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::X25519Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::X25519Mlkem768Priv).is_none());
        assert!(signing_codec_for_public_key(Codec::Identity).is_none());
        // the plain signature codecs no suite serves derive to None
        assert!(signing_codec_for_public_key(Codec::EddsaMsig).is_none());
    }

    /// the classical rows of the published-key map carry the feature
    /// gates of the build
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_signing_codec_for_public_key_without_pqc() {
        assert_eq!(
            signing_codec_for_public_key(Codec::XmssSha210256Pub).unwrap(),
            Codec::XmssSha210256Msig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::LamportMerkleBlake2S256Pub).unwrap(),
            Codec::LamportMerkleBlake2S256Sig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::Ed25519Pub).unwrap(),
            Codec::EddsaMsig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::P521Pub).unwrap(),
            Codec::Es521Msig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::Secp256K1Pub).unwrap(),
            Codec::Es256KMsig
        );
        assert_eq!(
            signing_codec_for_public_key(Codec::Rsa3072Pub).unwrap(),
            Codec::Rs256Msig
        );
    }

    /// the `pqc` profile leaves the classical rows out of the
    /// published-key map: a classical publication derives to None
    #[cfg(feature = "pqc")]
    #[test]
    fn test_signing_codec_for_public_key_under_pqc() {
        assert!(signing_codec_for_public_key(Codec::XmssSha210256Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::LamportMerkleBlake2S256Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::Ed25519Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::P521Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::Secp256K1Pub).is_none());
        assert!(signing_codec_for_public_key(Codec::Rsa3072Pub).is_none());
    }

    /// the decode rejects non-canonical and trailing framings
    #[test]
    fn test_decode_multisig_canonical_framing() {
        let ms = multisig_with_sig(Codec::MlDsa65Msig, &[0x11u8; 8]);
        let wire = Vec::<u8>::from(ms.clone());
        assert_eq!(decode_multisig(&wire).unwrap().codec(), Codec::MlDsa65Msig);
        // trailing bytes reject
        let mut trailing = wire.clone();
        trailing.push(0x00);
        assert!(
            decode_multisig(&trailing)
                .unwrap_err()
                .to_string()
                .contains("signature framing")
        );
    }

    /// a Multisig of the requested codec with the requested signature data
    fn multisig_with_sig(codec: Codec, data: &[u8]) -> Multisig {
        let data = data.to_vec();
        multi_sig::Builder::new(codec)
            .with_message_bytes(&[0u8; 32])
            .with_signature_bytes(&data)
            .try_build()
            .expect("a multisig with signature data builds")
    }

    /// the public-key Multikey one private codec derives, the derivation
    /// its handle bytes ride
    fn derived_pub_multikey(priv_codec: Codec) -> Multikey {
        let secret = multi_key::Builder::new(priv_codec)
            .with_key_bytes(&[0x07u8; 32])
            .try_build()
            .expect("a multikey secret fixture builds");
        let view = KeyViewBuilder::new(&secret)
            .conv()
            .build()
            .expect("a conv view builds");
        view.to_public_key().expect("a public key derives")
    }
}
