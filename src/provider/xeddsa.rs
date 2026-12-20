// SPDX-License-Identifier: Apache-2.0

//! XEdDSA over an X25519 key
//!
//! The XEdDSA suite signs with a symmetric-encryption-style X25519 key:
//! one key signs one message, and the signature verifies against the
//! same key's public form. The provider delegates the whole scheme to
//! the multi-key XEdDSA views: the sign dispatch of a held X25519 key
//! resolves the engine's XEdDSA sign view and produces the
//! `xeddsa-msig` object, and the verify dispatch of a published X25519
//! key resolves its XEdDSA verify view. No canonical-lift or
//! lift-validation arithmetic lives here: the engine owns the scheme,
//! and the provider owns only the codec routing and the authorization
//! gate, which the key-publication allowlist alone admits.

use multi_codec::Codec;
use multi_key::Multikey;
use multi_util::CodecInfo;

use super::ProviderError;
use super::signature;

/// the XEdDSA signature codec the suite produces
#[must_use]
pub const fn is_xeddsa_codec(codec: Codec) -> bool {
    matches!(codec, Codec::XeddsaMsig)
}

/// the key codecs the XEdDSA scheme signs over
///
/// The plain X25519 codecs alone: the hybrid encryption codecs pair with
/// their KEM families and carry no XEdDSA signing view.
#[must_use]
pub const fn is_x25519_key_codec(codec: Codec) -> bool {
    matches!(codec, Codec::X25519Pub | Codec::X25519Priv)
}

/// sign one message with a held X25519 key
///
/// The multi-key dispatch of the X25519 sign view resolves the engine's
/// XEdDSA view and produces the detached `xeddsa-msig` object over the
/// message.
///
/// # Errors
///
/// Reports [`ProviderError::KeyMaterial`] when the held key is not an
/// X25519 key, and [`ProviderError::Signature`] when the engine's sign
/// view refuses the signing.
pub fn sign(key: &Multikey, msg: &[u8]) -> Result<multi_sig::Multisig, ProviderError> {
    if !is_x25519_key_codec(key.codec()) {
        return Err(ProviderError::KeyMaterial(
            "the xeddsa codec signs only an X25519 key".to_string(),
        ));
    }
    signature::sign(key, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the XEdDSA codec predicate holds for the msig codec alone
    #[test]
    fn test_is_xeddsa_codec() {
        assert!(is_xeddsa_codec(Codec::XeddsaMsig));
        assert!(!is_xeddsa_codec(Codec::EddsaMsig));
        assert!(!is_xeddsa_codec(Codec::Ed25519Pub));
    }

    /// the XEdDSA key set covers the plain X25519 codecs alone, and the
    /// hybrid and foreign codecs stay outside
    #[test]
    fn test_is_x25519_key_codec() {
        assert!(is_x25519_key_codec(Codec::X25519Pub));
        assert!(is_x25519_key_codec(Codec::X25519Priv));
        assert!(!is_x25519_key_codec(Codec::Ed25519Pub));
        assert!(!is_x25519_key_codec(Codec::Mlkem768Pub));
        assert!(!is_x25519_key_codec(Codec::X25519Mlkem768Pub));
        assert!(!is_x25519_key_codec(Codec::Identity));
    }

    /// the sign delegate rejects a non-X25519 key before any engine work
    #[test]
    fn test_sign_rejects_a_foreign_key() {
        let ed = multi_key::Builder::new(Codec::Mlkem1024Priv)
            .with_key_bytes(&[0x03u8; 32])
            .try_build()
            .unwrap();
        let err = sign(&ed, b"message").unwrap_err();
        assert!(
            matches!(err, ProviderError::KeyMaterial(text) if text.contains("X25519")),
            "expected the named key rejection"
        );
    }
}
