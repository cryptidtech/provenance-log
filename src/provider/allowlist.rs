// SPDX-License-Identifier: Apache-2.0

//! The codec allowlists of the two protocol purposes
//!
//! Two purpose lists drive the signature gates of the provider, and one
//! KEM list drives the encapsulation gate. Every list is fail-closed: a
//! codec outside the consulted list of its purpose never authorizes.
//! [`PQ_SIGNATURE_CODECS`] names the post-quantum signature codecs
//! authorized for both purposes in every build, and
//! [`COMPAT_SIGNATURE_CODECS`] names the six classic signature codecs
//! that the `compat` feature additionally authorizes.
//!
//! ## Build-authorized compat
//!
//! The compat additions are build-authorized, not runtime-revocable: a
//! build that turns the feature on admits the six classic codecs for the
//! whole life of every run it hosts, and a site that needs to take them
//! away takes them away at build time.

use crate::proof::Purpose;
use multi_codec::Codec;

/// the post-quantum signature codecs authorized for both protocol
/// purposes in this build
///
/// The list covers the XMSS, ML-DSA, SLH-DSA, MAYO, Fn-DSA, and
/// Lamport-Merkle families. Plain Lamport codecs and signature-share
/// codecs stay outside the list: they are not the sigil signature
/// codecs the transcript protocol signs over. Under the `pqc` feature
/// the list drops every sub-384-bit hash-based row: the XMSS-SHA2-256
/// rows, the 256-bit Lamport-Merkle rows, and the Merkle-Lamport row of
/// Shake128 leave it, and the BLAKE3-512 and every 512-octet digest
/// family row stays.
#[cfg(not(feature = "pqc"))]
pub const PQ_SIGNATURE_CODECS: [Codec; 34] = [
    Codec::XmssSha210256Msig,
    Codec::XmssSha216256Msig,
    Codec::XmssSha220256Msig,
    Codec::MlDsa65Msig,
    Codec::MlDsa87Msig,
    Codec::SlhDsaSha2128FMsig,
    Codec::SlhDsaSha2128SMsig,
    Codec::SlhDsaSha2192FMsig,
    Codec::SlhDsaSha2192SMsig,
    Codec::SlhDsaSha2256FMsig,
    Codec::SlhDsaSha2256SMsig,
    Codec::SlhDsaShake128FMsig,
    Codec::SlhDsaShake128SMsig,
    Codec::SlhDsaShake192FMsig,
    Codec::SlhDsaShake192SMsig,
    Codec::SlhDsaShake256FMsig,
    Codec::SlhDsaShake256SMsig,
    Codec::Mayo1Msig,
    Codec::Mayo3Msig,
    Codec::Mayo5Msig,
    Codec::FnDsa512Msig,
    Codec::FnDsa1024Msig,
    Codec::LamportMerkleSha3512Sig,
    Codec::LamportMerkleSha3384Sig,
    Codec::LamportMerkleSha3256Sig,
    Codec::LamportMerkleSha2512Sig,
    Codec::LamportMerkleSha2384Sig,
    Codec::LamportMerkleSha2256Sig,
    Codec::LamportMerkleBlake2B512Sig,
    Codec::LamportMerkleBlake2S256Sig,
    Codec::LamportMerkleBlake3256Sig,
    Codec::LamportMerkleBlake3512Sig,
    Codec::LamportMerkleShake128Sig,
    Codec::LamportMerkleShake256Sig,
];

/// the post-quantum signature codecs authorized for both protocol
/// purposes in the `pqc` build
#[cfg(feature = "pqc")]
pub const PQ_SIGNATURE_CODECS: [Codec; 26] = [
    Codec::MlDsa65Msig,
    Codec::MlDsa87Msig,
    Codec::SlhDsaSha2128FMsig,
    Codec::SlhDsaSha2128SMsig,
    Codec::SlhDsaSha2192FMsig,
    Codec::SlhDsaSha2192SMsig,
    Codec::SlhDsaSha2256FMsig,
    Codec::SlhDsaSha2256SMsig,
    Codec::SlhDsaShake128FMsig,
    Codec::SlhDsaShake128SMsig,
    Codec::SlhDsaShake192FMsig,
    Codec::SlhDsaShake192SMsig,
    Codec::SlhDsaShake256FMsig,
    Codec::SlhDsaShake256SMsig,
    Codec::Mayo1Msig,
    Codec::Mayo3Msig,
    Codec::Mayo5Msig,
    Codec::FnDsa512Msig,
    Codec::FnDsa1024Msig,
    Codec::LamportMerkleSha3512Sig,
    Codec::LamportMerkleSha3384Sig,
    Codec::LamportMerkleSha2512Sig,
    Codec::LamportMerkleSha2384Sig,
    Codec::LamportMerkleBlake2B512Sig,
    Codec::LamportMerkleBlake3512Sig,
    Codec::LamportMerkleShake256Sig,
];

/// the six classic signature codecs the `compat` feature additionally
/// authorizes for both protocol purposes
///
/// The `pqc` profile leaves the list empty in every build: the profile
/// authorizes no classic signature codec, compat feature on or off.
#[cfg(not(feature = "pqc"))]
pub const COMPAT_SIGNATURE_CODECS: [Codec; 6] = [
    Codec::EddsaMsig,
    Codec::Es256KMsig,
    Codec::Es256Msig,
    Codec::Es384Msig,
    Codec::Es521Msig,
    Codec::Rs256Msig,
];

/// the compat signature codecs of the `pqc` build: the empty list, in
/// every feature set the build names
#[cfg(feature = "pqc")]
pub const COMPAT_SIGNATURE_CODECS: [Codec; 0] = [];

/// the XEdDSA consult codec of the suite
///
/// The signature lists of the purposes name the codec nowhere: the
/// provider carries no XEdDSA sign consult, and a consult of the codec
/// rides the verify side alone. The constant keeps the codec of the
/// suite for the known-answer harness, whose list consult pins it, and
/// the purpose gate admits the codec for the key-publication purpose
/// alone in a build without the `pqc` profile.
#[cfg(not(feature = "pqc"))]
pub const XEDDSA_SIGNATURE_CODECS: [Codec; 1] = [Codec::XeddsaMsig];

/// the XEdDSA consult codec of the `pqc` build: the empty list
#[cfg(feature = "pqc")]
pub const XEDDSA_SIGNATURE_CODECS: [Codec; 0] = [];

/// the KEM public-key codecs of the registered gate-pending KEM suites,
/// in registry row order
///
/// The encapsulation gate consults this list, so a run seals only to
/// recipients whose codec pairs with a registered KEM suite. The `pqc`
/// profile leaves the list without the four X25519 hybrid rows, whose
/// seals mix a classic key share into the encapsulation.
#[cfg(not(feature = "pqc"))]
pub const KEM_CODECS: [Codec; 20] = [
    Codec::Mlkem768Pub,
    Codec::Mlkem1024Pub,
    Codec::FrodoKem640AesPub,
    Codec::FrodoKem640ShakePub,
    Codec::FrodoKem976AesPub,
    Codec::FrodoKem976ShakePub,
    Codec::FrodoKem1344AesPub,
    Codec::FrodoKem1344ShakePub,
    Codec::Sntrup761Pub,
    Codec::Sntrup857Pub,
    Codec::Sntrup953Pub,
    Codec::Sntrup1013Pub,
    Codec::Sntrup1277Pub,
    Codec::Hqc128Pub,
    Codec::Hqc192Pub,
    Codec::Hqc256Pub,
    Codec::X25519Sntrup761Pub,
    Codec::X25519Mlkem768Pub,
    Codec::X25519Frodokem640AesPub,
    Codec::X25519Frodokem640ShakePub,
];

/// the KEM public-key codecs of the `pqc` build: the pure
/// post-quantum KEM rows, in registry row order
#[cfg(feature = "pqc")]
pub const KEM_CODECS: [Codec; 16] = [
    Codec::Mlkem768Pub,
    Codec::Mlkem1024Pub,
    Codec::FrodoKem640AesPub,
    Codec::FrodoKem640ShakePub,
    Codec::FrodoKem976AesPub,
    Codec::FrodoKem976ShakePub,
    Codec::FrodoKem1344AesPub,
    Codec::FrodoKem1344ShakePub,
    Codec::Sntrup761Pub,
    Codec::Sntrup857Pub,
    Codec::Sntrup953Pub,
    Codec::Sntrup1013Pub,
    Codec::Sntrup1277Pub,
    Codec::Hqc128Pub,
    Codec::Hqc192Pub,
    Codec::Hqc256Pub,
];

/// the codec allowlist of the event-authorization purpose in this build
#[cfg(not(feature = "compat"))]
pub fn event_authorization_codecs() -> impl ExactSizeIterator<Item = Codec> {
    PQ_SIGNATURE_CODECS.iter().copied()
}

/// the codec allowlist of the event-authorization purpose in this build
///
/// The list materializes into an exact-size iterator.
#[cfg(feature = "compat")]
pub fn event_authorization_codecs() -> impl ExactSizeIterator<Item = Codec> {
    let mut codecs = PQ_SIGNATURE_CODECS.to_vec();
    codecs.extend_from_slice(&COMPAT_SIGNATURE_CODECS);
    codecs.into_iter()
}

/// the codec allowlist of the key-publication purpose in this build
///
/// The list carries the post-quantum list in every build and the compat
/// list under the `compat` feature. The list materializes into an
/// exact-size iterator.
#[cfg(not(feature = "compat"))]
pub fn key_publication_codecs() -> impl ExactSizeIterator<Item = Codec> {
    PQ_SIGNATURE_CODECS.iter().copied()
}

/// the codec allowlist of the key-publication purpose in this build
///
/// The list materializes into an exact-size iterator.
#[cfg(feature = "compat")]
pub fn key_publication_codecs() -> impl ExactSizeIterator<Item = Codec> {
    let mut codecs = PQ_SIGNATURE_CODECS.to_vec();
    codecs.extend_from_slice(&COMPAT_SIGNATURE_CODECS);
    codecs.into_iter()
}

/// whether the codec is a post-quantum signature codec of the base list
#[must_use]
pub fn is_pq_signature_codec(codec: Codec) -> bool {
    PQ_SIGNATURE_CODECS.contains(&codec)
}

/// whether the codec is one of the six classic signature codecs
#[must_use]
pub fn is_compat_signature_codec(codec: Codec) -> bool {
    COMPAT_SIGNATURE_CODECS.contains(&codec)
}

/// whether the codec pairs with a registered KEM suite of the KEM list
#[must_use]
pub fn is_kem_codec(codec: Codec) -> bool {
    KEM_CODECS.contains(&codec)
}

/// the allowlist consult of one purpose in this build
///
/// The consult is the gate every provider signature method runs before
/// any key work: the codec must sit in the allowlist the purpose names
/// in this build. The XEdDSA consult admits the XEdDSA codec for the
/// key-publication purpose alone, and the `pqc` profile drops the
/// consult for the whole build.
#[must_use]
pub fn authorize(purpose: Purpose, codec: Codec) -> bool {
    match purpose {
        Purpose::EventAuthorization => is_pq_signature_codec(codec) || compat_active(codec),
        Purpose::KeyPublication => {
            (!cfg!(feature = "pqc") && super::xeddsa::is_xeddsa_codec(codec))
                || is_pq_signature_codec(codec)
                || compat_active(codec)
        }
    }
}

/// whether the build carries the compat additions for the codec
#[must_use]
fn compat_active(codec: Codec) -> bool {
    cfg!(feature = "compat") && is_compat_signature_codec(codec)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the post-quantum list serves both purposes in every build
    #[test]
    fn test_pq_codecs_authorize_for_both_purposes() {
        for codec in PQ_SIGNATURE_CODECS {
            assert!(authorize(Purpose::EventAuthorization, codec));
            assert!(authorize(Purpose::KeyPublication, codec));
        }
    }

    /// the list lengths track the compat feature of the build
    #[cfg(not(feature = "compat"))]
    #[test]
    fn test_list_lengths_without_compat() {
        assert_eq!(
            event_authorization_codecs().len(),
            PQ_SIGNATURE_CODECS.len()
        );
        assert_eq!(key_publication_codecs().len(), PQ_SIGNATURE_CODECS.len());
    }

    /// the list lengths track the compat feature of the build
    #[cfg(feature = "compat")]
    #[test]
    fn test_list_lengths_under_compat() {
        assert_eq!(
            event_authorization_codecs().len(),
            PQ_SIGNATURE_CODECS.len() + COMPAT_SIGNATURE_CODECS.len()
        );
        assert_eq!(
            key_publication_codecs().len(),
            PQ_SIGNATURE_CODECS.len() + COMPAT_SIGNATURE_CODECS.len()
        );
    }

    /// the XEdDSA codec serves the key-publication purpose alone
    #[cfg(not(feature = "pqc"))]
    #[test]
    fn test_xeddsa_is_key_publication_only() {
        assert!(authorize(
            Purpose::KeyPublication,
            XEDDSA_SIGNATURE_CODECS[0]
        ));
        assert!(!authorize(
            Purpose::EventAuthorization,
            XEDDSA_SIGNATURE_CODECS[0]
        ));
    }

    /// the KEM codecs stay outside both signature lists, and the
    /// encapsulation gate consults them alone
    #[test]
    fn test_kem_codecs_fail_closed() {
        for codec in KEM_CODECS {
            assert!(!authorize(Purpose::EventAuthorization, codec));
            assert!(!authorize(Purpose::KeyPublication, codec));
            assert!(is_kem_codec(codec));
        }
    }

    /// without the compat feature the classic codecs stay outside both
    /// signature lists
    #[cfg(not(feature = "compat"))]
    #[test]
    fn test_classic_codecs_fail_closed_without_compat() {
        for codec in COMPAT_SIGNATURE_CODECS {
            assert!(!authorize(Purpose::EventAuthorization, codec));
            assert!(!authorize(Purpose::KeyPublication, codec));
            assert!(is_compat_signature_codec(codec));
        }
    }

    /// under the compat feature the classic codecs join both signature
    /// lists, and the `pqc` profile leaves them out of every build
    #[cfg(all(feature = "compat", not(feature = "pqc")))]
    #[test]
    fn test_classic_codecs_authorize_under_compat() {
        for codec in COMPAT_SIGNATURE_CODECS {
            assert!(authorize(Purpose::EventAuthorization, codec));
            assert!(authorize(Purpose::KeyPublication, codec));
            assert!(is_compat_signature_codec(codec));
        }
    }

    /// under the `pqc` profile the compat feature carries no classic
    /// codec: the compat list is empty and every classic codec rejects
    #[cfg(all(feature = "compat", feature = "pqc"))]
    #[test]
    fn test_classic_codecs_fail_closed_under_pqc() {
        for codec in [
            Codec::EddsaMsig,
            Codec::Es256KMsig,
            Codec::Es256Msig,
            Codec::Es384Msig,
            Codec::Es521Msig,
            Codec::Rs256Msig,
        ] {
            assert!(!authorize(Purpose::EventAuthorization, codec));
            assert!(!authorize(Purpose::KeyPublication, codec));
            assert!(!is_compat_signature_codec(codec));
        }
    }

    /// the identity codec sits outside the signature lists and the KEM
    /// list, so no unknown codec authorizes
    #[test]
    fn test_unknown_codecs_fail_closed() {
        assert!(!authorize(Purpose::EventAuthorization, Codec::Identity));
        assert!(!is_kem_codec(Codec::Identity));
    }

    /// the HQC public keys are post-quantum, so they pair with a KEM
    /// suite in every build, the `pqc` profile included
    #[test]
    fn test_hqc_codecs_are_kem_codecs_in_every_build() {
        for codec in [Codec::Hqc128Pub, Codec::Hqc192Pub, Codec::Hqc256Pub] {
            assert!(is_kem_codec(codec), "{codec} must pair with a KEM suite");
            assert!(!authorize(Purpose::EventAuthorization, codec));
            assert!(!authorize(Purpose::KeyPublication, codec));
        }
    }

    /// every KEM codec pairs with a gate-pending KEM suite of the
    /// registry, and the list follows registry row order
    #[test]
    fn test_kem_codecs_follow_the_registry_kem_rows() {
        use super::super::registry::{SCHEME_SUITES, SuiteStatus};
        let rows: Vec<Codec> = SCHEME_SUITES
            .iter()
            .filter(|row| row.status == SuiteStatus::GatePending)
            .map(|row| row.key_codec)
            .filter(|codec| KEM_CODECS.contains(codec))
            .collect();
        assert_eq!(rows, KEM_CODECS.to_vec());
    }
}

#[cfg(all(test, feature = "compat", not(feature = "pqc")))]
mod compat_tests {
    use super::*;

    /// under the compat feature the six classic codecs join both purpose
    /// lists, and the join is build-authorized only
    #[test]
    fn test_compat_codecs_authorize_under_the_feature() {
        for codec in COMPAT_SIGNATURE_CODECS {
            assert!(authorize(Purpose::EventAuthorization, codec));
            assert!(authorize(Purpose::KeyPublication, codec));
        }
        assert_eq!(
            event_authorization_codecs().len(),
            PQ_SIGNATURE_CODECS.len() + COMPAT_SIGNATURE_CODECS.len()
        );
        assert_eq!(
            key_publication_codecs().len(),
            PQ_SIGNATURE_CODECS.len() + COMPAT_SIGNATURE_CODECS.len()
        );
    }
}
