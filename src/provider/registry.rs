// SPDX-License-Identifier: Apache-2.0

//! The scheme-suite registry of the provider
//!
//! Every cryptographic suite the provider knows names one row here. A row
//! carries the suite string, the key codec the suite publishes, the
//! scheme class the suite classifies into, the one-time property of the
//! suite's codecs, the per-suite cap, and the activation status. The
//! allowlists of [`super::allowlist`] and the signature pairing table of
//! `super::signature` build on this table.
//!
//! Suites the registry carries without implementing are
//! [`SuiteStatus::GatePending`] and fail closed in the provider until
//! their gate passes. The registry deliberately carries no Classic
//! McEliece suite: key-recovery attacks now solve the TII McEliece
//! challenges, and the scheme is cut from the protocol.
//!
//! Suite strings and key codecs pair one-to-one: every registered suite
//! string resolves to exactly one row, and every registered key codec
//! names exactly one row.

use multi_codec::Codec;

use super::signature::is_stateful_codec;

/// cap for suites whose maximum proof size is set at their future gate
///
/// A suite whose cap its gate has not decided carries this value: the
/// ML-KEM and FrodoKEM rows carry real caps despite being
/// [`SuiteStatus::GatePending`], while the sntrup rows, the HQC rows,
/// and the X25519-hybrid rows carry this value until their gates set the
/// real cap.
pub const CAP_UNSET: usize = 0;

/// per-suite cap of the post-quantum signature rows
pub const CAP_PQ_SIG: usize = 256 * 1024;

/// per-suite cap of the compat signature rows
pub const CAP_COMPAT_SIG: usize = 4 * 1024;

/// per-suite cap of the xeddsa-x25519-v1 row
pub const CAP_XEDDSA: usize = 4 * 1024;

/// per-suite cap of the ML-KEM rows
pub const CAP_ML_KEM: usize = 2 * 1024 * 1024;

/// per-suite cap of the FrodoKEM rows
pub const CAP_FRODOKEM: usize = 4 * 1024 * 1024;

/// the activation status of a registered scheme suite
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteStatus {
    /// the suite is implemented and its gate has passed
    Active,
    /// the suite is registered but its proof gate has not passed. It fails
    /// closed
    GatePending,
}

/// the scheme class a registry row classifies its codec into
///
/// A single-signer codec binds its proof to one public key, and a
/// threshold codec checks its proof over a t-of-n share set. The rows
/// of this table classify single-signer codecs: a threshold
/// signature runs as the threshold check of the run over the
/// single-signer slot codecs, and the pass detail of that run
/// classifies itself into the threshold class. The class feeds the
/// winner rules of the provenance-log protocol, where the threshold
/// class outranks the single-signer class.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum SchemeClass {
    /// the codec binds its proof to one public key
    SingleSigner,
    /// the codec checks its proof over a t-of-n share set
    Threshold,
}

impl SchemeClass {
    /// the wire byte of the classification: `0` is single-signer, `1` is
    /// threshold
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::SingleSigner => 0,
            Self::Threshold => 1,
        }
    }

    /// the classification a wire byte carries, or `None` for a byte
    /// outside the two defined values
    #[must_use]
    pub const fn from_wire(wire: u8) -> Option<Self> {
        match wire {
            0 => Some(Self::SingleSigner),
            1 => Some(Self::Threshold),
            _ => None,
        }
    }
}

/// the one-time property a registry row classifies its codec into
///
/// A one-time codec consumes one-time state per proof, and the consumed
/// datum is the codec's one-time state position. A reusable codec carries
/// no such consumption. The XMSS rows and the Lamport-Merkle rows
/// classify one-time, and every signature row of a non-stateful codec
/// classifies reusable. The gate-pending KEM rows classify one-time:
/// their MPC-in-the-head gate release consumes one-time state per
/// proof.
#[derive(Clone, Copy, Debug, Hash, Ord, PartialOrd, PartialEq, Eq)]
pub enum OneTimeProperty {
    /// the codec carries no per-proof one-time state
    Reusable,
    /// the codec consumes one-time state per proof
    OneTime,
}

impl OneTimeProperty {
    /// the wire byte of the property: `0` is reusable, `1` is one-time
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            Self::Reusable => 0,
            Self::OneTime => 1,
        }
    }

    /// the property a wire byte carries, or `None` for a byte outside the
    /// two defined values
    #[must_use]
    pub const fn from_wire(wire: u8) -> Option<Self> {
        match wire {
            0 => Some(Self::Reusable),
            1 => Some(Self::OneTime),
            _ => None,
        }
    }
}

/// one registered scheme suite
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteRow {
    /// the registered scheme-suite string
    pub suite: &'static str,
    /// the key codec the suite publishes. Exactly one row names each codec
    ///
    /// For the signature suites the key codec is the signing codec the
    /// suite's containers carry, and for the XEdDSA suite it is the
    /// X25519 public key codec the suite publishes.
    pub key_codec: Codec,
    /// the scheme class the suite classifies into
    pub class: SchemeClass,
    /// the one-time property the suite classifies into
    pub one_time: OneTimeProperty,
    /// the per-suite maximum proof size in bytes
    pub cap: usize,
    /// the activation status
    pub status: SuiteStatus,
}

/// an active signature suite row whose key codec is the signing codec the
/// suite names
const fn sig_row(suite: &'static str, codec: Codec, cap: usize) -> SuiteRow {
    SuiteRow {
        suite,
        key_codec: codec,
        class: SchemeClass::SingleSigner,
        one_time: if is_stateful_codec(codec) {
            OneTimeProperty::OneTime
        } else {
            OneTimeProperty::Reusable
        },
        cap,
        status: SuiteStatus::Active,
    }
}

/// a gate-pending KEM suite row. It publishes its key codec but has no
/// implemented proof system yet, so it fails closed
const fn kem_row(suite: &'static str, codec: Codec, cap: usize) -> SuiteRow {
    SuiteRow {
        suite,
        key_codec: codec,
        class: SchemeClass::SingleSigner,
        one_time: OneTimeProperty::OneTime,
        cap,
        status: SuiteStatus::GatePending,
    }
}

/// the complete scheme-suite registry, one row per registered suite
///
/// Row order: the 34 post-quantum signature suites, the six compat
/// signature suites, the XEdDSA suite, and the 20 gate-pending KEM suites
/// (ML-KEM, FrodoKEM, sntrup, HQC, and the X25519 hybrids). Suite strings and
/// key codecs are globally unique. Gate-pending KEM rows fail closed:
/// they have no implemented proof system. The compat signature rows are
/// build-authorized through the `compat` feature alone and serve no
/// runtime revocation gate of their own.
pub const SCHEME_SUITES: [SuiteRow; 61] = [
    // post-quantum signature suites, cap 256 KiB
    sig_row("xmss-2-10-256-v1", Codec::XmssSha210256Msig, CAP_PQ_SIG),
    sig_row("xmss-2-16-256-v1", Codec::XmssSha216256Msig, CAP_PQ_SIG),
    sig_row("xmss-2-20-256-v1", Codec::XmssSha220256Msig, CAP_PQ_SIG),
    sig_row("ml-dsa-65-v1", Codec::MlDsa65Msig, CAP_PQ_SIG),
    sig_row("ml-dsa-87-v1", Codec::MlDsa87Msig, CAP_PQ_SIG),
    sig_row(
        "slh-dsa-sha2-128f-v1",
        Codec::SlhDsaSha2128FMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-128s-v1",
        Codec::SlhDsaSha2128SMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-192f-v1",
        Codec::SlhDsaSha2192FMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-192s-v1",
        Codec::SlhDsaSha2192SMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-256f-v1",
        Codec::SlhDsaSha2256FMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-sha2-256s-v1",
        Codec::SlhDsaSha2256SMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-128f-v1",
        Codec::SlhDsaShake128FMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-128s-v1",
        Codec::SlhDsaShake128SMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-192f-v1",
        Codec::SlhDsaShake192FMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-192s-v1",
        Codec::SlhDsaShake192SMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-256f-v1",
        Codec::SlhDsaShake256FMsig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "slh-dsa-shake-256s-v1",
        Codec::SlhDsaShake256SMsig,
        CAP_PQ_SIG,
    ),
    sig_row("mayo-1-v1", Codec::Mayo1Msig, CAP_PQ_SIG),
    sig_row("mayo-3-v1", Codec::Mayo3Msig, CAP_PQ_SIG),
    sig_row("mayo-5-v1", Codec::Mayo5Msig, CAP_PQ_SIG),
    sig_row("fn-dsa-512-v1", Codec::FnDsa512Msig, CAP_PQ_SIG),
    sig_row("fn-dsa-1024-v1", Codec::FnDsa1024Msig, CAP_PQ_SIG),
    sig_row(
        "lamport-merkle-sha3-512-v1",
        Codec::LamportMerkleSha3512Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha3-384-v1",
        Codec::LamportMerkleSha3384Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha3-256-v1",
        Codec::LamportMerkleSha3256Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha2-512-v1",
        Codec::LamportMerkleSha2512Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha2-384-v1",
        Codec::LamportMerkleSha2384Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-sha2-256-v1",
        Codec::LamportMerkleSha2256Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-blake2b-512-v1",
        Codec::LamportMerkleBlake2B512Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-blake2s-256-v1",
        Codec::LamportMerkleBlake2S256Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-blake3-256-v1",
        Codec::LamportMerkleBlake3256Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-blake3-512-v1",
        Codec::LamportMerkleBlake3512Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-shake-128-v1",
        Codec::LamportMerkleShake128Sig,
        CAP_PQ_SIG,
    ),
    sig_row(
        "lamport-merkle-shake-256-v1",
        Codec::LamportMerkleShake256Sig,
        CAP_PQ_SIG,
    ),
    // compat signature suites, cap 4 KiB, authorization under the compat feature
    sig_row("eddsa-msig-v1", Codec::EddsaMsig, CAP_COMPAT_SIG),
    sig_row("es256k-msig-v1", Codec::Es256KMsig, CAP_COMPAT_SIG),
    sig_row("es256-msig-v1", Codec::Es256Msig, CAP_COMPAT_SIG),
    sig_row("es384-msig-v1", Codec::Es384Msig, CAP_COMPAT_SIG),
    sig_row("es521-msig-v1", Codec::Es521Msig, CAP_COMPAT_SIG),
    sig_row("rs256-msig-v1", Codec::Rs256Msig, CAP_COMPAT_SIG),
    // XEdDSA over an X25519 key, cap 4 KiB, key publication only: the
    // suite publishes X25519 keys and signs through the multi-key
    // XEdDSA view
    SuiteRow {
        suite: "xeddsa-x25519-v1",
        key_codec: Codec::X25519Pub,
        class: SchemeClass::SingleSigner,
        one_time: OneTimeProperty::Reusable,
        cap: CAP_XEDDSA,
        status: SuiteStatus::Active,
    },
    // gate-pending KEM suites: registered keys only, fail closed
    kem_row("ml-kem-768-vg-v1", Codec::Mlkem768Pub, CAP_ML_KEM),
    kem_row("ml-kem-1024-vg-v1", Codec::Mlkem1024Pub, CAP_ML_KEM),
    kem_row(
        "frodokem-640-aes-vg-v1",
        Codec::FrodoKem640AesPub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-640-shake-vg-v1",
        Codec::FrodoKem640ShakePub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-976-aes-vg-v1",
        Codec::FrodoKem976AesPub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-976-shake-vg-v1",
        Codec::FrodoKem976ShakePub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-1344-aes-vg-v1",
        Codec::FrodoKem1344AesPub,
        CAP_FRODOKEM,
    ),
    kem_row(
        "frodokem-1344-shake-vg-v1",
        Codec::FrodoKem1344ShakePub,
        CAP_FRODOKEM,
    ),
    kem_row("sntrup-761-vg-v1", Codec::Sntrup761Pub, CAP_UNSET),
    kem_row("sntrup-857-vg-v1", Codec::Sntrup857Pub, CAP_UNSET),
    kem_row("sntrup-953-vg-v1", Codec::Sntrup953Pub, CAP_UNSET),
    kem_row("sntrup-1013-vg-v1", Codec::Sntrup1013Pub, CAP_UNSET),
    kem_row("sntrup-1277-vg-v1", Codec::Sntrup1277Pub, CAP_UNSET),
    kem_row("hqc-128-vg-v1", Codec::Hqc128Pub, CAP_UNSET),
    kem_row("hqc-192-vg-v1", Codec::Hqc192Pub, CAP_UNSET),
    kem_row("hqc-256-vg-v1", Codec::Hqc256Pub, CAP_UNSET),
    kem_row(
        "x25519-sntrup761-vg-v1",
        Codec::X25519Sntrup761Pub,
        CAP_UNSET,
    ),
    kem_row("x25519-mlkem768-vg-v1", Codec::X25519Mlkem768Pub, CAP_UNSET),
    kem_row(
        "x25519-frodokem640aes-vg-v1",
        Codec::X25519Frodokem640AesPub,
        CAP_UNSET,
    ),
    kem_row(
        "x25519-frodokem640shake-vg-v1",
        Codec::X25519Frodokem640ShakePub,
        CAP_UNSET,
    ),
];

/// whether every row of a scheme-suite slice pairs its cap and status
/// legally
///
/// An [`SuiteStatus::Active`] row must carry a cap other than
/// [`CAP_UNSET`], and only a [`SuiteStatus::GatePending`] row may carry
/// [`CAP_UNSET`]: a provider consult only rejects proof payloads that
/// exceed a row's cap, so an active row without a cap would accept proof
/// payloads up to the container decode limit. The `const` block next to
/// [`SCHEME_SUITES`] asserts this over the registry, so a registry edit
/// that breaks the pairing stops the build.
const fn registry_caps_complete(rows: &[SuiteRow]) -> bool {
    let mut i = 0;
    while i < rows.len() {
        let row = &rows[i];
        if matches!(row.status, SuiteStatus::Active) && row.cap == CAP_UNSET {
            return false;
        }
        if row.cap == CAP_UNSET && !matches!(row.status, SuiteStatus::GatePending) {
            return false;
        }
        i += 1;
    }
    true
}

/// the compile-time cap-status invariant of [`SCHEME_SUITES`]
///
/// The assertion runs [`registry_caps_complete`] over the registry, so a
/// registry edit that breaks the pairing above fails to build with this
/// message.
const _: () = assert!(
    registry_caps_complete(&SCHEME_SUITES),
    "the scheme-suite registry has an Active row with cap CAP_UNSET, or a CAP_UNSET row whose status is not GatePending",
);

/// the registered suite row of a scheme-suite string, matching
/// case-sensitively
///
/// The lookup is total over [`SCHEME_SUITES`]: every registered suite
/// string resolves to exactly one row, and any other string resolves to
/// `None`.
#[must_use]
pub fn suite_for_name(suite: &str) -> Option<&'static SuiteRow> {
    SCHEME_SUITES.iter().find(|row| row.suite == suite)
}

/// the registered suite row of a published key codec
///
/// Every registered suite names exactly one key codec, so the lookup
/// resolves for each registered key codec and is `None` for every codec
/// the registry does not publish.
#[must_use]
pub fn suite_for_key_codec(codec: Codec) -> Option<&'static SuiteRow> {
    SCHEME_SUITES.iter().find(|row| row.key_codec == codec)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// every registry row pairs its cap and status legally
    #[test]
    fn test_registry_rows_pair_caps_and_status() {
        assert!(registry_caps_complete(&SCHEME_SUITES));
        for row in &SCHEME_SUITES {
            if row.status == SuiteStatus::Active {
                assert_ne!(
                    row.cap, CAP_UNSET,
                    "suite {} is Active with cap CAP_UNSET",
                    row.suite
                );
            }
            if row.cap == CAP_UNSET {
                assert_eq!(
                    row.status,
                    SuiteStatus::GatePending,
                    "suite {} carries cap CAP_UNSET but is not GatePending",
                    row.suite
                );
            }
        }
    }

    /// suite strings and key codecs are globally unique, and both lookups
    /// resolve every row
    #[test]
    fn test_registry_lookups_are_total_and_unique() {
        for (i, row) in SCHEME_SUITES.iter().enumerate() {
            let by_name = suite_for_name(row.suite).unwrap();
            assert_eq!(by_name.suite, row.suite);
            let by_codec = suite_for_key_codec(row.key_codec).unwrap();
            assert_eq!(by_codec.key_codec, row.key_codec);
            for other in SCHEME_SUITES.iter().skip(i + 1) {
                assert_ne!(row.suite, other.suite, "duplicate suite string");
                assert_ne!(row.key_codec, other.key_codec, "duplicate key codec");
            }
        }
        assert!(suite_for_name("no-such-suite-v1").is_none());
        assert!(suite_for_key_codec(Codec::Identity).is_none());
    }

    /// the one-time classification follows the stateful codec set: the
    /// XMSS and Lamport-Merkle rows classify one-time, the other
    /// signature rows classify reusable, and the gate-pending KEM rows
    /// classify one-time
    #[test]
    fn test_one_time_classification_follows_the_stateful_codec_set() {
        for row in &SCHEME_SUITES {
            if matches!(row.status, SuiteStatus::GatePending) {
                assert_eq!(row.one_time, OneTimeProperty::OneTime);
            } else {
                let expected = if is_stateful_codec(row.key_codec) {
                    OneTimeProperty::OneTime
                } else {
                    OneTimeProperty::Reusable
                };
                assert_eq!(
                    row.one_time, expected,
                    "suite {} carries the wrong one-time classification",
                    row.suite
                );
            }
        }
        assert_eq!(
            suite_for_name("xmss-2-10-256-v1").unwrap().one_time,
            OneTimeProperty::OneTime
        );
        assert_eq!(
            suite_for_name("ml-dsa-65-v1").unwrap().one_time,
            OneTimeProperty::Reusable
        );
    }

    /// the registry carries the spec row counts: 34 post-quantum signature
    /// suites, 6 compat suites, the XEdDSA suite, and 20 gate-pending KEM
    /// suites
    #[test]
    fn test_registry_row_counts() {
        let pq = SCHEME_SUITES
            .iter()
            .take(34)
            .filter(|row| row.cap == CAP_PQ_SIG && row.status == SuiteStatus::Active)
            .count();
        assert_eq!(pq, 34);
        let compat = SCHEME_SUITES
            .iter()
            .skip(34)
            .take(6)
            .filter(|row| row.cap == CAP_COMPAT_SIG && row.status == SuiteStatus::Active)
            .count();
        assert_eq!(compat, 6);
        let xeddsa = SCHEME_SUITES
            .iter()
            .skip(40)
            .take(1)
            .filter(|row| row.key_codec == Codec::X25519Pub && row.cap == CAP_XEDDSA)
            .count();
        assert_eq!(xeddsa, 1);
        let kem = SCHEME_SUITES
            .iter()
            .skip(41)
            .filter(|row| row.status == SuiteStatus::GatePending)
            .count();
        assert_eq!(kem, 20);
    }

    /// the XEdDSA row serves key publication alone: it stays active with
    /// the X25519 public key codec as its published key codec
    #[test]
    fn test_xeddsa_row_serves_key_publication() {
        let row = suite_for_name("xeddsa-x25519-v1").unwrap();
        assert_eq!(row.key_codec, Codec::X25519Pub);
        assert_eq!(row.status, SuiteStatus::Active);
        assert_eq!(row.cap, CAP_XEDDSA);
        assert_eq!(row.class, SchemeClass::SingleSigner);
        assert_eq!(row.one_time, OneTimeProperty::Reusable);
        assert_eq!(SchemeClass::SingleSigner.wire(), 0);
        assert_eq!(OneTimeProperty::OneTime.wire(), 1);
    }
}
