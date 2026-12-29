// SPDX-License-Identifier: Apache-2.0

//! The runtime crypto supplier of the log run
//!
//! [`crate::provider::PlogProvider`] implements the
//! [crypto provider trait](multi_proof::provider::CryptoProvider) of
//! one run over the keyring it owns. The purpose of the run fixes at
//! construction, and the codec allowlist of that purpose gates the
//! signature methods, so one provider authorizes exactly one purpose.
//!
//! ## Keyring and handles
//!
//! Each held key files under its handle. The handle bytes are the
//! canonical `Multikey` wire bytes of the key's derived public key: the
//! same byte form the check methods receive as their public key. A key
//! whose public part fails derivation files under no handle, so its only
//! effect is its own absence from the keyring.
//!
//! The provider never hands secret key bytes out. The sign methods
//! resolve a handle against the keyring and use the held key in place,
//! and no display string, error, or return value of the provider carries
//! secret material.
//!
//! ## Method boundaries
//!
//! The provider runs the cryptographic operation a transcript command
//! names, and the stack owns the challenge: the Challenge-tag rule, where
//! only a value from the run's own squeeze may enter a sign, belongs to
//! the transcript interpreter and not to the provider, which takes the
//! challenge bytes at face value.
//!
//! `hash` returns the canonical multihash framing of the digest, and
//! `check_preimage` reads the codec of the digest it checks from that
//! framing, so one framed form rides every digest of the run.
//!
//! `encapsulate` output frames the optional ephemeral key of the sealing
//! scheme in front of the sealed bytes: an empty varbytes field when the
//! scheme carries no ephemeral key, and the ephemeral `Multikey` wire
//! otherwise. `check_decapsulate` splits the same framing, so one sealed
//! form round-trips through the provider.
//!
//! ## Stateful keys
//!
//! A stateful one-time signing key consumes one leaf per sign. The sign
//! path delivers the successor state to the registered persister before
//! anything leaves the provider, then backs the consumed leaf in the run
//! ledger, so a second sign under the same stateful handle inside one
//! run rejects, and the persisted state stays ahead of every consumption
//! whatever the rest of the run goes on to do. Without a registered
//! persister, a stateful sign fails closed.
//!
//! ## Error shape
//!
//! Every failure maps into [`crate::provider::ProviderError`], whose
//! variant set stays
//! small and whose displays carry no key material. A method that cannot
//! run reports an error, and a check that ran reports its cryptographic
//! outcome in the [`crate::provider::Check`] result.

pub mod allowlist;
pub mod guard;
pub mod registry;

mod signature;
mod xeddsa;

use crate::pairs::OneTimePairs;
use crate::proof::Purpose;
use crate::provider::registry::{SchemeClass, suite_for_key_codec};
pub use guard::LeafViolation;
pub use guard::SignStateGuard;
use multi_hash::Multihash;
use multi_key::{Multikey, ViewBuilder as KeyViewBuilder};
use multi_proof::provider::{CryptoProvider, MpcithInputs, Verdict};
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_util::{CodecInfo, Varbytes};
pub(crate) use signature::{is_stateful_codec, signing_codec_for_public_key, stateful_leaf_index};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The AEAD codec of the provider's sealings
///
/// The extended-nonce AEAD gives every sealing a fresh 24-byte nonce, so
/// two sealings under one KEM shared secret never reuse a nonce.
const SEAL_AEAD_CODEC: multi_codec::Codec = multi_codec::Codec::Xchacha20Poly1305;

/// The domain context of every possession proof of the log
///
/// The context rides the provider call of the possession proof, beside
/// the challenge the key-publication lock squeezes: 64 octets over the
/// entry body, the op index, and the published key.
pub const POSSESSION_CONTEXT: &[u8] = b"provenance-log/possession-v1";

/// The pass or fail outcome of one check
///
/// A passed signature check carries the detail of the public key the
/// check spoke for, the registry classification of its proof codec, and
/// the one-time leaf the check consumed. A failed check and every check
/// with no key material carry no detail. The values are not `Copy`: the
/// detail moves with the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// whether the check passed
    passed: bool,
    /// the detail of the passed signature check
    detail: Option<PassDetail>,
}

impl Check {
    /// the outcome of one passed check, with its optional detail
    #[must_use]
    pub const fn pass(detail: Option<PassDetail>) -> Self {
        Self {
            passed: true,
            detail,
        }
    }

    /// the outcome of one failed check
    #[must_use]
    pub const fn fail() -> Self {
        Self {
            passed: false,
            detail: None,
        }
    }

    /// whether the check passed
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.passed
    }

    /// whether the check failed
    #[must_use]
    pub const fn failed(&self) -> bool {
        !self.passed
    }
}

impl Verdict for Check {
    fn passed(&self) -> bool {
        self.passed
    }
}

/// The pass detail a check verdict exposes
///
/// The interpreter of the log binds the check type of the provider to
/// this trait, so the passed plain check of a run records the detail of
/// its verdict. A verdict type without signature details exposes none,
/// and the passed grant checks of the transcript set speak for nobody
/// when their verdicts name none: the run of one rejects at the check.
pub trait PassDetailled {
    /// the detail of the passed signature check
    ///
    /// A failed check, and a check with no signature key material,
    /// expose none.
    fn pass_detail(&self) -> Option<&PassDetail>;
}

impl PassDetailled for Check {
    fn pass_detail(&self) -> Option<&PassDetail> {
        self.detail.as_ref()
    }
}

/// The detail of one passed signature check
///
/// The key carries the Multikey byte form of the public key the check
/// spoke for, the class carries the registry classification of the proof
/// codec, and the leaf carries the one-time leaf position the check
/// consumed for a stateful codec. A codec that carries no one-time
/// state carries no leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassDetail {
    /// the public key the passed check spoke for
    pub key: Vec<u8>,
    /// the registry classification of the proof codec
    pub class: SchemeClass,
    /// the one-time leaf position the check consumed
    pub leaf: Option<u64>,
}

impl PassDetail {
    /// the detail of a threshold pass: the class is the threshold class,
    /// and the leaf comes from the check of the key
    ///
    /// The threshold pass of the run sets the class of the detail to
    /// [`SchemeClass::Threshold`] alone: the threshold rule outranks the
    /// classification of the slot codec.
    #[must_use]
    pub fn threshold(key: Vec<u8>, leaf: Option<u64>) -> Self {
        Self {
            key,
            class: SchemeClass::Threshold,
            leaf,
        }
    }
}

/// The failure modes of the provider
///
/// A variant names what the method could not do. The underlying crate
/// errors never cross the provider boundary structurally, and no display
/// carries key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProviderError {
    /// a framed input failed its decode, and the text names the frame
    #[error("the {0} bytes failed their decode")]
    CodecDecode(&'static str),

    /// the codec names no algorithm the provider serves
    #[error("codec {0} names no algorithm this provider serves")]
    UnknownCodec(multi_codec::Codec),

    /// the codec is defined but pairs with no registered scheme suite
    #[error("codec {0} pairs with no registered scheme suite")]
    CodecNotRegistered(multi_codec::Codec),

    /// the codec is outside the codec allowlist of the run's purpose in
    /// this build
    #[error("codec {codec} is not authorized for the purpose of this build")]
    CodecNotAuthorized {
        /// the rejected codec
        codec: multi_codec::Codec,
        /// the purpose the run serves
        purpose: Purpose,
    },

    /// the signature codec pairs with another key algorithm than the
    /// public key carries
    ///
    /// The pairing is a property of the two inputs, not a fault of
    /// either: a lock that probes several keys in turn — the standing
    /// entry-authorization lock checks the recovery key before the
    /// primary — hands a signature of one algorithm to a key of another
    /// on every probe that is not its own. The signature checks report
    /// the mismatch as a failed check, so the lock falls through to its
    /// next key; the variant names the pair for the callers that read
    /// the pairing directly.
    #[error("the {signature} signature pairs with no {key} key")]
    AlgorithmMismatch {
        /// the signature codec
        signature: multi_codec::Codec,
        /// the key codec the signature does not pair with
        key: multi_codec::Codec,
    },

    /// the handle names no key the provider holds
    #[error("the key handle names no key this provider holds")]
    UnknownHandle,

    /// a one-time leaf was consumed twice inside one run, or a leaf
    /// index regressed below a consumed one
    #[error("the one-time leaf state of the run was violated")]
    StatefulGuardViolation,

    /// a stateful sign ran without a registered persister, so the
    /// successor state had nowhere to go
    #[error("a stateful key signed without a key persister registered")]
    StatefulKeyWithoutPersist,

    /// the MPC-in-the-head check could not run, and the text names the
    /// reason
    #[error("the mpcith check could not run: {0}")]
    Mpcith(String),

    /// the hash operation could not run, and the text names the reason
    #[error("the hash operation could not run: {0}")]
    Hash(String),

    /// the signature operation could not run, and the text names the
    /// reason
    #[error("the signature operation could not run: {0}")]
    Signature(String),

    /// the encapsulation or the decapsulation could not run, and the
    /// text names the reason
    #[error("the encapsulation could not run: {0}")]
    Encapsulation(String),

    /// key material could not serve the method, and the text names the
    /// reason
    #[error("the key material could not serve the method: {0}")]
    KeyMaterial(String),

    /// the codec carries no proof of possession this build makes
    ///
    /// The ML-KEM suites and every other registered KEM codec carry no
    /// implemented proof of possession, and the signature keys prove
    /// possession through their own signature form. A KEM key's
    /// publication therefore fails closed.
    #[error("the {codec} key carries no proof of possession this build makes")]
    PossessionUnsupported {
        /// the codec of the key whose possession could not be proved
        codec: multi_codec::Codec,
    },

    /// the digest length does not match the output length of its
    /// function
    #[error("the {codec} digest carries {got} octets, and the function makes {expected}")]
    DigestLength {
        /// the digest codec
        codec: multi_codec::Codec,
        /// the output length of the function
        expected: usize,
        /// the length the digest carried
        got: usize,
    },
}

/// the successor-delivery closure the persister holds
type PersistClosure = Box<dyn FnMut(&Multikey) + Send>;

/// The runtime crypto supplier of one run
///
/// The provider holds the secret keys of the run under their handles, the
/// one-time consumption ledger of the run, and the optional persister of
/// stateful key successors. All mutation goes through interior
/// mutability, so the provider shares across one run.
pub struct PlogProvider {
    /// the run purpose whose codec allowlist gates the signature methods
    purpose: Purpose,

    /// the held keys, filed under the `Multikey` wire bytes of their
    /// derived public keys
    ///
    /// The map handle is the public byte form of the key, the byte form
    /// the check methods receive, so the handle alone rides every
    /// disclosure. The map value is the full key form the run holds in
    /// place: the sign methods pass the held key by reference to the
    /// codec machinery of its family (`signature`, `xeddsa`, and the
    /// stateful sign view), and the provider
    /// itself copies, extracts, and emits no secret byte of it.
    keys: BTreeMap<Vec<u8>, Multikey>,

    /// the one-time leaf consumption of the run
    guard: Mutex<SignStateGuard>,

    /// the persister of stateful key successors
    persist: Mutex<Option<PersistClosure>>,
}

impl PlogProvider {
    /// a provider over the given purpose and keys
    ///
    /// Each key files under the `Multikey` wire bytes of its derived
    /// public key, and a key that fails its derivation files under no
    /// handle. The persister registers through
    /// [the persister closure](Self::persist_with) before the run signs with a
    /// stateful one-time codec.
    #[must_use]
    pub fn new(purpose: Purpose, keys: Vec<Multikey>) -> Self {
        let mut ring = BTreeMap::new();
        for key in keys {
            if let Ok(handle) = handle_of(&key) {
                ring.insert(handle, key);
            }
        }
        Self {
            purpose,
            keys: ring,
            guard: Mutex::new(SignStateGuard::new()),
            persist: Mutex::new(None),
        }
    }

    /// registers the persister of stateful key successors
    ///
    /// The provider calls the closure with the successor state of every
    /// stateful one-time key at the sign that consumes one of its leaves,
    /// before the signature bytes leave the method.
    #[must_use]
    pub fn persist_with<F>(self, persist: F) -> Self
    where
        F: FnMut(&Multikey) + Send + 'static,
    {
        *lock(&self.persist) = Some(Box::new(persist));
        self
    }

    /// shares the persisted one-time consumption of the site with the
    /// run
    ///
    /// The record joins the run by shared ownership, so the run rejects
    /// a signature whose one-time state position the record already
    /// carries, the same rule the run applies to the positions its
    /// checks and signs consume. The seed never removes a position:
    /// consumed state only grows. The run holds none of the record's
    /// bytes and none of the record's positions in its own ledger: the
    /// record rides the pass's runs by reference count, and a copy per
    /// run would turn a replay over many entries quadratic.
    #[must_use]
    pub fn with_seed(self, seed: Arc<OneTimePairs>) -> Self {
        lock(&self.guard).with_seed(seed);
        self
    }

    /// records the leaf positions the entry's earlier runs consumed
    ///
    /// The carried positions join the run's own ledger, so a later run
    /// of one entry rejects a leaf position an earlier run of the same
    /// entry consumed. The positions ride the run beside the shared
    /// seed, whose share the run also reads.
    #[must_use]
    pub fn with_carry(self, carry: &OneTimePairs) -> Self {
        lock(&self.guard).with_carry(carry);
        self
    }

    /// one record of the consumption this run collected
    ///
    /// The record carries the shared consumption the run was seeded
    /// over and every position the run's checks and signs consumed, so
    /// a caller reads the whole ledger view the run holds.
    #[must_use]
    pub fn consumed_snapshot(&self) -> OneTimePairs {
        let ledger = lock(&self.guard);
        let mut record = additions_of(&ledger);
        for (key, positions) in ledger.seed().iter() {
            for position in positions {
                record.insert(key, *position);
            }
        }
        drop(ledger);
        record
    }

    /// one record of the positions this run collected over its seed
    ///
    /// The record holds the carry the run was built with and every
    /// position the run's checks and signs consumed, and the shared
    /// record the run was seeded over stays out, so a thread-of-runs
    /// caller carries the entry's own additions across the runs without
    /// replaying the shared seed.
    #[must_use]
    pub fn consumed_additions(&self) -> OneTimePairs {
        let ledger = lock(&self.guard);
        let record = additions_of(&ledger);
        drop(ledger);
        record
    }

    /// the shared body of the two signature checks
    ///
    /// The signature object decodes completely and canonically
    /// re-encodes, its codec pairs with the algorithm of the public key,
    /// the codec allowlist of the run's purpose admits the signing
    /// codec, a combined form carries exactly the expected message, the
    /// low-s bound holds for the ECDSA codecs that carry one, and a
    /// stateful form takes its leaf into the run ledger after its verify
    /// passed: a failed verify records none of the positions it named,
    /// so the ledger carries only leaves a verified signature consumed.
    ///
    /// # Errors
    ///
    /// Reports the framing, pairing, allowlist, and glue errors of
    /// [`ProviderError`] when the check cannot run.
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        message: Option<&[u8]>,
        combined: bool,
    ) -> Result<Check, ProviderError> {
        let ms = signature::decode_multisig(signature)?;
        let public = crate::serde::decode_multikey(public_key)
            .map_err(|_| ProviderError::CodecDecode("public key"))?;
        // the pairing of the signature algorithm with the key algorithm:
        // a mismatch is a failed check, not an abort, so a lock that
        // probes several keys in turn falls through to its next key
        let algorithm = match signature::pair(&ms, &public) {
            Ok(algorithm) => algorithm,
            Err(ProviderError::AlgorithmMismatch { .. }) => return Ok(Check::fail()),
            Err(error) => return Err(error),
        };
        if !allowlist::authorize(self.purpose, algorithm) {
            return Err(ProviderError::CodecNotAuthorized {
                codec: algorithm,
                purpose: self.purpose,
            });
        }
        if combined {
            let Some(expected) = message else {
                return Err(ProviderError::CodecDecode("combined message"));
            };
            if ms.message.as_slice() != expected {
                return Ok(Check::fail());
            }
        }
        if xeddsa::is_xeddsa_codec(algorithm) {
            return signature::crypto_verify(&public, &ms, message)
                .map(|passed| signed_check(passed, public_key, algorithm, None));
        }
        signature::reject_high_s(algorithm, &ms)?;
        if is_stateful_codec(algorithm) {
            let leaf = stateful_leaf_index(algorithm, &ms)?;
            let result = signature::crypto_verify(&public, &ms, message);
            if result == Ok(true) {
                let mut ledger = lock(&self.guard);
                ledger
                    .record_leaf(public_key, leaf)
                    .map_err(|_| ProviderError::StatefulGuardViolation)?;
            }
            return result.map(|passed| signed_check(passed, public_key, algorithm, Some(leaf)));
        }
        signature::crypto_verify(&public, &ms, message)
            .map(|passed| signed_check(passed, public_key, algorithm, None))
    }
}

/// the check outcome of one signature check
///
/// A failed check carries no detail. A passed check carries the pass
/// detail of the check: the Multikey byte form of the checked public
/// key, the registry classification of the proof codec, and the
/// one-time leaf the check consumed.
fn signed_check(
    passed: bool,
    public_key: &[u8],
    algorithm: multi_codec::Codec,
    leaf: Option<u64>,
) -> Check {
    if !passed {
        return Check::fail();
    }
    let class = suite_for_key_codec(algorithm).map_or(SchemeClass::SingleSigner, |row| row.class);
    Check::pass(Some(PassDetail {
        key: Vec::from(public_key),
        class,
        leaf,
    }))
}

impl CryptoProvider for PlogProvider {
    type Check = Check;
    type Error = ProviderError;

    fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
        hash_data(data, codec)
    }

    fn sign(
        &self,
        _context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let Some(key) = self.keys.get(key_handle) else {
            return Err(ProviderError::UnknownHandle);
        };
        let signing = signature::signing_codec_for_secret_key(key.codec())
            .ok_or_else(|| ProviderError::CodecNotRegistered(key.codec()))?;
        if !allowlist::authorize(self.purpose, signing) {
            return Err(ProviderError::CodecNotAuthorized {
                codec: signing,
                purpose: self.purpose,
            });
        }
        if xeddsa::is_xeddsa_codec(signing) {
            let signed = xeddsa::sign(key, challenge)?;
            return Ok(signature::multisig_wire_bytes(&signed));
        }
        if !is_stateful_codec(signing) {
            let signed = signature::sign(key, challenge)?;
            return Ok(signature::multisig_wire_bytes(&signed));
        }
        // a stateful one-time key consumes one leaf per sign: the
        // successor state leaves first, then the ledger backs the leaf
        // the signature consumed, so a second sign of the same handle
        // inside this run rejects
        if lock(&self.persist).is_none() {
            return Err(ProviderError::StatefulKeyWithoutPersist);
        }
        let view = KeyViewBuilder::new(key)
            .sign()
            .build()
            .map_err(|e| ProviderError::Signature(e.to_string()))?;
        let (signed, advanced) = view
            .sign_advance(challenge, false, None)
            .map_err(|e| ProviderError::Signature(e.to_string()))?;
        persist_key(&self.persist, &advanced);
        let leaf = stateful_leaf_index(signing, &signed)?;
        lock(&self.guard)
            .record_leaf(key_handle, leaf)
            .map_err(|_| ProviderError::StatefulGuardViolation)?;
        Ok(signature::multisig_wire_bytes(&signed))
    }

    fn encapsulate(&self, plaintext: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
        encapsulate(plaintext, public_key, self.purpose)
    }

    fn check_decapsulate(
        &self,
        sealed: &[u8],
        expected: &[u8],
        key_handle: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        let Some(key) = self.keys.get(key_handle) else {
            return Err(ProviderError::UnknownHandle);
        };
        let opened = open_sealed(sealed, key)?;
        Ok(if opened == expected {
            Check::pass(None)
        } else {
            Check::fail()
        })
    }

    fn check_combined_signature(
        &self,
        signature: &[u8],
        expected_msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.check_signature(signature, public_key, Some(expected_msg), true)
    }

    fn check_detached_signature(
        &self,
        _context: &[u8],
        signature: &[u8],
        msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.check_signature(signature, public_key, Some(msg), false)
    }

    fn check_preimage(&self, preimage: &[u8], digest: &[u8]) -> Result<Self::Check, Self::Error> {
        check_preimage(preimage, digest)
    }

    fn prove_possession(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let Some(key) = self.keys.get(key_handle) else {
            return Err(ProviderError::UnknownHandle);
        };
        // a signature key proves possession with its own signature form
        // over the challenge, through the sign path of the run, whose
        // purpose allowlist and one-time ledger the possession proof
        // honors like any other signature
        if signature::signing_codec_for_secret_key(key.codec()).is_some() {
            return self.sign(context, challenge, key_handle);
        }
        // every other codec carries no proof of possession this build
        // makes, and its publication fails closed
        Err(ProviderError::PossessionUnsupported { codec: key.codec() })
    }

    fn check_possession(
        &self,
        _context: &[u8],
        proof: &[u8],
        message: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        let recipient = crate::serde::decode_multikey(public_key)
            .map_err(|_| ProviderError::CodecDecode("possession public key"))?;
        // a KEM key carries no proof of possession this build makes, and
        // its check fails closed before the signature form
        if allowlist::is_kem_codec(recipient.codec()) {
            return Err(ProviderError::PossessionUnsupported {
                codec: recipient.codec(),
            });
        }
        self.check_signature(proof, public_key, Some(message), false)
    }

    /// the MPCitH check of the provider set, whose family the set keeps
    /// outside: every check fails closed, and the text names the family
    /// the provider does not serve
    fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
        Err(ProviderError::Mpcith(
            "the mpcith family is outside the provider set of this build".to_string(),
        ))
    }
}

/// The factory of the run providers of a log
///
/// A log replay builds one provider per lock run over the one-time
/// record the pass threads, and takes the positions the run collected
/// back. The record rides the factory in two parts: the `seed` the
/// replay shares with every run of the pass by reference count alone,
/// and the `carry` of the positions the entry's earlier runs consumed,
/// which stays as small as the entry's own consumption. The factory is
/// the seam the caller plugs its own crypto provider into:
/// [`PlogProviders`] reproduces the default provider construction
/// exactly, and a custom factory serves its own [`CryptoProvider`] for
/// the same calls.
///
/// The factory carries no behavior of its own: the shape of the run —
/// the order of the runs, the purposes, and the providers' calls — the
/// replay fixes, and the factory names only what the run builds.
pub trait ProviderFactory {
    /// The provider the factory builds for one run
    ///
    /// The check type of the provider carries the pass detail the
    /// passes of the replay record, exactly as the check of
    /// [`PlogProvider`] carries.
    type Provider: CryptoProvider<Check: PassDetailled>;

    /// one provider for one run of the purpose
    ///
    /// The `seed` is the shared one-time record the pass threads, whose
    /// leaf positions the run rejects the way it rejects the positions
    /// it backs itself. The `carry` holds the positions the entry's
    /// earlier runs consumed, so a later run of one entry rejects a
    /// leaf an earlier run consumed. A run must not copy the seed into
    /// its own state: the replay hands the same seed to every run of
    /// the pass, and a copy per run turns a replay over many entries
    /// quadratic.
    fn for_run(
        &self,
        purpose: Purpose,
        seed: Arc<OneTimePairs>,
        carry: &OneTimePairs,
    ) -> Self::Provider;

    /// the record the run collected
    ///
    /// The record holds the `carry` the run was built with and every
    /// position the run's checks and signs consumed, and the positions
    /// the shared seed carries stay out: the seed rides the runs of the
    /// pass by shared ownership, and the replay merges the entry's own
    /// additions alone.
    fn consumed(provider: &Self::Provider) -> OneTimePairs;
}

impl<F> ProviderFactory for &F
where
    F: ProviderFactory + ?Sized,
{
    type Provider = F::Provider;

    fn for_run(
        &self,
        purpose: Purpose,
        seed: Arc<OneTimePairs>,
        carry: &OneTimePairs,
    ) -> Self::Provider {
        (**self).for_run(purpose, seed, carry)
    }

    fn consumed(provider: &Self::Provider) -> OneTimePairs {
        F::consumed(provider)
    }
}

/// The default provider factory of the log
///
/// A unit struct whose every run builds [`PlogProvider::new`] over the
/// run purpose with an empty keyring, seeded on the shared record the
/// pass threads and the carried additions of the entry's earlier runs,
/// and whose collect is the run's own additions over the seed. The
/// wrapper entry points [`crate::log::Log::verify`] and
/// [`crate::log::Log::try_append`] pin it, and the default
/// [`crate::genesis::run`] threads it through the validation replay,
/// so the default behavior of the log stays byte-compatible with the
/// construction the factory carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlogProviders;

impl ProviderFactory for PlogProviders {
    type Provider = PlogProvider;

    fn for_run(
        &self,
        purpose: Purpose,
        seed: Arc<OneTimePairs>,
        carry: &OneTimePairs,
    ) -> Self::Provider {
        PlogProvider::new(purpose, Vec::new())
            .with_seed(seed)
            .with_carry(carry)
    }

    fn consumed(provider: &Self::Provider) -> OneTimePairs {
        additions_of(&lock(&provider.guard))
    }
}

/// the `Multikey` wire bytes of the public key one held key derives
///
/// # Errors
///
/// Reports [`ProviderError::KeyMaterial`] when the key derives no public
/// key.
fn handle_of(key: &Multikey) -> Result<Vec<u8>, ProviderError> {
    let public = KeyViewBuilder::new(key)
        .conv()
        .build()
        .and_then(|view| view.to_public_key())
        .map_err(|e| ProviderError::KeyMaterial(e.to_string()))?;
    // the handle rides the Multikey bytes, like every key byte string
    // the log and its provider share
    Ok(Vec::from(&public))
}

/// locks a mutex and recovers from poisoning
///
/// A panic inside one call leaves the value consistent enough to serve,
/// so recovery hands the value out instead of bricking the provider over
/// one poisoned run.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// one record of the leaf sets a run ledger holds
///
/// The record carries the ledger's own positions alone: the carry the
/// run was built with and the leaves the run's checks and signs
/// consumed, in ascending key and position order. The shared record the
/// run reads beside them stays out.
fn additions_of(ledger: &SignStateGuard) -> OneTimePairs {
    let mut record = OneTimePairs::new();
    for (key, positions) in ledger.consumed().iter() {
        for position in positions {
            record.insert(key, *position);
        }
    }
    record
}

/// delivers one successor state to the registered persister
///
/// The provider calls the persister at every stateful sign, so the state
/// on disk stays ahead of every consumed leaf.
fn persist_key(persist: &Mutex<Option<PersistClosure>>, key: &Multikey) {
    if let Some(closure) = lock(persist).as_mut() {
        closure(key);
    }
}

/// the multihash framing of one digest of `data` under `codec`
///
/// The extendable-output `shake` codecs reject: every hash the provider
/// serves produces one fixed output. The `blake3` codec carries one
/// fixed default output, 32 bytes in the standard build and 64 bytes in
/// the `pqc` build, so the one stack input of the `hash` instruction
/// stays the codec alone. The `pqc` build serves the 64-octet digests
/// alone, so a codec whose fixed output is not 64 octets rejects before
/// the hashing runs.
///
/// # Errors
///
/// Reports [`ProviderError::CodecDecode`] for a malformed codec framing,
/// [`ProviderError::UnknownCodec`] for a codec the hash engine does not
/// serve, and [`ProviderError::Hash`] when the
/// hashing itself fails.
fn hash_data(data: &[u8], codec: &[u8]) -> Result<Vec<u8>, ProviderError> {
    let (hash_codec, rest) = multi_codec::Codec::try_decode_from(codec)
        .map_err(|_| ProviderError::CodecDecode("hash codec"))?;
    if !rest.is_empty() {
        return Err(ProviderError::CodecDecode("hash codec"));
    }
    if matches!(
        hash_codec,
        multi_codec::Codec::Shake128 | multi_codec::Codec::Shake256
    ) {
        return Err(ProviderError::UnknownCodec(hash_codec));
    }
    let output = natural_output(hash_codec).ok_or(ProviderError::UnknownCodec(hash_codec))?;
    let mut builder = multi_hash::Builder::new(hash_codec)
        .map_err(|_| ProviderError::UnknownCodec(hash_codec))?;
    builder.update(data);
    if hash_codec == multi_codec::Codec::Blake3 {
        builder.output_len(output);
    }
    let digest = builder
        .try_build()
        .map_err(|e| ProviderError::Hash(e.to_string()))?;
    Ok(Vec::<u8>::from(digest))
}

/// the multihash value of one framed digest ride
///
/// # Errors
///
/// Reports [`ProviderError::CodecDecode`] for a digest that does not
/// decode, and for trailing bytes behind the framing.
fn framed_multihash(bytes: &[u8]) -> Result<Multihash, ProviderError> {
    let (framed, rest) = Multihash::try_decode_from(bytes)
        .map_err(|_| ProviderError::CodecDecode("digest framing"))?;
    if !rest.is_empty() {
        return Err(ProviderError::CodecDecode("digest framing"));
    }
    Ok(framed)
}

/// the preimage check over one multihash-framed digest
///
/// The digest carries its codec in the multihash framing. The codec must
/// be a served fixed-output function, whose digest framing the family
/// decode holds to the output policy length, and the check result
/// compares the digest with the hash of the preimage.
///
/// # Errors
///
/// Reports [`ProviderError::CodecDecode`] for a digest that does not
/// decode, [`ProviderError::UnknownCodec`] for a codec the hash engine
/// does not serve, [`ProviderError::DigestLength`] for a digest whose
/// length is not the output length of its function, and
/// [`ProviderError::Hash`] when the hashing itself fails.
fn check_preimage(preimage: &[u8], digest: &[u8]) -> Result<Check, ProviderError> {
    let framed = framed_multihash(digest)?;
    let codec = framed.codec();
    let want = framed.as_ref().to_vec();
    if matches!(
        codec,
        multi_codec::Codec::Shake128 | multi_codec::Codec::Shake256
    ) {
        return Err(ProviderError::UnknownCodec(codec));
    }
    let expected = natural_output(codec).ok_or(ProviderError::UnknownCodec(codec))?;
    if want.len() != expected {
        return Err(ProviderError::DigestLength {
            codec,
            expected,
            got: want.len(),
        });
    }
    let mut builder =
        multi_hash::Builder::new(codec).map_err(|_| ProviderError::UnknownCodec(codec))?;
    builder.update(preimage);
    if codec == multi_codec::Codec::Blake3 {
        builder.output_len(expected);
    }
    let built = builder
        .try_build()
        .map_err(|e| ProviderError::Hash(e.to_string()))?;
    Ok(if built.as_ref() == want.as_slice() {
        Check::pass(None)
    } else {
        Check::fail()
    })
}

/// the fixed output length of one served hash codec
///
/// The `blake3` output is the fixed length the build serves: 32 bytes in
/// the standard build, and 64 bytes in the `pqc` build, whose every
/// served digest is 64 octets. The other served codecs are fixed-output
/// functions, and their output length is the length of the digest the
/// builder makes over the empty data; under the `pqc` build a codec
/// whose function digest is not 64 octets serves none.
fn natural_output(codec: multi_codec::Codec) -> Option<usize> {
    let natural = if codec == multi_codec::Codec::Blake3 {
        // the served blake3 output is one fixed length the build serves:
        // 32 bytes in the standard build, and 64 bytes in the `pqc`
        // build, whose every served digest is 64 octets
        let len = if cfg!(feature = "pqc") { 64 } else { 32 };
        Some(len)
    } else {
        let mut builder = multi_hash::Builder::new(codec).ok()?;
        builder.update(b"");
        builder.try_build().ok().map(|digest| digest.as_ref().len())
    };
    if cfg!(feature = "pqc") {
        natural.filter(|len| *len == 64)
    } else {
        natural
    }
}

/// the sealed output of one encapsulation
///
/// The recipient codec must pair with a registered KEM suite. The output
/// frames the ephemeral key of the sealing as a varbytes field in front
/// of the sealed bytes, empty when the scheme carries none, and carries
/// the extended-nonce AEAD of the provider as its cipher.
///
/// # Errors
///
/// Reports [`ProviderError::CodecDecode`] for a malformed recipient key,
/// [`ProviderError::CodecNotAuthorized`] for a codec outside the KEM
/// suite lists, and [`ProviderError::Encapsulation`] when the sealing
/// itself fails.
fn encapsulate(
    plaintext: &[u8],
    public_key: &[u8],
    purpose: Purpose,
) -> Result<Vec<u8>, ProviderError> {
    let recipient = crate::serde::decode_multikey(public_key)
        .map_err(|_| ProviderError::CodecDecode("recipient public key"))?;
    let codec = recipient.codec();
    if !allowlist::is_kem_codec(codec) {
        return Err(ProviderError::CodecNotAuthorized { codec, purpose });
    }
    let view = KeyViewBuilder::new(&recipient)
        .seal()
        .build()
        .map_err(|e| ProviderError::Encapsulation(e.to_string()))?;
    let (sealed, ephemeral) = view
        .seal(plaintext, SEAL_AEAD_CODEC, &[])
        .map_err(|e| ProviderError::Encapsulation(e.to_string()))?;
    let mut out = match ephemeral {
        None => Varbytes::try_new(Vec::new())
            .map_err(|e| ProviderError::Encapsulation(e.to_string()))?
            .encode_into(),
        Some(ephemeral) => Varbytes::try_new(Vec::<u8>::from(ephemeral))
            .map_err(|e| ProviderError::Encapsulation(e.to_string()))?
            .encode_into(),
    };
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// the opened plaintext of one decapsulation
///
/// The opened plaintext is the full plaintext the sealed form carried,
/// and the framing owns the varbytes ephemeral field in front of the
/// sealed bytes.
///
/// # Errors
///
/// Reports [`ProviderError::CodecDecode`] for a malformed sealed
/// framing, and [`ProviderError::Encapsulation`] when the opening itself
/// fails.
fn open_sealed(sealed: &[u8], key: &Multikey) -> Result<Vec<u8>, ProviderError> {
    let (ephemeral, rest) = Varbytes::try_decode_from(sealed)
        .map_err(|_| ProviderError::CodecDecode("sealed framing"))?;
    let view = KeyViewBuilder::new(key)
        .open()
        .build()
        .map_err(|e| ProviderError::Encapsulation(e.to_string()))?;
    let ephemeral = if ephemeral.as_bytes().is_empty() {
        None
    } else {
        Some(
            Multikey::try_from(ephemeral.as_bytes())
                .map_err(|_| ProviderError::CodecDecode("ephemeral key"))?,
        )
    };
    view.open(rest, ephemeral.as_ref(), &[])
        .map(|opened| opened.to_vec())
        .map_err(|e| ProviderError::Encapsulation(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_key::Builder as KeyBuilder;

    /// the private-key seed of every test key
    const SEED: &[u8] = &[0x07u8; 32];

    /// the provider over one held ML-DSA-65 key, its derived public key
    /// bytes, and its handle
    fn mldsa_fixture(purpose: Purpose) -> (PlogProvider, Multikey, Vec<u8>) {
        let secret = KeyBuilder::new(multi_codec::Codec::MlDsa65Priv)
            .with_key_bytes(SEED)
            .try_build()
            .expect("the secret key builds");
        let public = {
            let view = KeyViewBuilder::new(&secret)
                .conv()
                .build()
                .expect("the conv view builds");
            view.to_public_key().expect("the public key derives")
        };
        let handle = Vec::from(&public);
        (PlogProvider::new(purpose, vec![secret]), public, handle)
    }

    /// the framed digest of the preimage under one codec
    fn framed_digest(codec: multi_codec::Codec, preimage: &[u8], len: usize) -> Vec<u8> {
        let mut builder = multi_hash::Builder::new(codec).expect("the builder builds");
        builder.update(preimage);
        builder.output_len(len);
        let digest = builder.try_build().expect("the digest builds");
        Vec::<u8>::from(digest)
    }

    /// the canonical codec operand bytes, the varuint the framing carries
    fn codec_operand(codec: multi_codec::Codec) -> Vec<u8> {
        use multi_trait::EncodeIntoBuffer as _;
        let mut bytes = Vec::new();
        u64::from(codec).encode_into_buffer(&mut bytes);
        bytes
    }

    /// `hash` serves the framed codec, and `check_preimage` backs the
    /// framed digest of one preimage and rejects a foreign one
    #[test]
    fn test_hash_and_check_preimage() {
        let provider = PlogProvider::new(Purpose::EventAuthorization, vec![]);
        let codec = codec_operand(multi_codec::Codec::Blake3);
        let framed = provider.hash(b"preimage", &codec).expect("the hash runs");
        // the served blake3 output is the fixed length the build serves:
        // 32 octets in the standard build and 64 in the `pqc` build
        let digest_len = if cfg!(feature = "pqc") { 64 } else { 32 };
        assert_eq!(
            framed,
            framed_digest(multi_codec::Codec::Blake3, b"preimage", digest_len)
        );
        let check = provider
            .check_preimage(b"preimage", &framed)
            .expect("the check runs");
        assert!(check.passed());
        let miss = provider
            .check_preimage(b"other", &framed)
            .expect("the check runs");
        assert!(!miss.passed());
    }

    /// `hash` reports a codec the hash engine does not serve through its
    /// unknown-codec error
    #[test]
    fn test_hash_unknown_codec() {
        let provider = PlogProvider::new(Purpose::EventAuthorization, vec![]);
        let codec = codec_operand(multi_codec::Codec::MlDsa65Pub);
        let error = provider.hash(b"data", &codec).unwrap_err();
        assert!(
            matches!(error, ProviderError::UnknownCodec(_)),
            "expected the unknown-codec rejection"
        );
    }

    /// `hash` and `check_preimage` reject the extendable-output shake
    /// codecs through the unknown-codec error, and `check_preimage`
    /// rejects a digest whose framing the family decode holds outside
    /// the forms the served hash codecs run, and a blake3 digest whose
    /// length the served blake3 output does not run
    #[test]
    fn test_the_hash_rules_reject_the_shake_codecs_and_a_short_digest() {
        // one multihash framing of raw digest bytes: the multiformats
        // frame carries the codec and the digest length ahead of the
        // digest bytes
        fn framed_digest_bytes(codec: multi_codec::Codec, digest: &[u8]) -> Vec<u8> {
            use multi_trait::EncodeIntoBuffer as _;

            let mut bytes = Vec::new();
            u64::from(codec).encode_into_buffer(&mut bytes);
            u64::try_from(digest.len())
                .unwrap_or(u64::MAX)
                .encode_into_buffer(&mut bytes);
            bytes.extend_from_slice(digest);
            bytes
        }
        for codec in [multi_codec::Codec::Shake128, multi_codec::Codec::Shake256] {
            let error = PlogProvider::new(Purpose::EventAuthorization, vec![])
                .hash(b"data", &codec_operand(codec))
                .unwrap_err();
            assert!(
                matches!(error, ProviderError::UnknownCodec(reported) if reported == codec),
                "expected the shake rejection for {codec:?}"
            );
            let framing = framed_digest_bytes(codec, &[0x00u8; 16]);
            let error = PlogProvider::new(Purpose::EventAuthorization, vec![])
                .check_preimage(b"data", &framing)
                .unwrap_err();
            assert!(
                matches!(error, ProviderError::UnknownCodec(_)),
                "expected the shake rejection for {codec:?}"
            );
        }
        // one sha2-512 framing of 16 digest bytes rejects at the
        // framing: the family decode binds the fixed-output codecs to
        // their policy length, ahead of the preimage check
        let digest = framed_digest_bytes(multi_codec::Codec::Sha2512, &[0x00u8; 16]);
        let error = PlogProvider::new(Purpose::EventAuthorization, vec![])
            .check_preimage(b"data", &digest)
            .unwrap_err();
        assert!(
            matches!(error, ProviderError::CodecDecode(_)),
            "expected the digest framing rejection, got {error:?}"
        );
        // one blake3 framing of 40 digest bytes carries a digest the
        // served blake3 output does not run, whose length gate of the
        // check rejects it, in either build the test runs
        let digest = framed_digest_bytes(multi_codec::Codec::Blake3, &[0x00u8; 40]);
        let error = PlogProvider::new(Purpose::EventAuthorization, vec![])
            .check_preimage(b"data", &digest)
            .unwrap_err();
        assert!(
            matches!(
                error,
                ProviderError::DigestLength {
                    expected: 32 | 64,
                    got: 40,
                    ..
                }
            ),
            "expected the digest-length rejection, got {error:?}"
        );
    }

    /// the combined check verifies a combined multisig over its embedded
    /// message, and a foreign message is a failed check, not an error
    ///
    /// The provider sign serves the detached proofs of the transcripts,
    /// so the combined form signs over the same fixture seed
    #[test]
    fn test_sign_and_check_combined() {
        let (provider, public, _) = mldsa_fixture(Purpose::EventAuthorization);
        let wire = Vec::<u8>::from(&public);
        let secret = KeyBuilder::new(multi_codec::Codec::MlDsa65Priv)
            .with_key_bytes(SEED)
            .try_build()
            .expect("the secret key builds");
        let view = KeyViewBuilder::new(&secret)
            .sign()
            .build()
            .expect("the sign view builds");
        let combined = view
            .sign(b"message", true, None)
            .expect("the combined sign runs");
        let signature = Vec::<u8>::from(&combined);
        let check = provider
            .check_combined_signature(&signature, b"message", &wire)
            .expect("the check runs");
        assert!(check.passed());
        let wrong = provider
            .check_combined_signature(&signature, b"foreign", &wire)
            .expect("the check runs");
        assert!(!wrong.passed());
    }

    /// the detached check verifies the same signature over its message,
    /// and a tampered body is a failed check or a framing rejection
    #[test]
    fn test_sign_and_check_detached() {
        let (provider, public, handle) = mldsa_fixture(Purpose::EventAuthorization);
        let wire = Vec::<u8>::from(&public);
        let signature = provider
            .sign(&[], b"message", &handle)
            .expect("the sign runs");
        let detached = provider
            .check_detached_signature(&[], &signature, b"message", &wire)
            .expect("the check runs");
        assert!(detached.passed());

        let mut tampered = signature;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let outcome = provider.check_detached_signature(&[], &tampered, b"message", &wire);
        match outcome {
            Ok(check) => assert!(!check.passed()),
            Err(ProviderError::CodecDecode(_)) => {}
            Err(error) => panic!("tampered body rejected with an unexpected error: {error:?}"),
        }
    }

    /// an HQC recipient passes the encapsulation gate in every build, and
    /// the held HQC key opens the sealed output to the plaintext alone
    #[test]
    fn test_hqc_encapsulate_round_trip() {
        for codec in [
            multi_codec::Codec::Hqc128Priv,
            multi_codec::Codec::Hqc192Priv,
            multi_codec::Codec::Hqc256Priv,
        ] {
            let secret = KeyBuilder::new_from_random_bytes(codec, &mut rand_010::rng())
                .expect("the secret key generates")
                .try_build()
                .expect("the secret key builds");
            let public = KeyViewBuilder::new(&secret)
                .conv()
                .build()
                .expect("the conv view builds")
                .to_public_key()
                .expect("the public key derives");
            let handle = Vec::from(&public);
            let provider = PlogProvider::new(Purpose::EventAuthorization, vec![secret]);
            let sealed = provider
                .encapsulate(b"plaintext", &handle)
                .expect("the HQC recipient seals");
            let check = provider
                .check_decapsulate(&sealed, b"plaintext", &handle)
                .expect("the decapsulate consult runs");
            assert!(check.passed(), "{codec}: the sealed output opens");
            let miss = provider
                .check_decapsulate(&sealed, b"other", &handle)
                .expect("the decapsulate consult runs");
            assert!(!miss.passed(), "{codec}: a foreign plaintext fails");
        }
    }

    /// a handle the provider does not hold reports UnknownHandle at the
    /// sign and the decapsulate consults
    #[test]
    fn test_unknown_handle() {
        let (provider, _public, _handle) = mldsa_fixture(Purpose::EventAuthorization);
        let error = provider.sign(&[], b"message", &[0x00]).unwrap_err();
        assert!(
            matches!(error, ProviderError::UnknownHandle),
            "expected the unknown-handle rejection at the sign consult"
        );
        let error = provider.check_decapsulate(&[], &[], &[0x00]).unwrap_err();
        assert!(
            matches!(error, ProviderError::UnknownHandle),
            "expected the unknown-handle rejection at the decapsulate consult"
        );
    }

    /// an Ed25519 sign is build-gated: outside the compat build the
    /// signing codec is not authorized for the run purpose
    ///
    /// The `pqc` profile carries no compat key material at all, whose
    /// key builder refuses every compat codec, so the build gate runs
    /// only in the standard build.
    #[cfg(all(test, not(feature = "compat"), not(feature = "pqc")))]
    #[test]
    fn test_sign_unauthorized_without_compat() {
        let secret = KeyBuilder::new(multi_codec::Codec::Ed25519Priv)
            .with_key_bytes(SEED)
            .try_build()
            .expect("the secret key builds");
        let handle = handle_of(&secret).expect("the handle derives");
        let provider = PlogProvider::new(Purpose::EventAuthorization, vec![secret]);
        let error = provider.sign(&[], b"message", &handle).unwrap_err();
        assert!(
            matches!(
                error,
                ProviderError::CodecNotAuthorized {
                    codec: multi_codec::Codec::EddsaMsig,
                    ..
                }
            ),
            "expected the unauthorized-codec rejection"
        );
    }

    /// the stateful one-time end-to-end signs. The key material is the
    /// one-time merkle-Lamport ladder of the ceremony suite, whose leaf
    /// guard the test holds
    #[cfg(feature = "slow-tests")]
    mod stateful {
        use super::*;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// the merkle-Lamport keyring with a persister that counts its
        /// successors
        fn ladder_fixture() -> (Arc<AtomicUsize>, PlogProvider, Vec<u8>) {
            // the builder generates the one-time leaf ladder of the
            // ceremony suite. The `pqc` build refuses the 256-bit
            // Lamport rows at the key builder, so the fixture mints the
            // one-time BLAKE3-512 row over that profile
            #[cfg(not(feature = "pqc"))]
            let codec = multi_codec::Codec::LamportMerkleBlake3256Priv;
            #[cfg(feature = "pqc")]
            let codec = multi_codec::Codec::LamportMerkleBlake3512Priv;
            let secret = multi_key::Builder::new_from_random_bytes_with_depth(
                codec,
                1,
                &mut rand_010::rng(),
            )
            .expect("the builder generates")
            .try_build()
            .expect("the secret key builds");
            let handle = handle_of(&secret).expect("the handle derives");
            let persisted = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&persisted);
            let provider = PlogProvider::new(Purpose::EventAuthorization, vec![secret])
                .persist_with(move |_successor| {
                    counter.fetch_add(1, Ordering::SeqCst);
                });
            (persisted, provider, handle)
        }

        /// a stateful sign persists its successor and records one leaf.
        /// A second sign of the same handle rejects, and the ledger
        /// carries the first leaf alone
        #[test]
        fn test_stateful_sign_records_then_rejects_reuse() {
            let (persisted, provider, handle) = ladder_fixture();
            let first = provider.sign(&[], b"one", &handle).expect("the sign runs");
            assert_ne!(first, Vec::<u8>::new());
            assert_eq!(persisted.load(Ordering::SeqCst), 1);

            let error = provider.sign(&[], b"two", &handle).unwrap_err();
            assert!(
                matches!(error, ProviderError::StatefulGuardViolation),
                "expected the one-time leaf reuse rejection"
            );

            let ledger = provider
                .guard
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let consumed = ledger.consumed();
            assert_eq!(consumed.len(), 1);
            assert!(ledger.leaf_is_used(&handle, 0));
            assert!(
                ledger
                    .consumed()
                    .get(&handle)
                    .is_some_and(|leaves| leaves.len() == 1)
            );
            drop(ledger);
        }
    }

    /// one stateless signing key beside one merkle-Lamport public key of
    /// another algorithm, for the pairing tests
    fn mixed_pair() -> (Multikey, Vec<u8>, Vec<u8>) {
        let signer = KeyBuilder::new_from_random_bytes(
            multi_codec::Codec::MlDsa65Priv,
            &mut rand_010::rng(),
        )
        .expect("the ml-dsa builder stages")
        .try_build()
        .expect("the ml-dsa key mints");
        let other = KeyBuilder::new_from_random_bytes_with_depth(
            multi_codec::Codec::LamportMerkleBlake3512Priv,
            1,
            &mut rand_010::rng(),
        )
        .expect("the merkle-lamport builder stages")
        .try_build()
        .expect("the merkle-lamport key mints");
        let signer_handle = handle_of(&signer).expect("the signer handle derives");
        let other_handle = handle_of(&other).expect("the other handle derives");
        (signer, signer_handle, other_handle)
    }

    /// a signature checked against a key of another algorithm is a
    /// failed check, not an abort: the standing lock probes the recovery
    /// key before the primary, so a primary-signed entry over a
    /// recovery key of another algorithm must fall through to the
    /// primary check
    #[test]
    fn test_an_algorithm_mismatch_is_a_failed_check_not_an_error() {
        let (signer, signer_handle, other_handle) = mixed_pair();
        let provider = PlogProvider::new(Purpose::EventAuthorization, vec![signer]);
        let signature = provider
            .sign(&[], b"the challenge", &signer_handle)
            .expect("the ml-dsa key signs");
        // the pairing itself names the mismatch
        let ms = signature::decode_multisig(&signature).expect("the signature decodes");
        let other_key = crate::serde::decode_multikey(&other_handle).expect("the key decodes");
        assert!(matches!(
            signature::pair(&ms, &other_key),
            Err(ProviderError::AlgorithmMismatch {
                signature: multi_codec::Codec::MlDsa65Msig,
                key: multi_codec::Codec::LamportMerkleBlake3512Pub,
            })
        ));
        // the check reports a failed check over the other key...
        let check = provider
            .check_detached_signature(&[], &signature, b"the challenge", &other_handle)
            .expect("the mismatch is a failed check, not an error");
        assert!(!check.passed(), "the mismatched key never passes");
        // ...and a passed check over its own key
        let check = provider
            .check_detached_signature(&[], &signature, b"the challenge", &signer_handle)
            .expect("the own key checks");
        assert!(check.passed());
        // a wrong message over the own key is a failed check too
        let check = provider
            .check_detached_signature(&[], &signature, b"another challenge", &signer_handle)
            .expect("the own key checks");
        assert!(!check.passed());
    }

    /// a malformed signature still errors, and an unregistered codec
    /// still errors: the failed-check path covers the algorithm pairing
    /// alone
    #[test]
    fn test_a_malformed_signature_still_errors() {
        let (signer, signer_handle, other_handle) = mixed_pair();
        let provider = PlogProvider::new(Purpose::EventAuthorization, vec![signer]);
        // garbage bytes fail the signature decode over either key
        for handle in [&signer_handle, &other_handle] {
            let error = provider
                .check_detached_signature(&[], &[0xaa, 0xbb, 0xcc], b"the challenge", handle)
                .expect_err("the garbage rejects");
            assert!(
                matches!(error, ProviderError::CodecDecode(_)),
                "the garbage rejects at the decode: {error:?}"
            );
        }
        // a signature whose data attribute is cut short fails the decode
        let signature = provider
            .sign(&[], b"the challenge", &signer_handle)
            .expect("the ml-dsa key signs");
        let cut = &signature[..signature.len() - 7];
        let error = provider
            .check_detached_signature(&[], cut, b"the challenge", &signer_handle)
            .expect_err("the cut signature rejects");
        assert!(
            matches!(error, ProviderError::CodecDecode(_)),
            "the cut signature rejects at the decode: {error:?}"
        );
    }
}
