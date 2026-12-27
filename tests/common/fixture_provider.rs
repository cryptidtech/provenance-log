// SPDX-License-Identifier: Apache-2.0

//! The test provider of the custom-provider suites
//!
//! [`FixtureProvider`] delegates every generation and check call to a
//! real engine over the keys the suite gives it: the generations sign
//! and prove possession through the engine's real key states, and the
//! checks verify the stored proofs byte for byte, so the suite runs a
//! whole log whose rejections come from the tamper modes instead of
//! from pinned constants. The provider carries one tamper mode: its
//! sign flips one byte of the signature it answers, so the appended
//! proof rejects at the replay's signature check and the run stops
//! with the structured error of the replay.
//!
//! The pinned primary key mints from [`PINS_PRIMARY_SEED`], the same
//! seed the suites pin, and the standing recovery key mints from
//! [`PINS_RECOVERY_SEED`], so the suites keep their fixed keys across
//! their fixtures.

#![allow(clippy::missing_docs_in_private_items)]

use multi_key::Multikey;
use multi_proof::provider::CryptoProvider;
use provenance_log::pairs::OneTimePairs;
use provenance_log::proof::Purpose;
use provenance_log::provider::{PlogProvider, ProviderError, ProviderFactory};
use std::sync::{Arc, Mutex};

/// the seed byte of the pinned primary key
///
/// The custom-provider suites mint the standing primary key from this
/// seed, so the key the suites publish and the key their provider
/// holds stay the one key of the suite.
pub const PINS_PRIMARY_SEED: u8 = 0x41;

/// the seed byte of the standing recovery key of the suites
///
/// The genesis entry of the fixture publishes the standing recovery
/// key beside the primary, because the entry-authorization check of
/// the standing lock consults it first.
pub const PINS_RECOVERY_SEED: u8 = 0x43;

/// the error of a rejected fixture provider call
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FixtureError {
    /// the provider rejected the call: the bytes name no key the
    /// engine holds, or the engine answers nothing the run asked
    #[error("the fixture provider rejected the call")]
    Rejected(
        #[from]
        #[source]
        ProviderError,
    ),
}

/// the delegating test provider
///
/// The provider builds one engine over the key ring the suite gives
/// it, and answers every call through the engine: `sign` and
/// `prove_possession` return the engine's real answers, whose
/// signature the tamper mode flips one byte of, and every check
/// returns the engine's verdict, whose provider-side rejection the
/// provider turns into one failed verdict, so the run that carries it
/// stops with the structured error of its replay.
///
/// The engine's stateful keys fold their successor states back into
/// the ring, so the leaf the build left serves no later build: one
/// key state signs the one proof, exactly as the held keys say.
pub struct FixtureProvider {
    /// the key ring the builds sign and prove possession over, under
    /// its fold-on-successor lock
    keys: Arc<Mutex<Vec<Multikey>>>,
    /// the run purpose whose codec allowlist gates the engine calls
    purpose: Purpose,
    /// whether the sign flips one byte of the signature it answers
    /// with, the build side of the changed-signature-byte tamper
    sign_tamper: bool,
    consumed: OneTimePairs,
}

impl FixtureProvider {
    /// a provider over the given engine key ring
    ///
    /// The purpose defaults to [`Purpose::EventAuthorization`], the
    /// purpose the build side signs: the factory [`FixtureProviders`]
    /// binds the run purpose of every verify-side provider.
    #[must_use]
    pub fn new(keys: Vec<Multikey>) -> Self {
        Self::over(keys, Purpose::EventAuthorization)
    }

    /// a provider whose sign flips one byte of the signature it
    /// answers with
    ///
    /// The tamper rides the build side alone. The checks still verify
    /// the stored proofs byte for byte, so a proof the tampered sign
    /// carried rejects at the replay's signature check.
    #[must_use]
    pub fn tampered_sign(keys: Vec<Multikey>) -> Self {
        Self {
            sign_tamper: true,
            ..Self::new(keys)
        }
    }

    /// a provider over the engine the factory threads
    #[must_use]
    pub fn over(keys: Vec<Multikey>, purpose: Purpose) -> Self {
        Self {
            keys: Arc::new(Mutex::new(keys)),
            purpose,
            sign_tamper: false,
            consumed: OneTimePairs::new(),
        }
    }

    /// the engine over the ring's current states, whose stateful
    /// successor states fold back into the ring
    #[must_use]
    fn engine(&self) -> PlogProvider {
        let keys = Arc::clone(&self.keys);
        PlogProvider::new(
            self.purpose,
            self.keys.lock().expect("the ring locks").clone(),
        )
        .persist_with(move |advanced: &Multikey| {
            if let Ok(mut ring) = keys.lock()
                && let Some(slot) = ring
                    .iter_mut()
                    .find(|key| super::public_bytes(key) == super::public_bytes(advanced))
            {
                *slot = advanced.clone();
            }
        })
    }
}

impl CryptoProvider for FixtureProvider {
    type Check = provenance_log::provider::Check;
    type Error = FixtureError;

    fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.engine().hash(data, codec).map_err(Self::Error::from)
    }

    fn sign(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let mut signature = self
            .engine()
            .sign(context, challenge, key_handle)
            .map_err(Self::Error::from)?;
        if self.sign_tamper {
            // the flip rides one payload byte, so the frame keeps its
            // multiformats framing and the corrupted signature rejects
            // at the signature check
            let last = signature.len() - 1;
            signature[last] ^= 0x01;
        }
        Ok(signature)
    }

    fn encapsulate(&self, plaintext: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.engine()
            .encapsulate(plaintext, public_key)
            .map_err(Self::Error::from)
    }

    fn check_decapsulate(
        &self,
        sealed: &[u8],
        expected: &[u8],
        key_handle: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.engine()
            .check_decapsulate(sealed, expected, key_handle)
            .map_err(Self::Error::from)
    }

    fn check_combined_signature(
        &self,
        signature: &[u8],
        expected_msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.engine()
            .check_combined_signature(signature, expected_msg, public_key)
            .map_err(Self::Error::from)
    }

    fn check_detached_signature(
        &self,
        context: &[u8],
        signature: &[u8],
        msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.engine()
            .check_detached_signature(context, signature, msg, public_key)
            .map_err(Self::Error::from)
    }

    fn check_preimage(&self, preimage: &[u8], digest: &[u8]) -> Result<Self::Check, Self::Error> {
        self.engine()
            .check_preimage(preimage, digest)
            .map_err(Self::Error::from)
    }

    fn check_mpcith(&self, inputs: &multi_proof::MpcithInputs) -> Result<Self::Check, Self::Error> {
        self.engine()
            .check_mpcith(inputs)
            .map_err(Self::Error::from)
    }

    fn prove_possession(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        self.engine()
            .prove_possession(context, challenge, key_handle)
            .map_err(Self::Error::from)
    }

    fn check_possession(
        &self,
        context: &[u8],
        proof: &[u8],
        message: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.engine()
            .check_possession(context, proof, message, public_key)
            .map_err(Self::Error::from)
    }
}

/// the delegating provider factory
///
/// One provider per run, bound to the run purpose and reporting the
/// seed it seeded on as its consumed record: the engine keys the runs
/// over, and the one-time positions the runs carry are the seed
/// positions alone, the same accounting the default factory carries
/// over its seeded runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureProviders {
    keys: Vec<Multikey>,
}

impl FixtureProviders {
    /// the factory over the engine key ring the suite holds
    #[must_use]
    pub fn new(keys: Vec<Multikey>) -> Self {
        Self { keys }
    }

    /// the factory over the standing keys of the pinned seeds
    ///
    /// The suites mint the standing primary key from
    /// [`PINS_PRIMARY_SEED`] and the standing recovery key from
    /// [`PINS_RECOVERY_SEED`], so the factory's ring names the keys
    /// the fixture genesis entry publishes.
    #[must_use]
    pub fn for_pin() -> Self {
        Self::new(Vec::from([
            super::ml_dsa_key_of(PINS_PRIMARY_SEED),
            super::ml_dsa_key_of(PINS_RECOVERY_SEED),
        ]))
    }
}

impl ProviderFactory for FixtureProviders {
    type Provider = FixtureProvider;

    fn for_run(
        &self,
        purpose: Purpose,
        _seed: std::sync::Arc<OneTimePairs>,
        carry: &OneTimePairs,
    ) -> Self::Provider {
        let mut provider = FixtureProvider::over(self.keys.clone(), purpose);
        // the record the run carries forward: the carry of the entry's
        // earlier runs, which the run hands to the next run's carry
        provider.consumed = carry.clone();
        provider
    }

    fn consumed(provider: &Self::Provider) -> OneTimePairs {
        provider.consumed.clone()
    }
}
