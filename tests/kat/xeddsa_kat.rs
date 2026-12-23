#![cfg(all(feature = "compat", not(feature = "pqc")))]
// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests for the `XEdDSA` wire forms
//!
//! The suite mints the fixed-seed `X25519` key of the known-answer
//! suite and binds its secret wire and its public wire, and it consults
//! the provider gates of the `XEdDSA` codec: the sign consult of the
//! provider rejects closed in every build, the check consult verifies
//! the wire the suite's own sign view mints, and the gate of the check
//! consult admits the codec for the key-publication purpose alone. The
//! `XEdDSA` sign path mixes its nonce from random bytes, so the suite
//! checks the signature round instead of pinning one.
//!
//! The suite rides the `compat` builds without `pqc`: the `pqc` profile
//! leaves the `X25519` key material out of every key view, so the suite's
//! subject does not exist over that profile.

use multi_codec::Codec;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::provider::CryptoProvider;
use provenance_log::proof::Purpose;
use provenance_log::provider::allowlist;
use provenance_log::provider::{PlogProvider, ProviderError};

/// the fixed seed of the known-answer key
const SEED: [u8; 32] = [0xa1; 32];

/// the fixed 32-octet challenge the provider signs
const CHALLENGE: [u8; 32] = [0x5a; 32];

// >>> begin auto constant secret_wire

const SECRET_WIRE: &str =
    "ba24822600010120a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
// <<< end auto constant secret_wire

// >>> begin auto constant public_wire

const PUBLIC_WIRE: &str =
    "ba24ec0100010120c306fb0ef2bf8b7f93bad98155fa37daec74db0c4cbeda6c6f1dba9d36558252";
// <<< end auto constant public_wire

/// the lowercase hex form of one byte string
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// the public wire of one foreign `X25519` key
fn foreign_public() -> Vec<u8> {
    let foreign = KeyBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&[0x22; 32])
        .try_build()
        .expect("the foreign key mints");
    public_bytes(&foreign)
}

/// the known-answer key over the fixed seed
fn key() -> Multikey {
    KeyBuilder::new(Codec::X25519Priv)
        .with_key_bytes(&SEED)
        .try_build()
        .expect("the known-answer key mints")
}

/// the canonical public-key bytes one secret key derives
fn public_bytes(secret: &Multikey) -> Vec<u8> {
    let public = ViewBuilder::new(secret)
        .conv()
        .build()
        .expect("the public key view dispatches")
        .to_public_key()
        .expect("the public key derives");
    Vec::from(&public)
}

/// the secret and public wires of the known-answer suite
fn wires() -> (String, String) {
    let key = key();
    (hex(&Vec::from(&key)), hex(&public_bytes(&key)))
}

/// the XEdDSA signature wire of one challenge over one key
///
/// The sign view of the suite's engine signs the detached challenge,
/// whose wire the check consult of the provider reads.
fn signed_wire(key: &Multikey) -> Vec<u8> {
    let view = ViewBuilder::new(key)
        .sign()
        .build()
        .expect("the XEdDSA sign view dispatches");
    let signed = view.sign(&CHALLENGE, false, None).expect("the suite signs");
    Vec::from(&signed)
}

/// the recomputed known-answer constants, in span order
///
/// The regeneration harness includes this file as a module, and the
/// standalone target of the file compiles the function unused.
#[allow(dead_code)]
#[must_use]
pub fn auto_constants() -> Vec<(&'static str, String)> {
    let (secret, public) = wires();
    Vec::from([("secret_wire", secret), ("public_wire", public)])
}

#[test]
fn the_seed_binds_the_pinned_wires() {
    let (secret, public) = wires();
    assert_eq!(secret, SECRET_WIRE, "the secret wire pin holds");
    assert_eq!(public, PUBLIC_WIRE, "the public wire pin holds");
}

#[test]
fn the_provider_checks_the_xeddsa_wire_and_closes_the_sign_route() {
    let key = key();
    let public = public_bytes(&key);
    let signature = signed_wire(&key);
    let provider = PlogProvider::new(Purpose::KeyPublication, Vec::from([key.clone()]));
    // the sign consult of an X25519 key rejects closed: the secret-sign
    // row of the suite is out of the consult map, and the XEdDSA
    // consult of the provider rides the verify side alone
    let rejected = provider.sign(&[], &CHALLENGE, &public);
    assert!(
        matches!(
            rejected,
            Err(ProviderError::CodecNotRegistered(Codec::X25519Priv))
        ),
        "the sign consult of the X25519 key rejects closed: {rejected:?}",
    );
    let passed = provider
        .check_detached_signature(&[], &signature, &CHALLENGE, &public)
        .expect("the check runs");
    assert!(passed.passed(), "the signature checks against its key");
    let forged = provider
        .check_detached_signature(&[], &signature, b"a foreign message", &public)
        .expect("the tampered check runs");
    assert!(!forged.passed(), "a foreign message rejects the signature");
    let foreign = provider
        .check_detached_signature(&[], &signature, &CHALLENGE, &foreign_public())
        .expect("the foreign-key check runs");
    assert!(
        !foreign.passed(),
        "the signature rejects a foreign check key",
    );
}

#[test]
fn the_xeddsa_codec_is_key_publication_only() {
    let codec = Codec::XeddsaMsig;
    assert!(
        allowlist::authorize(Purpose::KeyPublication, codec),
        "the XEdDSA codec authorizes for key publication in every build",
    );
    assert!(
        !allowlist::authorize(Purpose::EventAuthorization, codec),
        "the XEdDSA codec stays outside the event-authorization list",
    );
}

#[test]
fn the_xeddsa_checking_gates_on_the_purpose_of_the_run() {
    let key = key();
    let public = public_bytes(&key);
    let signature = signed_wire(&key);
    let provider = PlogProvider::new(Purpose::EventAuthorization, Vec::from([key]));
    let rejected = provider.check_detached_signature(&[], &signature, &CHALLENGE, &public);
    match rejected {
        Err(ProviderError::CodecNotAuthorized { codec, .. }) => {
            assert_eq!(codec, Codec::XeddsaMsig, "the gate names the XEdDSA codec");
        }
        other => panic!("the event-authorization consult rejects: {other:?}"),
    }
}
