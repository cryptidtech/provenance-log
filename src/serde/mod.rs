// SPDX-License-Identifier: Apache-2.0
//! The serde forms of the crate's wire types
//!
//! The canonical sigil frames of [the entry](crate::Entry), [the
//! op](crate::Op), [the value](crate::Value), [the
//! binding](crate::LockBinding), and [the log](crate::Log) live in the
//! `multiformats` module, with the `multi-trait` byte conversions.
//!
//! The `Serialize` and `Deserialize` impls of the types (the `serde`
//! feature) carry the wire bytes the `multiformats` module frames:
//! human-readable formats carry the named struct of base58btc-encoded
//! byte fields, and binary formats carry the canonical bytes.

pub mod multiformats;

use multi_util::CodecInfo as _;

#[cfg(feature = "serde")]
mod de;

#[cfg(feature = "serde")]
mod ser;

/// The readable helper value of [the core value](crate::Value), for the
/// human-readable serde form
///
/// The human-readable form of the value carries the nil member, the
/// string member, and the data member, whose bytes carry one multibase
/// string under base58btc, the byte-string base of the readable form.
#[cfg(feature = "serde")]
pub(crate) mod readable {
    /// The value in the human-readable serde form
    #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub enum ReadableValue {
        /// The nil value
        Nil,
        /// The string value
        Str(String),
        /// The data value, as one multibase string under base58btc
        Data(String),
    }

    /// The op in the human-readable serde form
    #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub enum ReadableOp {
        /// The update op: the name path and the value
        Update {
            /// the name path of the op
            path: String,
            /// the value of the op
            value: ReadableValue,
        },
        /// The delete op: the name path
        Delete {
            /// the name path of the op
            path: String,
        },
    }

    /// The lock binding in the human-readable serde form
    #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct ReadableLockBinding {
        /// the name path of the binding
        pub(crate) path: String,
        /// the lock container of the binding
        pub(crate) container: crate::proof::Multiproof,
    }
}

/// the bytes of one multibase string of the human-readable serde form
///
/// The leading base code must name base58btc, the byte-string base of
/// the readable form, and the digits must decode under it.
#[cfg(feature = "serde")]
pub(crate) fn decode_multibase<E: serde::de::Error>(encoded: &str) -> Result<Vec<u8>, E> {
    match multi_base::decode(encoded, false) {
        Ok((multi_base::Base::Base58Btc, bytes)) => Ok(bytes),
        _ => Err(E::custom("invalid multibase")),
    }
}

/// the multikey of one key wire
///
/// The outer key wire of [the multikey](multi_key::Multikey) rides the
/// multiformats sigil frame, which the frame conversion decodes.
///
/// # Errors
///
/// Reports the key error of the frame decode.
pub(crate) fn decode_multikey(bytes: &[u8]) -> Result<multi_key::Multikey, multi_key::Error> {
    multi_key::Multikey::try_from(bytes)
}

/// the decoded multisig of one proof value that a signature check consumes
///
/// The typed ingest holds the proof values that a signature check
/// consumes to the `Multisig` form, and the decode mirrors [the provider
/// decode](crate::provider::signature::decode_multisig) byte for byte:
/// the multisig decodes completely, its framing carries no trailing
/// bytes, and the decoded object re-encodes to exactly the input bytes.
/// The ingest carries the same checks, because the serde forms assemble
/// ahead of every provider run, and the rule of the ingest and the rule
/// of the provider stay one rule.
///
/// # Errors
///
/// Reports the framing rejection of the decode: the sigil frame, the
/// trailing octets, and the non-canonical re-encoding.
pub(crate) fn decode_proof_multisig(bytes: &[u8]) -> Result<multi_sig::Multisig, multi_sig::Error> {
    let (ms, rest) = <multi_sig::Multisig as multi_trait::TryDecodeFrom>::try_decode_from(bytes)?;
    if !rest.is_empty() {
        return Err(multi_util::Error::TrailingData {
            consumed: bytes.len() - rest.len(),
            remaining: rest.len(),
        }
        .into());
    }
    if Vec::<u8>::from(&ms) != bytes {
        return Err(multi_util::Error::custom(
            "the multisig framing carries the non-canonical encoding",
        )
        .into());
    }
    Ok(ms)
}

/// the typed ingest of the genesis proofs, shared by the wire and the
/// readable decode
///
/// The genesis entry runs its entry proof through the signature check of
/// its genesis lock, so the value at the `entry` name decodes as a
/// multisig, and it carries the identity commit of the VLAD at the
/// `vlad` name, the combined multisig the VLAD names, so that value
/// decodes as a multisig too. The commit rides the genesis entry alone:
/// a non-genesis entry that carries the `vlad` name rejects at the
/// decode, ahead of the exact-proofs rule that would reject it at the
/// gate. `proof` reads one named proof of the entry under decode.
///
/// # Errors
///
/// Reports [`EntryError::ProofNotMultisig`](crate::error::EntryError::ProofNotMultisig)
/// for a genesis value at either name that decodes to no multisig, and
/// [`EntryError::UnexpectedVladCommit`](crate::error::EntryError::UnexpectedVladCommit)
/// for a non-genesis entry that carries the `vlad` name.
pub(crate) fn check_genesis_proofs<'a, F>(genesis: bool, proof: F) -> Result<(), crate::Error>
where
    F: Fn(&crate::lock::ProofName) -> Option<&'a [u8]>,
{
    use crate::error::EntryError;
    use crate::lock::ProofName;
    if !genesis {
        if proof(&ProofName::vlad()).is_some() {
            return Err(EntryError::UnexpectedVladCommit.into());
        }
        return Ok(());
    }
    for name in [ProofName::entry(), ProofName::vlad()] {
        if let Some(bytes) = proof(&name)
            && decode_proof_multisig(bytes).is_err()
        {
            return Err(EntryError::ProofNotMultisig {
                name: name.as_str().to_owned(),
            }
            .into());
        }
    }
    Ok(())
}

/// the keys-rule ingest of the staged operations, governing-free
///
/// The typed ingest of [the keys rule](crate::proposal::check_keys_rule)
/// holds the op value rules at the decode, where the entry carries the
/// staged operations alone: an update whose value decodes as a
/// `Multikey` puts the key under the `/keys/` prefix, an update under
/// the prefix carries one public `Multikey` value whose codec names a
/// signing key, and a delete under the prefix rejects. The rule stays
/// governing-free: the governance of the publication rides the keys
/// rule of the build and the verify, which the decode does not repeat.
/// The prefix, codec name, and frame checks mirror the rule byte for
/// byte, so the ingest and the rule stay one rule.
///
/// # Errors
///
/// Reports the delete rejection, the non-multikey rejection, the
/// private-key rejection, the non-signing-key rejection, and the
/// outside-prefix rejection: the [`ProposalError`] variants
/// [`KeysPathDelete`](crate::error::ProposalError::KeysPathDelete),
/// [`KeysPathNotMultikey`](crate::error::ProposalError::KeysPathNotMultikey),
/// [`KeysPathPrivateKey`](crate::error::ProposalError::KeysPathPrivateKey),
/// [`KeysPathNotSigningKey`](crate::error::ProposalError::KeysPathNotSigningKey),
/// and
/// [`MultikeyOutsideKeysPath`](crate::error::ProposalError::MultikeyOutsideKeysPath).
pub(crate) fn check_keys_ingest(ops: &[crate::Op]) -> Result<(), crate::Error> {
    for op in ops {
        let (path, value) = match op {
            crate::Op::Update(path, value) => (path, value),
            // a delete under /keys/ rejects on the rule: the key store
            // carries publications alone
            crate::Op::Delete(path) => {
                if path.as_str().starts_with("/keys/") {
                    return Err(crate::error::ProposalError::KeysPathDelete {
                        path: path.to_string(),
                    }
                    .into());
                }
                continue;
            }
        };
        let crate::Value::Data(blob) = value else {
            if path.as_str().starts_with("/keys/") {
                return Err(crate::error::ProposalError::KeysPathNotMultikey {
                    path: path.to_string(),
                }
                .into());
            }
            continue;
        };
        let Ok(key) = decode_multikey(blob.as_slice()) else {
            if path.as_str().starts_with("/keys/") {
                return Err(crate::error::ProposalError::KeysPathNotMultikey {
                    path: path.to_string(),
                }
                .into());
            }
            continue;
        };
        if path.as_str().starts_with("/keys/") {
            if key.codec().as_str().contains("priv") {
                return Err(crate::error::ProposalError::KeysPathPrivateKey {
                    path: path.to_string(),
                }
                .into());
            }
            if crate::provider::signing_codec_for_public_key(key.codec()).is_none() {
                return Err(crate::error::ProposalError::KeysPathNotSigningKey {
                    path: path.to_string(),
                    codec: key.codec(),
                }
                .into());
            }
        } else {
            // any multikey value, private or public, sits under /keys/,
            // where the keys rule governs it
            return Err(crate::error::ProposalError::MultikeyOutsideKeysPath {
                path: path.to_string(),
            }
            .into());
        }
    }
    Ok(())
}
