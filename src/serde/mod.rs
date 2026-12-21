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
