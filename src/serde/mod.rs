// SPDX-License-Identifier: Apache-2.0
//! The wire forms and the serde traits of the crate's wire types
//!
//! Each wire form lives in its own module, behind its own feature:
//!
//! - `multiformats` (the `multiformats` feature): the canonical sigil
//!   frames of [the entry](crate::Entry), [the op](crate::Op), [the
//!   value](crate::Value), [the binding](crate::LockBinding), and
//!   [the log](crate::Log), with the
//!   `multi-trait` byte conversions.
//! - `vbare` (the `vbare` feature): the sealed VBARE schema messages of
//!   the same types, with their `seal` and `open`.
//!
//! The `Serialize` and `Deserialize` impls of the types (the `serde`
//! feature) do not depend on the wire form beyond the bytes. Human-readable
//! formats carry the named struct of base58btc-encoded byte fields, and
//! binary formats carry the canonical bytes of the form the value holds.
//! The serde traits need exactly one wire form, so a build with `serde`
//! and neither or both of `multiformats` and `vbare` does not compile.

#[cfg(all(
    feature = "serde",
    not(any(feature = "multiformats", feature = "vbare"))
))]
compile_error!(
    "the `serde` feature needs one wire form: enable the `multiformats` or the `vbare` feature"
);

#[cfg(all(feature = "serde", feature = "multiformats", feature = "vbare"))]
compile_error!(
    "the `serde` feature takes one wire form: enable the `multiformats` or the `vbare` feature, not both"
);

#[cfg(feature = "multiformats")]
pub mod multiformats;

#[cfg(feature = "vbare")]
pub mod vbare;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod de;

#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
mod ser;

/// The readable helper value of [the core value](crate::Value), for the
/// human-readable serde form
///
/// The human-readable form of the value carries the nil member, the
/// string member, and the data member, whose bytes carry one multibase
/// string under base58btc, the byte-string base of the readable form.
#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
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
#[cfg(all(feature = "serde", any(feature = "multiformats", feature = "vbare")))]
pub(crate) fn decode_multibase<E: serde::de::Error>(encoded: &str) -> Result<Vec<u8>, E> {
    match multi_base::decode(encoded, false) {
        Ok((multi_base::Base::Base58Btc, bytes)) => Ok(bytes),
        _ => Err(E::custom("invalid multibase")),
    }
}

/// the multikey of one key wire form
///
/// The outer key wire of [the multikey](multi_key::Multikey) carries the
/// multiformats sigil frame in every build, so the byte reader of a key
/// value sniffs its form: the sealed header opens through the sealed
/// VBARE conversion, and every other byte string rides the unconditional
/// frame conversion.
///
/// # Errors
///
/// Reports the key error of the frame decode, and the sealed wire error
/// of the sealed decode.
pub(crate) fn decode_multikey(bytes: &[u8]) -> Result<multi_key::Multikey, multi_key::Error> {
    #[cfg(feature = "vbare")]
    if crate::wire::is_sealed_header(bytes) {
        return <multi_key::Multikey as multi_util::serde::vbare::VbareValue>::open(bytes)
            .map_err(multi_key::Error::from);
    }
    multi_key::Multikey::try_from(bytes)
}
