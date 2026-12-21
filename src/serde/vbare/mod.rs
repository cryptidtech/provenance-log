// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of the provenance log
//!
//! Present only with the `vbare` feature. One sealed message is the
//! schema version as a little-endian `u16` of two bytes, and then the
//! BARE body. The [`Versioned`] envelope of the versioned enums gives
//! the framing, and it rejects a truncated input, trailing bytes, a
//! varint that is not in its shortest form, a varint above 64 bits, and
//! an unsupported version, so one sealed byte string carries one value.
//!
//! The build script compiles the schemas of the crate's `schemas/vbare`
//! directory into the [generated module](generated). Every schema type of the
//! crate carries a versioned enum in the [versioned module](versioned), and the
//! core types convert through the [`multi_util::serde::vbare::VbareValue`]
//! trait: [`Entry`], [`Op`], [the core value](crate::Value),
//! [the core binding](crate::LockBinding), and [`Log`], whose nested types
//! ride their own sealed bytes inside the `data` fields.

use crate::entry::Entry;
use crate::lock::LockBinding;
use crate::log::Log;
use crate::op::Op;
use crate::value::Value;

/// The schema modules the build script writes into `OUT_DIR`, one module
/// per schema folder and version.
///
/// This one module carries an approved deviation from the crate lint
/// rules: the generated code carries no item documents, carries the
/// `unsafe impl` of the `Wire` trait of the runtime, and clippy flags
/// parts of it, so the allow list is scoped to it.
#[allow(unsafe_code, missing_docs, clippy::all, clippy::pedantic, clippy::nursery)]
#[rustfmt::skip]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/combined_imports.rs"));
}

/// The generated schema modules of the crate, one per schema folder
pub use generated::{entry_v1, lock_binding_v1, log_v1, op_v1, value_v1};

/// The versioned envelope, one per top-level schema type
pub mod versioned;

pub(crate) mod entry;
pub(crate) mod lock_binding;
pub(crate) mod log;
pub(crate) mod op;
pub(crate) mod value;
pub use versioned::{
    EntryBodyVersioned, EntryVersioned, LockBindingVersioned, LogVersioned, OpVersioned,
    ValueVersioned,
};

/// The versioned-framing trait of the `vbare` runtime, re-exported
/// because the envelope methods on the versioned enums come from it
pub use ::vbare::Versioned;

/// The sealed-form value trait of the wrappers, re-exported because the
/// `seal` and `open` methods of the core types come from it
pub use multi_util::serde::vbare::VbareValue;

/// The schema version of the sealed form: the `v1.bare` schemas of the
/// crate folders
///
/// `seal` writes this version behind the two-byte header, and `open`
/// rejects every other version.
pub const SCHEMA_VERSION: u16 = 1;

impl VbareValue for Entry {
    fn seal(&self) -> Vec<u8> {
        entry::seal(self)
    }

    fn open(bytes: &[u8]) -> Result<Self, multi_util::serde::vbare::WireError> {
        entry::open(bytes)
    }
}

impl VbareValue for Op {
    fn seal(&self) -> Vec<u8> {
        op::seal(self)
    }

    fn open(bytes: &[u8]) -> Result<Self, multi_util::serde::vbare::WireError> {
        op::open(bytes)
    }
}

impl VbareValue for Value {
    fn seal(&self) -> Vec<u8> {
        value::seal(self)
    }

    fn open(bytes: &[u8]) -> Result<Self, multi_util::serde::vbare::WireError> {
        value::open(bytes)
    }
}

impl VbareValue for LockBinding {
    fn seal(&self) -> Vec<u8> {
        lock_binding::seal(self)
    }

    fn open(bytes: &[u8]) -> Result<Self, multi_util::serde::vbare::WireError> {
        lock_binding::open(bytes)
    }
}

impl VbareValue for Log {
    fn seal(&self) -> Vec<u8> {
        log::seal(self)
    }

    fn open(bytes: &[u8]) -> Result<Self, multi_util::serde::vbare::WireError> {
        log::open(bytes)
    }
}

/// the wire error of one rejected sealed consumer value
fn rejected(detail: impl std::fmt::Display) -> multi_util::serde::vbare::WireError {
    multi_util::serde::vbare::WireError::Decode(::vbare::DecodeError::conversion(anyhow::anyhow!(
        "{detail}"
    )))
}

impl VbareValue for crate::proof::Purpose {
    /// the sealed bytes of the purpose: the schema version header, and
    /// then the BARE `uint` bytes of the wire id of the purpose
    fn seal(&self) -> Vec<u8> {
        use multi_trait::EncodeIntoBuffer as _;

        let mut sealed = Vec::with_capacity(3);
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        self.as_u64().encode_into_buffer(&mut sealed);
        sealed
    }

    /// the purpose of one sealed consumer value, and nothing after it
    fn open(bytes: &[u8]) -> Result<Self, multi_util::serde::vbare::WireError> {
        use multi_trait::TryDecodeFrom as _;

        let (header, body) = bytes
            .split_at_checked(2)
            .ok_or_else(|| rejected("the purpose carries no sealed header"))?;
        if header != SCHEMA_VERSION.to_le_bytes() {
            return Err(rejected("the purpose carries an unknown sealed version"));
        }
        let (id, rest) = u64::try_decode_from(body)
            .map_err(|_| rejected("the purpose carries no canonical wire id"))?;
        if !rest.is_empty() {
            return Err(rejected(
                "trailing octets follow the wire id of the purpose",
            ));
        }
        match id {
            0 => Ok(Self::EventAuthorization),
            1 => Ok(Self::KeyPublication),
            other => Err(rejected(format_args!(
                "purpose wire id {other} is outside the set"
            ))),
        }
    }
}

impl VbareValue for crate::proof::Family {
    /// the sealed bytes of the family: the schema version header, and
    /// then the BARE `uint` bytes of the wire id of the family
    fn seal(&self) -> Vec<u8> {
        use multi_trait::EncodeIntoBuffer as _;

        let mut sealed = Vec::with_capacity(3);
        sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
        self.as_u64().encode_into_buffer(&mut sealed);
        sealed
    }

    /// the family of one sealed consumer value, and nothing after it
    fn open(bytes: &[u8]) -> Result<Self, multi_util::serde::vbare::WireError> {
        use multi_trait::TryDecodeFrom as _;

        let (header, body) = bytes
            .split_at_checked(2)
            .ok_or_else(|| rejected("the family carries no sealed header"))?;
        if header != SCHEMA_VERSION.to_le_bytes() {
            return Err(rejected("the family carries an unknown sealed version"));
        }
        let (id, rest) = u64::try_decode_from(body)
            .map_err(|_| rejected("the family carries no canonical wire id"))?;
        if !rest.is_empty() {
            return Err(rejected("trailing octets follow the wire id of the family"));
        }
        match id {
            0 => Ok(Self::Signature),
            1 => Ok(Self::Mpcith),
            other => Err(rejected(format_args!(
                "family wire id {other} is outside the set"
            ))),
        }
    }
}
