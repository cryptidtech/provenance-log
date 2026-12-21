// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of a [`LockBinding`]
//!
//! Present only with the `vbare` feature. One sealed binding is the
//! schema version as a little-endian `u16` of two bytes, and then the
//! BARE body of the `lock_binding` schema: the name path, and the
//! sealed bytes of the lock container.

use ::vbare::{DecodeError, Encode};
use multi_util::serde::vbare::WireError;

use crate::key::Key;
use crate::lock::LockBinding;
use crate::proof::Multiproof;

use super::{LockBindingVersioned, SCHEMA_VERSION, Versioned as _, lock_binding_v1};

/// the sealed VBARE bytes of one binding
///
/// The seal of the container cannot fail for the container of a
/// binding: the strict container decode and the engine runs of the
/// crate reject every instruction outside the instruction schema, so
/// the schema seal carries no rejection for it.
pub fn seal(binding: &LockBinding) -> Vec<u8> {
    let body = lock_binding_v1::LockBinding {
        path: ::vbare::Str::from(binding.path().as_str().to_string()),
        lock: binding
            .lock()
            .seal()
            .expect("the lock container of the binding encodes the instruction schema")
            .into(),
    };
    let mut sealed = Vec::with_capacity(LockBindingVersioned::sealed_len(&body));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    body.encode(&mut sealed);
    sealed
}

/// the core binding of one sealed VBARE message, which carries exactly
/// the message
///
/// # Errors
///
/// Reports the path form, the sealed container form, and the reserved
/// paths of the binding rule.
pub fn open(bytes: &[u8]) -> Result<LockBinding, WireError> {
    let body = LockBindingVersioned::decode(::vbare::Bytes::copy_from_slice(bytes))?;
    let path = Key::try_from(body.path.as_str()).map_err(rejected)?;
    let container = Multiproof::open(&body.lock).map_err(rejected)?;
    LockBinding::new(path, container).map_err(rejected)
}

/// the rejection of one body rule of the sealed form
fn rejected(detail: impl std::fmt::Display) -> WireError {
    WireError::Decode(DecodeError::conversion(anyhow::anyhow!("{detail}")))
}
