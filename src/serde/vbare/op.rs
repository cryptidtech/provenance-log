// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of an [`Op`]
//!
//! Present only with the `vbare` feature. One sealed op is the schema
//! version as a little-endian `u16` of two bytes, and then the BARE
//! body of the `op` schema: the update op carries the name path and the
//! sealed bytes of the value, and the delete op carries the name path.

use ::vbare::{DecodeError, Encode};
use multi_util::serde::vbare::VbareValue as _;
use multi_util::serde::vbare::WireError;

use crate::key::Key;
use crate::op::Op;
use crate::value::Value;

use super::{OpVersioned, SCHEMA_VERSION, Versioned as _, op_v1};

/// the wire op of one core op
fn wire(op: &Op) -> op_v1::Op {
    match op {
        Op::Update(path, value) => op_v1::Op::OpUpdate(op_v1::OpUpdate {
            path: ::vbare::Str::from(path.as_str().to_string()),
            value: multi_util::serde::vbare::VbareValue::seal(value).into(),
        }),
        Op::Delete(path) => op_v1::Op::OpDelete(op_v1::OpDelete {
            path: ::vbare::Str::from(path.as_str().to_string()),
        }),
    }
}

/// the core op of one wire op
///
/// # Errors
///
/// Reports the path form, and the sealed value form of the update op.
fn core(op: &op_v1::Op) -> Result<Op, WireError> {
    match op {
        op_v1::Op::OpUpdate(op) => {
            let path = Key::try_from(op.path.as_str()).map_err(rejected)?;
            let value = Value::open(&op.value)?;
            Ok(Op::Update(path, value))
        }
        op_v1::Op::OpDelete(op) => {
            let path = Key::try_from(op.path.as_str()).map_err(rejected)?;
            Ok(Op::Delete(path))
        }
    }
}

/// the sealed VBARE bytes of one op
pub fn seal(op: &Op) -> Vec<u8> {
    let body = wire(op);
    let mut sealed = Vec::with_capacity(OpVersioned::sealed_len(&body));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    body.encode(&mut sealed);
    sealed
}

/// the core op of one sealed VBARE message, which carries exactly the
/// message
///
/// # Errors
///
/// Reports the path form, and the sealed value form of the update op.
pub fn open(bytes: &[u8]) -> Result<Op, WireError> {
    let body = OpVersioned::decode(::vbare::Bytes::copy_from_slice(bytes))?;
    core(&body)
}

/// the rejection of one body rule of the sealed form
fn rejected(detail: impl std::fmt::Display) -> WireError {
    WireError::Decode(DecodeError::conversion(anyhow::anyhow!("{detail}")))
}
