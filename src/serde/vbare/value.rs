// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of a [`Value`]
//!
//! Present only with the `vbare` feature. One sealed value is the
//! schema version as a little-endian `u16` of two bytes, and then the
//! BARE body of the `value` schema: the union of the nil member, the
//! string member, and the data member. The BARE body of the value is
//! exactly the frame of the value in every form, so the sealed bytes
//! of one value are the header, and then the frame of the value.

use ::vbare::Encode;
use multi_util::serde::vbare::WireError;

use crate::value::Value;

use super::{SCHEMA_VERSION, ValueVersioned, Versioned as _, value_v1};

/// the wire value of one core value
fn wire(value: &Value) -> value_v1::Value {
    match value {
        Value::Nil => value_v1::Value::NilValue,
        Value::Str(text) => value_v1::Value::StrValue(value_v1::StrValue {
            text: ::vbare::Str::from(text.clone()),
        }),
        Value::Data(bytes) => value_v1::Value::DataValue(value_v1::DataValue {
            bytes: ::vbare::Bytes::copy_from_slice(bytes),
        }),
    }
}

/// the core value of one wire value
///
/// The union members carry the value ids of the multiformats wire, so
/// no member rejects: the v1 schema carries every member.
fn core(value: &value_v1::Value) -> Value {
    match value {
        value_v1::Value::NilValue => Value::Nil,
        value_v1::Value::StrValue(value) => Value::Str(value.text.as_str().to_string()),
        value_v1::Value::DataValue(value) => Value::Data(value.bytes.to_vec()),
    }
}

/// the sealed VBARE bytes of one value
pub fn seal(value: &Value) -> Vec<u8> {
    let body = wire(value);
    let mut sealed = Vec::with_capacity(ValueVersioned::sealed_len(&body));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    body.encode(&mut sealed);
    sealed
}

/// the core value of one sealed VBARE message, which carries exactly
/// the message
///
/// # Errors
///
/// Reports the framing rejections of the sealed form.
pub fn open(bytes: &[u8]) -> Result<Value, WireError> {
    let body = ValueVersioned::decode(::vbare::Bytes::copy_from_slice(bytes))?;
    Ok(core(&body))
}
