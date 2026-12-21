// SPDX-License-Identifier: Apache-2.0

//! The multiformats wire form of an [`Op`]
//!
//! Present only with the `multiformats` feature. One multiformats op is
//! the varuint tag of the op id, the varbytes envelope of the name
//! path, and on an update op the varbytes envelope that bounds the
//! value frame. The framing code of this module is the wire the
//! known-answer vectors pin, and it moves here out of the core type
//! file untouched.

use crate::error::OpError;
use crate::op::{Op, OpId};
use crate::value::Value;
use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};
use multi_util::Varbytes;

impl EncodeInto for Op {
    fn encode_into(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into_buffer(&mut out);
        out
    }
}

impl EncodeIntoBuffer for Op {
    fn encode_into_buffer(&self, output: &mut Vec<u8>) {
        let tag = match self {
            Self::Update(..) => OpId::Update,
            Self::Delete(_) => OpId::Delete,
        };
        tag.code().encode_into_buffer(output);
        self.path().encode_into_buffer(output);
        if let Self::Update(_, value) = self {
            let mut frame = Vec::new();
            value.encode_into_buffer(&mut frame);
            frame.len().encode_into_buffer(output);
            output.extend_from_slice(&frame);
        }
    }
}

/// the decoded op of one canonical multiformats op wire, and the bytes
/// after it
///
/// # Errors
///
/// Reports the rejections of the tag, the path, and the value frame.
pub fn parse(bytes: &[u8]) -> Result<(Op, &[u8]), OpError> {
    let (tag, tail) = u64::try_decode_from(bytes).map_err(|why| OpError::InvalidEncoding {
        reason: format!("the op tag does not decode: {why}"),
    })?;
    let id = match tag {
        0 => OpId::Update,
        1 => OpId::Delete,
        other => {
            return Err(OpError::InvalidEncoding {
                reason: format!("unknown op tag {other}"),
            });
        }
    };
    let (path, tail) =
        crate::key::Key::try_decode_from(tail).map_err(|why| OpError::InvalidEncoding {
            reason: format!("the op path does not decode: {why}"),
        })?;
    match id {
        OpId::Update => {
            let (framed, tail) =
                Varbytes::try_decode_from(tail).map_err(|why| OpError::InvalidEncoding {
                    reason: format!("the op value envelope does not decode: {why}"),
                })?;
            let inner = framed.as_bytes();
            let (value, rest) =
                Value::try_decode_from(inner).map_err(|why| OpError::InvalidEncoding {
                    reason: format!("the op value frame does not decode: {why}"),
                })?;
            if !rest.is_empty() {
                return Err(OpError::InvalidEncoding {
                    reason: "trailing octets follow the op value frame".to_string(),
                });
            }
            Ok((Op::Update(path, value), tail))
        }
        OpId::Delete => Ok((Op::Delete(path), tail)),
    }
}
