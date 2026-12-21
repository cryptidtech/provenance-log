// SPDX-License-Identifier: Apache-2.0

//! The ops of the name-path namespace
//!
//! An entry carries zero or more ops that mutate the node store: one
//! [`Op::Update`] puts the optional field set of a
//! [`crate::node::NodeUpdate`] on a
//! name path, and one [`Op::Delete`] removes the node at a name path.
//! The update on an existing path changes only the fields it carries,
//! and the update on a missing path creates the node there. A create
//! must carry the lock, and it must carry the value of a file, so a
//! bare create carries the [`crate::node::NodeUpdate`] of the fields it
//! names.
//!
//! The wire form of one op is
//!
//! ```text
//! varuint tag | varbytes path | [update frame]
//! ```
//!
//! The tag names the op id ([`OpId`]): `0` for an update and `1` for a
//! delete. The path rides one varbytes envelope, and the update frame
//! follows only on the update op. A tag outside the set rejects the
//! decode, and the trailing octets of one op frame stay exposed to the
//! sequential parse behind [`TryDecodeFrom`](multi_trait::TryDecodeFrom),
//! where the caller rejects
//! them on the entry level.

use crate::error::OpError;
use crate::key::Key;
use crate::node::NodeUpdate;
use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};

/// the id of one op: the wire tag of the op frame
///
/// The update op carries id `0`, and the delete op carries id `1`. The
/// ids ascend in the acceptance order of the node store, and any other
/// tag rejects the op decode.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpId {
    /// update or create the node at the path with the update fields
    Update = 0,
    /// delete the node at the path
    Delete = 1,
}

impl OpId {
    /// the wire code of the op id
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// the name of the op id
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }

    /// the op id of one wire code
    ///
    /// # Errors
    ///
    /// Reports [`OpError::InvalidOperationId`] when the code names no op
    /// id of this version.
    pub const fn try_from_code(code: u8) -> Result<Self, OpError> {
        match code {
            0 => Ok(Self::Update),
            1 => Ok(Self::Delete),
            _ => Err(OpError::InvalidOperationId(code)),
        }
    }
}

/// the op of one entry: the update or the delete of one name-path node
///
/// The update op carries the optional field set it puts on the node, and
/// the delete op removes the node. The path getter reads the op path on
/// both variants, and the update getter reads the field set on the
/// update variant alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// update the node at the path with the carried fields
    Update(Key, NodeUpdate),
    /// delete the node at the path
    Delete(Key),
}

impl Op {
    /// the name path of the op
    #[must_use]
    pub const fn path(&self) -> &Key {
        match self {
            Self::Update(path, _) => path,
            Self::Delete(path) => path,
        }
    }

    /// the update field set of the update op, and nothing on a delete
    #[must_use]
    pub const fn update(&self) -> Option<&NodeUpdate> {
        match self {
            Self::Update(_, update) => Some(update),
            Self::Delete(_) => None,
        }
    }
}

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
        if let Self::Update(_, update) = self {
            update.encode_into_buffer(output);
        }
    }
}

impl<'a> TryDecodeFrom<'a> for Op {
    type Error = OpError;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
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
        let (path, tail) = Key::try_decode_from(tail).map_err(|why| OpError::InvalidEncoding {
            reason: format!("the op path does not decode: {why}"),
        })?;
        match id {
            OpId::Update => {
                let (update, tail) =
                    NodeUpdate::try_decode_from(tail).map_err(|why| OpError::InvalidEncoding {
                        reason: format!("the op update frame does not decode: {why}"),
                    })?;
                Ok((Self::Update(path, update), tail))
            }
            OpId::Delete => Ok((Self::Delete(path), tail)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{NodeUpdate, Op, OpId};
    use crate::key::Key;
    use crate::node::LockAddress;
    use crate::value::Value;
    use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};

    /// the varuint bytes of one small number, for the hand-built frames
    fn varint(number: u8) -> Vec<u8> {
        let mut out = Vec::new();
        number.encode_into_buffer(&mut out);
        out
    }

    /// the lock address of one test seed
    fn address(seed: u8) -> LockAddress {
        let mut seed_bytes = vec![seed];
        seed_bytes.extend_from_slice(b"op test lock");
        LockAddress::digest(&seed_bytes)
    }

    #[test]
    fn test_op_ids() {
        assert_eq!(OpId::Update.code(), 0);
        assert_eq!(OpId::Delete.code(), 1);
        assert_eq!(OpId::Update.as_str(), "update");
        assert_eq!(OpId::Delete.as_str(), "delete");
        assert_eq!(OpId::try_from_code(0).ok(), Some(OpId::Update));
        assert_eq!(OpId::try_from_code(1).ok(), Some(OpId::Delete));
        // the wire tag of the old three-op model rejects
        assert!(OpId::try_from_code(2).is_err());
        assert!(OpId::try_from_code(255).is_err());
    }

    #[test]
    fn test_op_path_and_update_accessors() {
        let path = Key::try_from("/one".to_string()).unwrap();
        let op = Op::Update(
            path.clone(),
            NodeUpdate {
                kind: None,
                value: Some(Value::Str("one".to_string())),
                lock: None,
            },
        );
        assert_eq!(op.path(), &path);
        assert!(op.update().is_some());

        let delete = Op::Delete(path.clone());
        assert_eq!(delete.path(), &path);
        assert_eq!(delete.update(), None);
    }

    #[test]
    fn test_op_round_trip() {
        // a delete frame is the tag, the path envelope, and nothing else
        let path = Key::try_from("/one".to_string()).unwrap();
        let delete = Op::Delete(path.clone());
        let frame = delete.encode_into();
        let mut expected = vec![1u8];
        path.encode_into_buffer(&mut expected);
        assert_eq!(frame, expected);
        let (decoded, rest) = Op::try_decode_from(frame.as_slice()).unwrap();
        assert_eq!(decoded, delete);
        assert_eq!(rest.len(), 0);

        // the update frame appends the update fields to the tag and path
        let op = Op::Update(
            path.clone(),
            NodeUpdate {
                kind: Some(crate::node::NodeKind::File),
                value: Some(Value::Str("one".to_string())),
                lock: Some(address(1)),
            },
        );
        let frame = op.encode_into();
        let (decoded, rest) = Op::try_decode_from(frame.as_slice()).unwrap();
        assert_eq!(decoded, op);
        assert_eq!(rest.len(), 0);

        // the lock-only update of the standing entry path
        let entry = Op::Update(
            path,
            NodeUpdate {
                kind: None,
                value: None,
                lock: Some(address(2)),
            },
        );
        let frame = entry.encode_into();
        let (decoded, rest) = Op::try_decode_from(frame.as_slice()).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(rest.len(), 0);
    }

    #[test]
    fn test_op_frame_carries_tag_bytes() {
        // the op tag is one varuint byte on the small ids
        let path = Key::try_from("/one".to_string()).unwrap();
        let frame = Op::Delete(path.clone()).encode_into();
        assert_eq!(frame[0], 1);
        let update = Op::Update(path, NodeUpdate::EMPTY).encode_into();
        assert_eq!(update[0], 0);
    }

    #[test]
    fn test_op_decode_rejects() {
        let path = Key::try_from("/one".to_string()).unwrap();

        // no tag
        assert!(Op::try_decode_from(&[][..]).is_err());
        // the tag bytes of the old three-op model reject
        assert!(Op::try_decode_from([2u8].as_slice()).is_err());
        // a multibyte varuint tag outside the set rejects
        let multibyte = varint(128);
        assert!(Op::try_decode_from(multibyte.as_slice()).is_err());
        // a truncation behind the tag rejects
        assert!(Op::try_decode_from([1u8].as_slice()).is_err());
        // a path envelope that claims more bytes than it carries rejects
        let mut short_path = vec![1u8];
        9u8.encode_into_buffer(&mut short_path);
        short_path.push(b'/');
        assert!(Op::try_decode_from(short_path.as_slice()).is_err());
        // an update whose value frame rejects rejects
        let mut bad_update = vec![0u8];
        path.encode_into_buffer(&mut bad_update);
        // the count names two fields, and the bytes stop behind the kind
        2u8.encode_into_buffer(&mut bad_update);
        0u8.encode_into_buffer(&mut bad_update);
        1u8.encode_into_buffer(&mut bad_update);
        assert!(Op::try_decode_from(bad_update.as_slice()).is_err());

        // a path that does not parse as a key path rejects
        let mut bad_path = vec![1u8];
        // a key path with no root separator
        b"one".to_vec().len().encode_into_buffer(&mut bad_path);
        bad_path.extend_from_slice(b"one");
        assert!(Op::try_decode_from(bad_path.as_slice()).is_err());
    }

    #[test]
    fn test_op_decode_exposes_the_rest() {
        // the trailing octets of a complete op frame stay exposed to the
        // sequential parse behind the rest slice
        let path = Key::try_from("/one".to_string()).unwrap();
        let frame = Op::Delete(path).encode_into();
        let mut framed = frame.clone();
        framed.push(0xAA);
        let (decoded, rest) = Op::try_decode_from(framed.as_slice()).unwrap();
        assert!(matches!(decoded, Op::Delete(_)));
        assert_eq!(rest, [0xAA]);
    }
}
