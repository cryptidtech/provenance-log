// SPDX-License-Identifier: Apache-2.0

//! The name-path nodes of the log namespace
//!
//! A name path ([`NamePath`]) is one slash-separated [`Key`], and every
//! stored node ([`Node`]) carries a kind ([`NodeKind`]), the optional
//! value of a file, and the optional lock address ([`LockAddress`]) of
//! the verifier container that governs the node.
//!
//! The [`NodeUpdate`] frame is the optional-field set of one update op.
//! Its wire form names each present field in ascending field id, so the
//! frame carries no length of its own:
//!
//! ```text
//! varuint field-count | per field, ascending field id:
//!     varuint id | payload
//! ```
//!
//! The payloads are the kind as one byte (`0` folder, `1` file), the
//! canonical [`Value`] frame inside one varbytes envelope, and the 66
//! address bytes inside one varbytes envelope. A field id outside the
//! set, a repeated field, a non-ascending id, and trailing octets
//! behind a value frame reject at decode.
//!
//! [`Key`]: crate::key::Key

use crate::error::OpError;
use crate::proof::Multiproof;
use crate::Value;
use multi_codec::Codec;
use multi_hash::{Builder, Multihash};
use multi_trait::{EncodeInto, EncodeIntoBuffer, TryDecodeFrom};
use multi_util::Varbytes;
use std::fmt;

/// a name-path node path
pub type NamePath = crate::key::Key;

/// the digest byte count of one lock address
const LOCK_ADDRESS_DIGEST_LEN: usize = 64;

/// the prefix byte count of one lock address: the multihash carries the
/// codec id and the digest length as the two leading octets
const LOCK_ADDRESS_PREFIX_LEN: usize = 2;

/// the total byte count of one lock address
const LOCK_ADDRESS_LEN: usize = LOCK_ADDRESS_PREFIX_LEN + LOCK_ADDRESS_DIGEST_LEN;

/// the lowercase hex digit table of the address name form
const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

/// the digest of the canonical lock bytes: a 66-byte multihash
///
/// The address carries the full multihash framing: the two prefix octets
/// name the codec and the 64-byte output length, and the digest is the
/// 64-byte blake3 output of the bytes under the default build and the
/// SHA2-512 digest under the `fips` build. The bytes serve as the
/// `/locks/` address name of the stored lock container.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockAddress(Vec<u8>);

/// the multihash of one canonical lock byte sequence
///
/// The builder validates the 64-byte output before the squeeze on both
/// codecs the builds of this crate select. A rejection can only name a
/// hash-family feature set outside the dependency graph of this crate,
/// so the infallible [`LockAddress::digest`] reports such a rejection
/// visibly through the framing of the null multihash instead of a wrong
/// digest of the same framing.
///
/// # Errors
///
/// Returns the multihash rejection of the builder.
fn lock_multihash(canonical: &[u8]) -> Result<Multihash, multi_hash::Error> {
    #[cfg(feature = "fips")]
    {
        let mut builder = Builder::new(Codec::Sha2512)?;
        builder.update(canonical);
        builder.try_build()
    }
    #[cfg(not(feature = "fips"))]
    {
        let mut builder = Builder::new(Codec::Blake3)?;
        builder.update(canonical);
        builder.output_len(LOCK_ADDRESS_DIGEST_LEN);
        builder.try_build()
    }
}

impl LockAddress {
    /// the address of one canonical lock byte sequence
    ///
    /// The digest runs through blake3 at the 64-byte output under the
    /// default build and through SHA2-512 under the `fips` build, so the
    /// address carries the two multihash prefix octets and a 64-byte
    /// digest, 66 bytes in total.
    #[must_use]
    pub fn digest(canonical: &[u8]) -> Self {
        // The two codecs above validate the 64-byte output on the builder
        // path, so the fallback framing of this step names a build form
        // the tests of this module reject loudly: its byte length falls
        // out of the 66-byte address form, and every consumer of the
        // address bytes validates the length.
        Self(Vec::from(&lock_multihash(canonical).unwrap_or_default()))
    }

    /// the address of one verifiable lock container
    ///
    /// The digest runs over the canonical container bytes, so one
    /// container always carries one address.
    ///
    /// # Errors
    ///
    /// Reports [`OpError::InvalidEncoding`] when the multihash of the
    /// canonical lock bytes rejects.
    pub fn of_lock(lock: &Multiproof) -> Result<Self, OpError> {
        let canonical = lock.encode();
        let mh = lock_multihash(&canonical).map_err(|why| OpError::InvalidEncoding {
            reason: format!("the lock multihash rejected: {why}"),
        })?;
        Ok(Self(Vec::from(&mh)))
    }

    /// the address of one byte sequence of the address length, or not
    fn from_bytes(address: Vec<u8>) -> Option<Self> {
        if address.len() == LOCK_ADDRESS_LEN {
            Some(Self(address))
        } else {
            None
        }
    }

    /// the complete address bytes
    ///
    /// The form is one multihash: the two prefix octets and the 64-byte
    /// digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// the 64 digest bytes after the multihash prefix
    #[must_use]
    pub fn digest_bytes(&self) -> &[u8] {
        &self.0[LOCK_ADDRESS_PREFIX_LEN..]
    }

    /// the lowercase hex of the address bytes: the `/locks/` name form
    #[must_use]
    pub fn hex(&self) -> String {
        let mut out = String::with_capacity(self.0.len() * 2);
        for byte in &self.0 {
            out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
        }
        out
    }

    /// the address of one lowercase or uppercase hex name, or not
    ///
    /// The inverse of [`LockAddress::hex`]: the name must decode to
    /// exactly 66 bytes.
    #[must_use]
    pub fn from_hex(hex: &str) -> Option<Self> {
        let bytes = hex.as_bytes();
        if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
            return None;
        }
        let mut address = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.as_chunks::<2>().0 {
            let high = char::from(pair[0]).to_digit(16)?;
            let low = char::from(pair[1]).to_digit(16)?;
            address.push(u8::try_from(high * 16 + low).ok()?);
        }
        Self::from_bytes(address)
    }
}

impl fmt::Display for LockAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

impl fmt::Debug for LockAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

/// the kind of one name-path node
///
/// A folder carries children and no value, and a file carries a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// a folder node: it holds children
    Folder,
    /// a file node: it holds one value
    File,
}

impl NodeKind {
    /// the wire byte of the kind: `0` for a folder and `1` for a file
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Folder => 0,
            Self::File => 1,
        }
    }

    /// the kind of one wire byte
    #[must_use]
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Folder),
            1 => Some(Self::File),
            _ => None,
        }
    }
}

/// one name-path node: the kind, the optional value of a file, and the
/// optional lock address
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    kind: NodeKind,
    value: Option<Value>,
    lock: Option<LockAddress>,
}

impl Node {
    /// a folder node with an optional lock
    #[must_use]
    pub fn folder(lock: Option<LockAddress>) -> Self {
        Self {
            kind: NodeKind::Folder,
            value: None,
            lock,
        }
    }

    /// the standing root folder without a lock: the `/` node
    #[must_use]
    pub fn folder_without_lock() -> Self {
        Self::folder(None)
    }

    /// a file node with one value and an optional lock
    #[must_use]
    pub fn file(value: Value, lock: Option<LockAddress>) -> Self {
        Self {
            kind: NodeKind::File,
            value: Some(value),
            lock,
        }
    }

    /// a file node without a value: the standing entry node keeps the
    /// lock alone, and its value is virtual
    pub(crate) fn file_without_value(lock: Option<LockAddress>) -> Self {
        Self {
            kind: NodeKind::File,
            value: None,
            lock,
        }
    }

    /// the kind of the node
    #[must_use]
    pub const fn kind(&self) -> NodeKind {
        self.kind
    }

    /// whether the node is a folder
    #[must_use]
    pub const fn is_folder(&self) -> bool {
        matches!(self.kind, NodeKind::Folder)
    }

    /// whether the node is a file
    #[must_use]
    pub const fn is_file(&self) -> bool {
        matches!(self.kind, NodeKind::File)
    }

    /// the value of a file node, and nothing for a folder
    #[must_use]
    pub const fn value(&self) -> Option<&Value> {
        self.value.as_ref()
    }

    /// the lock address of the node
    #[must_use]
    pub const fn lock(&self) -> Option<&LockAddress> {
        self.lock.as_ref()
    }

    /// the node content for an update
    ///
    /// The update keeps the old value when it carries none and keeps the
    /// old lock when it carries none, and the kind it names takes the
    /// stored kind. The pairs store checks each update rule before the
    /// call, so a rejected field never reaches the content.
    pub(crate) fn updated(&self, update: &NodeUpdate) -> Self {
        let kind = update.kind.unwrap_or(self.kind);
        let value = match &update.value {
            Some(value) => Some(value.clone()),
            None => self.value.clone(),
        };
        let lock = match &update.lock {
            Some(lock) => Some(lock.clone()),
            None => self.lock.clone(),
        };
        Self { kind, value, lock }
    }
}

/// the wire field id of the kind field of the update frame
const FIELD_KIND: u8 = 0;
/// the wire field id of the value field of the update frame
const FIELD_VALUE: u8 = 1;
/// the wire field id of the lock field of the update frame
const FIELD_LOCK: u8 = 2;

/// the largest field count the update frame names
const MAX_UPDATE_FIELDS: u8 = 3;

/// the optional field set of one update
///
/// Every field is optional, and an update keeps the stored content of
/// every field it carries none. The frame is the optional-field set of
/// the update op, and the module doc carries the layout.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeUpdate {
    /// the kind the update names over the stored kind
    pub kind: Option<NodeKind>,
    /// the value the update sets on a file
    pub value: Option<Value>,
    /// the lock the update binds over the stored lock
    pub lock: Option<LockAddress>,
}

impl NodeUpdate {
    /// the update that carries no field
    pub const EMPTY: Self = Self {
        kind: None,
        value: None,
        lock: None,
    };

    /// the update that names one kind
    #[must_use]
    pub fn kind(kind: NodeKind) -> Self {
        Self {
            kind: Some(kind),
            value: None,
            lock: None,
        }
    }

    /// the update that sets one value
    #[must_use]
    pub fn value(value: Value) -> Self {
        Self {
            kind: None,
            value: Some(value),
            lock: None,
        }
    }

    /// the update that binds one lock
    #[must_use]
    pub fn lock(lock: LockAddress) -> Self {
        Self {
            kind: None,
            value: None,
            lock: Some(lock),
        }
    }

    /// the update encoding rejection of one decode step
    fn decode_reject<D: fmt::Display>(what: &str, why: &D) -> OpError {
        OpError::InvalidEncoding {
            reason: format!("{what} does not decode: {why}"),
        }
    }

    /// the update encoding rejection of one frame rule
    fn decode_rule(reason: String) -> OpError {
        OpError::InvalidEncoding { reason }
    }
}

impl EncodeInto for NodeUpdate {
    fn encode_into(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut count = 0u8;
        if self.kind.is_some() {
            count += 1;
        }
        if self.value.is_some() {
            count += 1;
        }
        if self.lock.is_some() {
            count += 1;
        }
        count.encode_into_buffer(&mut out);
        if let Some(kind) = self.kind {
            FIELD_KIND.encode_into_buffer(&mut out);
            kind.as_u8().encode_into_buffer(&mut out);
        }
        if let Some(value) = &self.value {
            FIELD_VALUE.encode_into_buffer(&mut out);
            let mut frame = Vec::new();
            value.encode_into_buffer(&mut frame);
            frame.len().encode_into_buffer(&mut out);
            out.extend_from_slice(&frame);
        }
        if let Some(lock) = &self.lock {
            FIELD_LOCK.encode_into_buffer(&mut out);
            let address = lock.as_bytes();
            address.len().encode_into_buffer(&mut out);
            out.extend_from_slice(address);
        }
        out
    }
}

impl EncodeIntoBuffer for NodeUpdate {
    fn encode_into_buffer(&self, buffer: &mut Vec<u8>) {
        buffer.extend_from_slice(&self.encode_into());
    }
}

impl<'a> TryDecodeFrom<'a> for NodeUpdate {
    type Error = OpError;

    fn try_decode_from(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let (count, mut ptr) = u8::try_decode_from(bytes)
            .map_err(|why| Self::decode_reject("the update field count", &why))?;
        if count > MAX_UPDATE_FIELDS {
            return Err(Self::decode_rule(format!(
                "the update names {count} fields, above the {MAX_UPDATE_FIELDS} field set"
            )));
        }
        let mut update = Self::EMPTY;
        let mut previous = 0u8;
        for step in 0..count {
            let (id, tail) = u8::try_decode_from(ptr)
                .map_err(|why| Self::decode_reject("the update field id", &why))?;
            ptr = tail;
            // The ids ascend, so a repeat and a descent reject together.
            if step > 0 && id <= previous {
                return Err(Self::decode_rule(format!(
                    "the update field {id} does not follow the field {previous}"
                )));
            }
            match id {
                FIELD_KIND => {
                    let (byte, tail) = u8::try_decode_from(ptr)
                        .map_err(|why| Self::decode_reject("the update kind byte", &why))?;
                    ptr = tail;
                    let kind = NodeKind::from_u8(byte).ok_or_else(|| {
                        Self::decode_rule(format!("unknown node kind byte {byte}"))
                    })?;
                    update.kind = Some(kind);
                }
                FIELD_VALUE => {
                    let (framed, tail) = Varbytes::try_decode_from(ptr)
                        .map_err(|why| Self::decode_reject("the update value envelope", &why))?;
                    ptr = tail;
                    let (value, rest) = Value::try_decode_from(framed.as_bytes())
                        .map_err(|why| Self::decode_reject("the update value frame", &why))?;
                    if !rest.is_empty() {
                        return Err(Self::decode_rule(
                            "trailing octets follow the update value frame".to_string(),
                        ));
                    }
                    update.value = Some(value);
                }
                FIELD_LOCK => {
                    let (framed, tail) = Varbytes::try_decode_from(ptr)
                        .map_err(|why| Self::decode_reject("the update lock envelope", &why))?;
                    ptr = tail;
                    let address = Vec::from(framed.as_bytes());
                    let lock = LockAddress::from_bytes(address).ok_or_else(|| {
                        Self::decode_rule(format!(
                            "the update lock does not carry {LOCK_ADDRESS_LEN} address bytes"
                        ))
                    })?;
                    update.lock = Some(lock);
                }
                other => {
                    return Err(Self::decode_rule(format!(
                        "unknown update field id {other}"
                    )));
                }
            }
            previous = id;
        }
        Ok((update, ptr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::OpError;
    use crate::proof::{Family, Purpose};
    use multi_proof::PublicValue;
    use multi_transcript::{Command, ValueIndex};

    /// a small prover container of the log purpose, for the lock digest
    fn container() -> Multiproof {
        multi_proof::Builder::new(Purpose::EventAuthorization, Family::Signature)
            .role(multi_proof::Role::Prover)
            .public_values(vec![
                PublicValue::Bytes(b"entry".to_vec()),
                PublicValue::Bytes(b"sign-message".to_vec()),
                PublicValue::Bytes(vec![0x40]),
                PublicValue::Bytes(vec![0x07; 16]),
            ])
            .transcript(vec![
                Command::Push(ValueIndex::new(0)),
                Command::Push(ValueIndex::new(1)),
                Command::Absorb,
                Command::Push(ValueIndex::new(1)),
                Command::Push(ValueIndex::new(2)),
                Command::Squeeze,
                Command::Push(ValueIndex::new(3)),
                Command::Sign,
            ])
            .try_build()
            .unwrap()
    }

    /// the varuint bytes of one small number, for the hand-built frames
    fn varint(number: u8) -> Vec<u8> {
        let mut out = Vec::new();
        number.encode_into_buffer(&mut out);
        out
    }

    #[test]
    fn test_node_kind_byte() {
        assert_eq!(NodeKind::Folder.as_u8(), 0);
        assert_eq!(NodeKind::File.as_u8(), 1);
        assert_eq!(NodeKind::from_u8(0), Some(NodeKind::Folder));
        assert_eq!(NodeKind::from_u8(1), Some(NodeKind::File));
        assert_eq!(NodeKind::from_u8(2), None);
        assert_eq!(NodeKind::from_u8(255), None);
    }

    #[test]
    fn test_address_digest_carries_the_66_byte_form() {
        let address = LockAddress::digest(b"abc");
        assert_eq!(address.as_bytes().len(), 66);
        assert_eq!(address.digest_bytes().len(), 64);
        assert_eq!(address.digest_bytes(), &address.as_bytes()[2..]);
    }

    #[test]
    fn test_address_hex_round_trip() {
        let address = LockAddress::digest(b"test lock 1");
        let name = address.hex();
        assert_eq!(name.len(), 132);
        assert_eq!(LockAddress::from_hex(&name), Some(address.clone()));
        assert_eq!(address.to_string(), name);
        assert_eq!(format!("{address:?}"), name);
        // the uppercase form decodes, and short and odd forms reject
        assert!(LockAddress::from_hex(&name.to_uppercase()).is_some());
        assert!(LockAddress::from_hex("").is_none());
        assert!(LockAddress::from_hex("de").is_none());
        assert!(LockAddress::from_hex(&name[..130]).is_none());
        assert!(LockAddress::from_hex(&name[..131]).is_none());
    }

    #[test]
    fn test_of_lock_digest_matches_the_canonical_bytes() {
        let container = container();
        let direct = LockAddress::digest(&container.encode());
        // the fallible surface carries the same address on the run
        assert_eq!(
            LockAddress::of_lock(&container).unwrap().as_bytes(),
            direct.as_bytes()
        );
    }

    #[test]
    fn test_node_constructors_and_accessors() {
        let address = LockAddress::digest(b"test lock 2");
        let folder = Node::folder_without_lock();
        assert!(folder.is_folder());
        assert!(!folder.is_file());
        assert_eq!(folder.kind(), NodeKind::Folder);
        assert_eq!(folder.value(), None);
        assert_eq!(folder.lock(), None);

        let bound = Node::folder(Some(address.clone()));
        assert_eq!(bound.lock(), Some(&address));

        let file = Node::file(Value::Str("one".into()), Some(address.clone()));
        assert!(file.is_file());
        assert!(!file.is_folder());
        assert_eq!(file.value(), Some(&Value::Str("one".into())));
        assert_eq!(file.lock(), Some(&address));

        let entry = Node::file_without_value(Some(address));
        assert!(entry.is_file());
        assert_eq!(entry.value(), None);
    }

    #[test]
    fn test_node_updated_keeps_and_replaces_fields() {
        let address = LockAddress::digest(b"test lock 3");
        let other = LockAddress::digest(b"test lock 4");
        let file = Node::file(Value::Str("one".into()), Some(address));
        // an update that carries no field keeps the whole content
        assert_eq!(file.updated(&NodeUpdate::EMPTY), file.clone());
        // an update that carries only the lock keeps the value
        let rebound = file.updated(&NodeUpdate::lock(other.clone()));
        assert_eq!(rebound, Node::file(Value::Str("one".into()), Some(other)));
        // an update that carries only the value keeps the lock
        let address = LockAddress::digest(b"test lock 5");
        let entry = Node::file_without_value(Some(address.clone()));
        let set = entry.updated(&NodeUpdate::value(Value::Str("two".into())));
        assert_eq!(set, Node::file(Value::Str("two".into()), Some(address)));
        // an update carries the kind it names over the stored kind
        let renamed = Node::folder(None).updated(&NodeUpdate::kind(NodeKind::Folder));
        assert_eq!(renamed, Node::folder(None));
    }

    #[test]
    fn test_update_frame_round_trip() {
        let address = LockAddress::digest(b"test lock 6");
        // the empty frame
        let empty = NodeUpdate::EMPTY.encode_into();
        assert_eq!(empty, vec![0]);
        let (decoded, rest) = NodeUpdate::try_decode_from(empty.as_slice()).unwrap();
        assert_eq!(decoded, NodeUpdate::EMPTY);
        assert!(rest.is_empty());

        // every one-field and two-field combination, and the full frame
        let updates = [
            NodeUpdate::kind(NodeKind::Folder),
            NodeUpdate::kind(NodeKind::File),
            NodeUpdate::value(Value::Str("one".into())),
            NodeUpdate::lock(address.clone()),
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Str("one".into())),
                lock: None,
            },
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: None,
                lock: Some(address.clone()),
            },
            NodeUpdate {
                kind: None,
                value: Some(Value::Data(vec![0x01, 0x02])),
                lock: Some(address),
            },
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Str("one".into())),
                lock: Some(LockAddress::digest(b"test lock 7")),
            },
        ];
        for original in updates {
            let frame = original.encode_into();
            let (decoded, rest) = NodeUpdate::try_decode_from(frame.as_slice()).unwrap();
            assert_eq!(decoded, original);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn test_update_frame_kinds() {
        // the kind frame is the count, the id, and the kind byte
        let frame = NodeUpdate::kind(NodeKind::Folder).encode_into();
        assert_eq!(frame, vec![1, FIELD_KIND, 0]);
        let frame = NodeUpdate::kind(NodeKind::File).encode_into();
        assert_eq!(frame, vec![1, FIELD_KIND, 1]);
    }

    #[test]
    fn test_update_frame_value_and_lock_envelopes() {
        // the value envelope is the varbytes of the value frame, and the
        // lock envelope is the varbytes of the address bytes
        let address = LockAddress::digest(b"test lock 8");
        let mut value = Vec::new();
        Value::Str("one".into()).encode_into_buffer(&mut value);
        let mut frame = Vec::new();
        1u8.encode_into_buffer(&mut frame);
        FIELD_VALUE.encode_into_buffer(&mut frame);
        value.len().encode_into_buffer(&mut frame);
        frame.extend_from_slice(&value);
        let (decoded, rest) = NodeUpdate::try_decode_from(frame.as_slice()).unwrap();
        assert_eq!(decoded, NodeUpdate::value(Value::Str("one".into())));
        assert!(rest.is_empty());

        let mut frame = Vec::new();
        1u8.encode_into_buffer(&mut frame);
        FIELD_LOCK.encode_into_buffer(&mut frame);
        let address_bytes = address.as_bytes();
        address_bytes.len().encode_into_buffer(&mut frame);
        frame.extend_from_slice(address_bytes);
        let (decoded, rest) = NodeUpdate::try_decode_from(frame.as_slice()).unwrap();
        assert_eq!(decoded, NodeUpdate::lock(address));
        assert!(rest.is_empty());
    }

    #[test]
    fn test_update_frame_full_hand_built() {
        // the full frame with the ids in ascending order decodes
        let address = LockAddress::digest(b"test lock 9");
        let mut value = Vec::new();
        Value::Str("one".into()).encode_into_buffer(&mut value);
        let mut bytes = Vec::new();
        3u8.encode_into_buffer(&mut bytes);
        bytes.append(&mut varint(FIELD_KIND));
        bytes.append(&mut varint(NodeKind::File.as_u8()));
        bytes.append(&mut varint(FIELD_VALUE));
        value.len().encode_into_buffer(&mut bytes);
        bytes.extend_from_slice(&value);
        bytes.append(&mut varint(FIELD_LOCK));
        let address_bytes = address.as_bytes();
        address_bytes.len().encode_into_buffer(&mut bytes);
        bytes.extend_from_slice(address_bytes);
        let (decoded, rest) = NodeUpdate::try_decode_from(bytes.as_slice()).unwrap();
        assert_eq!(
            decoded,
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Str("one".into())),
                lock: Some(address),
            }
        );
        assert!(rest.is_empty());
    }

    #[test]
    fn test_update_frame_rejects_unknown_field_id() {
        let mut bytes = Vec::new();
        1u8.encode_into_buffer(&mut bytes);
        3u8.encode_into_buffer(&mut bytes);
        let why = NodeUpdate::try_decode_from(bytes.as_slice()).unwrap_err();
        assert!(matches!(why, OpError::InvalidEncoding { .. }));
    }

    #[test]
    fn test_update_frame_rejects_repeated_field() {
        // count two, the kind field, and the kind field again
        let mut bytes = Vec::new();
        2u8.encode_into_buffer(&mut bytes);
        bytes.append(&mut varint(FIELD_KIND));
        bytes.append(&mut varint(NodeKind::File.as_u8()));
        bytes.append(&mut varint(FIELD_KIND));
        assert!(NodeUpdate::try_decode_from(bytes.as_slice()).is_err());
    }

    #[test]
    fn test_update_frame_rejects_non_ascending_ids() {
        // the lock field with its payload, then the kind field
        let address = LockAddress::digest(b"test lock 10");
        let mut bytes = Vec::new();
        2u8.encode_into_buffer(&mut bytes);
        bytes.append(&mut varint(FIELD_LOCK));
        let address_bytes = address.as_bytes();
        address_bytes.len().encode_into_buffer(&mut bytes);
        bytes.extend_from_slice(address_bytes);
        bytes.append(&mut varint(FIELD_KIND));
        bytes.append(&mut varint(NodeKind::File.as_u8()));
        assert!(NodeUpdate::try_decode_from(bytes.as_slice()).is_err());
    }

    #[test]
    fn test_update_frame_rejects_field_count() {
        // the count above the set rejects
        let mut bytes = Vec::new();
        4u8.encode_into_buffer(&mut bytes);
        assert!(NodeUpdate::try_decode_from(bytes.as_slice()).is_err());
    }

    #[test]
    fn test_update_frame_rejects_truncated_frames() {
        // no count, a kind byte missing, a short value envelope, a
        // short lock envelope
        assert!(NodeUpdate::try_decode_from(&[][..]).is_err());
        assert!(NodeUpdate::try_decode_from([1, FIELD_KIND].as_slice()).is_err());

        let mut bytes = Vec::new();
        1u8.encode_into_buffer(&mut bytes);
        FIELD_VALUE.encode_into_buffer(&mut bytes);
        // the length claims more than the frame carries
        9u8.encode_into_buffer(&mut bytes);
        bytes.push(0x01);
        assert!(NodeUpdate::try_decode_from(bytes.as_slice()).is_err());

        let mut bytes = Vec::new();
        1u8.encode_into_buffer(&mut bytes);
        FIELD_LOCK.encode_into_buffer(&mut bytes);
        // the length claims the full envelope, and the bytes stop short
        66u8.encode_into_buffer(&mut bytes);
        let digest = LockAddress::digest(b"test lock 11");
        let full: Vec<u8> = digest.as_bytes().to_vec();
        bytes.extend_from_slice(&full[..10]);
        assert!(NodeUpdate::try_decode_from(bytes.as_slice()).is_err());

        // a kind byte outside the set rejects
        let mut bytes = Vec::new();
        1u8.encode_into_buffer(&mut bytes);
        FIELD_KIND.encode_into_buffer(&mut bytes);
        7u8.encode_into_buffer(&mut bytes);
        assert!(NodeUpdate::try_decode_from(bytes.as_slice()).is_err());
    }

    #[test]
    fn test_update_frame_rejects_trailing_octets_in_the_value() {
        // the value envelope carries one value frame, so one octet after
        // the frame inside the envelope rejects
        let mut value = Vec::new();
        Value::Str("one".into()).encode_into_buffer(&mut value);
        value.push(0x00);
        let mut bytes = Vec::new();
        1u8.encode_into_buffer(&mut bytes);
        FIELD_VALUE.encode_into_buffer(&mut bytes);
        value.len().encode_into_buffer(&mut bytes);
        bytes.extend_from_slice(&value);
        assert!(NodeUpdate::try_decode_from(bytes.as_slice()).is_err());
    }
}
