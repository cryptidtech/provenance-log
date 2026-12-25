// SPDX-License-Identifier: Apache-2.0

//! The serde `Serialize` impls of the crate's wire types
//!
//! A human-readable serializer gets the named-field structure of the
//! type, whose framed fields carry the nested family values and whose
//! byte strings carry multibase strings under base58btc. A binary
//! serializer gets the canonical bytes of the type:
//!
//! - The value frame rides the shared body of the standalone value.
//! - The op, the binding, the entry, and the log ride the sigil frames
//!   the `multiformats` module encodes.

use crate::entry::Entry;
use crate::lock::LockBinding;
use crate::log::Log;
use crate::op::Op;
use crate::value::Value;
use multi_base::{Base, encode};
use serde::ser::{self, SerializeStruct};
use std::collections::BTreeMap;

/// the multibase string of one byte string of the readable form
///
/// The base58btc encoder of multi-base 2 reports its failure, and the
/// readable serializers map the report to the serializer error.
fn encode_multibase(bytes: &[u8]) -> Result<String, multi_base::Error> {
    encode(Base::Base58Btc, bytes)
}

/// the readable value of one value
fn readable_value(value: &Value) -> Result<super::readable::ReadableValue, multi_base::Error> {
    Ok(match value {
        Value::Nil => super::readable::ReadableValue::Nil,
        Value::Str(text) => super::readable::ReadableValue::Str(text.clone()),
        Value::Data(bytes) => super::readable::ReadableValue::Data(encode_multibase(bytes)?),
    })
}

/// the readable op of one op
fn readable_op(op: &Op) -> Result<super::readable::ReadableOp, multi_base::Error> {
    Ok(match op {
        Op::Update(path, value) => super::readable::ReadableOp::Update {
            path: String::from(path.as_str()),
            value: readable_value(value)?,
        },
        Op::Delete(path) => super::readable::ReadableOp::Delete {
            path: String::from(path.as_str()),
        },
    })
}

/// the readable binding list of one entry
fn readable_locks(locks: &[LockBinding]) -> Vec<super::readable::ReadableLockBinding> {
    locks
        .iter()
        .map(|binding| super::readable::ReadableLockBinding {
            path: String::from(binding.path().as_str()),
            container: binding.lock().clone(),
        })
        .collect()
}

/// the wire bytes of one op
///
/// The op of an entry rides the entry wire, and a standalone op carries
/// the same bytes: the multiformats frame of the op.
pub fn op_wire_bytes(op: &Op) -> Vec<u8> {
    multi_trait::EncodeInto::encode_into(op)
}

/// the wire bytes of one standalone lock binding
///
/// A binding is no standalone wire type: its bytes are the ride of the
/// entry wire, the path envelope and the container envelope.
pub fn lock_binding_wire_bytes(binding: &LockBinding) -> Vec<u8> {
    let mut out = Vec::new();
    crate::serde::multiformats::lock_binding::encode_into_buffer(binding, &mut out);
    out
}

/// Serialize instance of [`Value`]
///
/// A human-readable serializer gets the named member of the value: the
/// nil member, the string member, or the data member, whose bytes ride
/// one multibase string under base58btc. A binary serializer gets the
/// frame of the value.
impl ser::Serialize for Value {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            readable_value(self)
                .map_err(ser::Error::custom)?
                .serialize(serializer)
        } else {
            let frame = crate::value::value_frame(self);
            serializer.serialize_bytes(frame.as_slice())
        }
    }
}

/// Serialize instance of [`Op`]
///
/// A human-readable serializer gets the named member of the op: the
/// update member with the name path and the value, or the delete member
/// with the name path. A binary serializer gets the wire bytes of the
/// op, the multiformats frame of the op.
impl ser::Serialize for Op {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            readable_op(self)
                .map_err(ser::Error::custom)?
                .serialize(serializer)
        } else {
            let wire = op_wire_bytes(self);
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}

/// Serialize instance of [`LockBinding`]
///
/// A human-readable serializer gets the named struct of two fields: the
/// name path, and the lock container, where the container rides its own
/// family serde form. A binary serializer gets the wire ride of the
/// binding, the path envelope and the container envelope.
impl ser::Serialize for LockBinding {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let mut ss = serializer.serialize_struct("LockBinding", 2)?;
            ss.serialize_field("path", self.path().as_str())?;
            ss.serialize_field("container", self.lock())?;
            ss.end()
        } else {
            let wire = lock_binding_wire_bytes(self);
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}

/// Serialize instance of [`Entry`]
///
/// A human-readable serializer gets the named struct of eight fields.
/// The VLAD carries its own family serde form, the links carry the
/// nested CID forms, the ops and the lock bindings carry their
/// own serde forms, and the proof bytes of every proof name ride one
/// multibase string under base58btc. A binary serializer gets the
/// canonical wire of the entry.
impl ser::Serialize for Entry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            // the proofs ride one map of the name to the multibase
            // string, so the readable deserialize reads the same map
            let proofs: BTreeMap<String, String> = self
                .proofs()
                .map(|(name, proof_bytes)| {
                    Ok((String::from(name.as_str()), encode_multibase(proof_bytes)?))
                })
                .collect::<Result<_, multi_base::Error>>()
                .map_err(ser::Error::custom)?;
            let ops: Vec<super::readable::ReadableOp> = self
                .ops
                .iter()
                .map(readable_op)
                .collect::<Result<_, _>>()
                .map_err(ser::Error::custom)?;
            let mut ss = serializer.serialize_struct("Entry", 8)?;
            ss.serialize_field("version", &self.version.as_u64())?;
            ss.serialize_field("vlad", &self.vlad)?;
            ss.serialize_field("prev", &self.prev)?;
            ss.serialize_field("lipmaa", &self.lipmaa)?;
            ss.serialize_field("seqno", &self.seqno.as_u64())?;
            ss.serialize_field("ops", &ops)?;
            ss.serialize_field("locks", &readable_locks(&self.locks))?;
            ss.serialize_field("proofs", &proofs)?;
            ss.end()
        } else {
            let wire = self.encode_canonical();
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}

/// Serialize instance of [`Log`]
///
/// A human-readable serializer gets the named struct of five fields.
/// The entries carry one pair per entry, whose link is the nested
/// CID form and whose entry is the nested entry serde form, in
/// the ascending link order of the map. A binary serializer gets the
/// wire of the log.
impl ser::Serialize for Log {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        if serializer.is_human_readable() {
            let entries: Vec<_> = self.entries.iter().collect();
            let mut ss = serializer.serialize_struct("Log", 5)?;
            ss.serialize_field("version", &self.version.as_u64())?;
            ss.serialize_field("vlad", &self.vlad)?;
            ss.serialize_field("foot", &self.foot)?;
            ss.serialize_field("head", &self.head)?;
            ss.serialize_field("entries", &entries)?;
            ss.end()
        } else {
            let wire = multi_trait::EncodeInto::encode_into(self);
            serializer.serialize_bytes(wire.as_slice())
        }
    }
}
