// SPDX-License-Identifier: Apache-2.0

//! The serde `Deserialize` impls of the crate's wire types
//!
//! A human-readable deserializer gets the named-field structure and
//! requires every field: the framed family fields decode through their
//! own serde forms, and the byte strings of the proof map decode as
//! multibase strings under base58btc, the byte-string base of the
//! readable form. The readable forms assemble through the staged build
//! of each type, so every serde form accepts exactly the values the
//! wire accepts: the version, the caps, the ascending orders, the
//! proof names, and the proof ranges reject the same way they reject
//! on the strict wire.
//!
//! A binary deserializer gets the canonical wire bytes of the type: the
//! sigil frames the `multiformats` module decodes, through the
//! trailing-octets reject of the strict decode.

use crate::entry::Entry;
use crate::error::EntryError;
use crate::key::Key;
use crate::limits::{MAX_LOCKS_PER_ENTRY, MAX_OPS_PER_ENTRY, MAX_PROOF_SIZE, MAX_PROOFS_PER_ENTRY};
use crate::lock::{LockBinding, ProofName};
use crate::log::{Entries, Log};
use crate::op::Op;
use crate::types::{SeqNo, Version};
use crate::value::Value;
use core::fmt;
use multi_cid::Cid;
use multi_trait::{Null as _, TryDecodeFrom as _};
use multi_vlad::Vlad;
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
use std::collections::BTreeMap;

/// the value of one readable value
///
/// # Errors
///
/// Reports the serde error of the multibase rejection of the data
/// member.
fn value_from_readable<E: Error>(entry: super::readable::ReadableValue) -> Result<Value, E> {
    match entry {
        super::readable::ReadableValue::Nil => Ok(Value::Nil),
        super::readable::ReadableValue::Str(text) => Ok(Value::Str(text)),
        super::readable::ReadableValue::Data(encoded) => {
            super::decode_multibase(&encoded).map(Value::Data)
        }
    }
}

/// the op of one readable op
///
/// # Errors
///
/// Reports the serde error of the path and value rejections of the op.
fn op_from_readable<E: Error>(op: super::readable::ReadableOp) -> Result<Op, E> {
    match op {
        super::readable::ReadableOp::Update { path, value } => {
            let path = Key::try_from(path.as_str()).map_err(|e| E::custom(e.to_string()))?;
            let value = value_from_readable(value)?;
            Ok(Op::Update(path, value))
        }
        super::readable::ReadableOp::Delete { path } => {
            let path = Key::try_from(path.as_str()).map_err(|e| E::custom(e.to_string()))?;
            Ok(Op::Delete(path))
        }
    }
}

/// the proof names and bytes of one readable proofs map
///
/// Every key is one validated proof-name form, the op and binding
/// indexes of every name range over the entry, and every byte string
/// decodes under the cap of the proof size.
///
/// # Errors
///
/// Reports the serde error of every proof rule of the entry wire.
fn proofs_from_readable<E: Error>(
    proofs: BTreeMap<String, String>,
    num_ops: usize,
    num_locks: usize,
) -> Result<Vec<(ProofName, Vec<u8>)>, E> {
    let mut named = Vec::with_capacity(proofs.len());
    for (name, encoded) in proofs {
        // every name is one validated proof-name form
        let name = ProofName::parse(name.as_str()).map_err(|_| E::custom("invalid proof name"))?;
        // the op index and the added binding index name the entry, so
        // an index outside the entry rejects
        if let Some(index) = name.op_index()
            && index >= num_ops
        {
            return Err(E::custom("the proof name names an op outside the entry"));
        }
        if let Some(index) = name.bind_index()
            && index >= num_locks
        {
            return Err(E::custom(
                "the proof name names a binding outside the entry",
            ));
        }
        let proof_bytes = super::decode_multibase(&encoded)?;
        if proof_bytes.len() > MAX_PROOF_SIZE {
            return Err(E::custom(
                "the proof carries data above the cap of the proof size",
            ));
        }
        named.push((name, proof_bytes));
    }
    Ok(named)
}

/// the entry of one readable entry, through the staged build
///
/// The version must be the current version, the op and binding lists
/// hold their caps, the binding list carries one ascending path order,
/// the proof map names only proofs of the entry, and the seal digests
/// the canonical wire into the address.
///
/// # Errors
///
/// Reports the serde error of every entry rule of the wire.
fn entry_from_readable<E: Error>(
    version: u64,
    vlad: Vlad,
    prev: &Cid,
    lipmaa: &Cid,
    seqno: u64,
    ops: Vec<Op>,
    locks: Vec<LockBinding>,
    proofs: BTreeMap<String, String>,
) -> Result<Entry, E> {
    let version = Version::new(version);
    if !version.is_supported() {
        return Err(E::custom("the entry version is not the current version"));
    }
    if proofs.len() > MAX_PROOFS_PER_ENTRY {
        return Err(E::custom(EntryError::TooManyProofs(
            proofs.len(),
            MAX_PROOFS_PER_ENTRY,
        )));
    }
    // the readable form carries the same link rule the wire carries:
    // every link is the null CID or the entry address form
    crate::entry::check_link(prev).map_err(|e| E::custom(e.to_string()))?;
    crate::entry::check_link(lipmaa).map_err(|e| E::custom(e.to_string()))?;
    if ops.len() > MAX_OPS_PER_ENTRY {
        return Err(E::custom(
            "the entry carries ops above the cap of the op count",
        ));
    }
    if locks.len() > MAX_LOCKS_PER_ENTRY {
        return Err(E::custom(
            "the entry carries bindings above the cap of the binding count",
        ));
    }
    for window in locks.windows(2) {
        if window[0].path() >= window[1].path() {
            return Err(E::custom(
                "the binding list carries the paths out of the ascending order",
            ));
        }
    }
    // the typed ingest: the keys rule of the staged operations holds
    // the op values to the key store rules at the decode, whose form
    // the readable form keeps, like the wire keeps
    crate::serde::check_keys_ingest(&ops).map_err(|e| E::custom(e.to_string()))?;
    let named_proofs = proofs_from_readable(proofs, ops.len(), locks.len())?;
    // the typed ingest: the proof that a signature check consumes is a
    // multisig. The readable form keeps the same typed decode the wire
    // keeps: the genesis entry runs the entry proof through the
    // signature check of its genesis lock, so the value at the entry
    // name decodes as a multisig, and every other proof value keeps the
    // form the op that reads it consumes.
    if SeqNo::new(seqno) == SeqNo::FIRST
        && prev.is_null()
        && let Some((_, entry_proof)) = named_proofs
            .iter()
            .find(|(name, _)| name == &ProofName::entry())
        && super::decode_proof_multisig(entry_proof).is_err()
    {
        return Err(E::custom(EntryError::ProofNotMultisig {
            name: crate::entry::ENTRY_PROOF_NAME.to_owned(),
        }));
    }
    let mut entry = Entry::staged(
        version,
        vlad,
        prev.clone(),
        lipmaa.clone(),
        SeqNo::new(seqno),
        ops,
        locks,
    );
    for (name, proof_bytes) in named_proofs {
        entry.insert_proof(name, proof_bytes);
    }
    entry.seal().map_err(|e| E::custom(e.to_string()))
}

/// Deserialize instance of [`Value`]
///
/// A human-readable deserializer gets the named member of the value
/// under the readable form whose data member is one multibase string
/// under base58btc. A binary deserializer gets the frame of the value,
/// through the trailing-octets reject.
impl<'de> Deserialize<'de> for Value {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let readable = super::readable::ReadableValue::deserialize(deserializer)?;
            value_from_readable(readable)
        } else {
            deserializer.deserialize_byte_buf(ValueVisitor)
        }
    }
}

/// the byte visitor of the value frame
struct ValueVisitor;

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("value bytes")
    }

    fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Value, E> {
        let (value, rest) =
            crate::value::frame_decode(bytes).map_err(|e| E::custom(e.to_string()))?;
        if !rest.is_empty() {
            return Err(E::custom("trailing octets follow the value frame"));
        }
        Ok(value)
    }

    fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Value, E> {
        self.visit_bytes(bytes.as_slice())
    }
}

/// Deserialize instance of [`Op`]
///
/// A human-readable deserializer gets the named member of the op under
/// the readable form. A binary deserializer gets the wire bytes of the
/// op, the multiformats frame, through the trailing-octets reject.
impl<'de> Deserialize<'de> for Op {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let readable = super::readable::ReadableOp::deserialize(deserializer)?;
            op_from_readable(readable)
        } else {
            deserializer.deserialize_byte_buf(OpVisitor)
        }
    }
}

/// the byte visitor of the op wire
struct OpVisitor;

impl<'de> Visitor<'de> for OpVisitor {
    type Value = Op;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("op wire bytes")
    }

    fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Op, E> {
        let (op, rest) = <Op as multi_trait::TryDecodeFrom>::try_decode_from(bytes)
            .map_err(|e| E::custom(e.to_string()))?;
        if !rest.is_empty() {
            return Err(E::custom("trailing octets follow the op wire"));
        }
        Ok(op)
    }

    fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Op, E> {
        self.visit_bytes(bytes.as_slice())
    }
}

/// Deserialize instance of [`LockBinding`]
///
/// A human-readable deserializer gets the named struct of two fields:
/// the name path, and the lock container, where the container decodes
/// through its own family serde form. A binary deserializer gets the
/// wire ride of the binding, whose container carries the strict rules
/// of the container decode, through the trailing-octets reject.
impl<'de> Deserialize<'de> for LockBinding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let readable = super::readable::ReadableLockBinding::deserialize(deserializer)?;
            let path =
                Key::try_from(readable.path.as_str()).map_err(|e| Error::custom(e.to_string()))?;
            LockBinding::new(path, readable.container).map_err(Error::custom)
        } else {
            deserializer.deserialize_byte_buf(LockBindingVisitor)
        }
    }
}

/// the byte visitor of the binding ride
struct LockBindingVisitor;

impl<'de> Visitor<'de> for LockBindingVisitor {
    type Value = LockBinding;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("lock binding wire bytes")
    }

    fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<LockBinding, E> {
        let binding = lock_binding_from_wire(bytes)?;
        Ok(binding)
    }

    fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<LockBinding, E> {
        self.visit_bytes(bytes.as_slice())
    }
}

/// the lock binding of one wire ride
///
/// The ride bytes decode the multiformats frame: the path frame, then
/// the container frame, so the readable entry whose ride bytes frame the
/// binding decodes its canonical ride.
///
/// # Errors
///
/// Reports the serde error of the ride rejection.
fn lock_binding_from_wire<E: Error>(bytes: &[u8]) -> Result<LockBinding, E> {
    let (path, rest) = Key::try_decode_from(bytes).map_err(|e| E::custom(e.to_string()))?;
    let (container, rest) =
        crate::entry::container_of_frame(rest).map_err(|e| E::custom(e.to_string()))?;
    if !rest.is_empty() {
        return Err(E::custom("trailing octets follow the binding ride"));
    }
    LockBinding::new(path, container).map_err(Error::custom)
}

/// Deserialize instance of [`Entry`]
///
/// A human-readable deserializer gets the named struct of eight fields
/// and requires every field. A binary deserializer gets the canonical
/// wire of the entry, through the trailing-octets reject of the strict
/// decode.
impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            deserializer.deserialize_struct("Entry", ENTRY_FIELDS, EntryVisitor)
        } else {
            deserializer.deserialize_byte_buf(EntryBinaryVisitor)
        }
    }
}

/// the field names of the readable entry
const ENTRY_FIELDS: &[&str] = &[
    "version", "vlad", "prev", "lipmaa", "seqno", "ops", "locks", "proofs",
];

/// the readable collector of the entry struct
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum EntryField {
    Version,
    Vlad,
    Prev,
    Lipmaa,
    Seqno,
    Ops,
    Locks,
    Proofs,
}

/// the map visitor of the readable entry
struct EntryVisitor;

impl<'de> Visitor<'de> for EntryVisitor {
    type Value = Entry;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("struct Entry")
    }

    fn visit_map<V>(self, mut map: V) -> Result<Entry, V::Error>
    where
        V: MapAccess<'de>,
    {
        let mut version: Option<u64> = None;
        let mut vlad: Option<Vlad> = None;
        let mut prev: Option<Cid> = None;
        let mut lipmaa: Option<Cid> = None;
        let mut seqno: Option<u64> = None;
        let mut ops: Option<Vec<Op>> = None;
        let mut locks: Option<Vec<LockBinding>> = None;
        let mut proofs: Option<BTreeMap<String, String>> = None;
        while let Some(key) = map.next_key()? {
            match key {
                EntryField::Version => {
                    version = Some(map.next_value()?);
                }
                EntryField::Vlad => {
                    vlad = Some(map.next_value()?);
                }
                EntryField::Prev => {
                    prev = Some(map.next_value()?);
                }
                EntryField::Lipmaa => {
                    lipmaa = Some(map.next_value()?);
                }
                EntryField::Seqno => {
                    seqno = Some(map.next_value()?);
                }
                EntryField::Ops => {
                    ops = Some(map.next_value()?);
                }
                EntryField::Locks => {
                    locks = Some(map.next_value()?);
                }
                EntryField::Proofs => {
                    proofs = Some(map.next_value()?);
                }
            }
        }
        let version = version.ok_or_else(|| Error::missing_field("version"))?;
        let vlad = vlad.ok_or_else(|| Error::missing_field("vlad"))?;
        let prev = prev.ok_or_else(|| Error::missing_field("prev"))?;
        let lipmaa = lipmaa.ok_or_else(|| Error::missing_field("lipmaa"))?;
        let seqno = seqno.ok_or_else(|| Error::missing_field("seqno"))?;
        let ops = ops.ok_or_else(|| Error::missing_field("ops"))?;
        let locks = locks.ok_or_else(|| Error::missing_field("locks"))?;
        let proofs = proofs.unwrap_or_default();
        entry_from_readable(version, vlad, &prev, &lipmaa, seqno, ops, locks, proofs)
    }
}

/// the byte visitor of the entry wire
struct EntryBinaryVisitor;

impl<'de> Visitor<'de> for EntryBinaryVisitor {
    type Value = Entry;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("entry wire bytes")
    }

    fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Entry, E> {
        let (entry, rest) =
            multi_trait::TryDecodeFrom::try_decode_from(bytes).map_err(Error::custom)?;
        if !rest.is_empty() {
            return Err(E::custom("trailing octets follow the entry wire"));
        }
        Ok(entry)
    }

    fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Entry, E> {
        self.visit_bytes(bytes.as_slice())
    }
}

/// Deserialize instance of [`Log`]
///
/// A human-readable deserializer gets the named struct of five fields
/// and requires every field. One record per entry carries the link of
/// the entry, and the links carry no duplicate. A binary deserializer
/// gets the wire of the log, through the trailing-octets reject of the
/// strict decode.
impl<'de> Deserialize<'de> for Log {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            deserializer.deserialize_struct("Log", LOG_FIELDS, LogVisitor)
        } else {
            deserializer.deserialize_byte_buf(LogBinaryVisitor)
        }
    }
}

/// the field names of the readable log
const LOG_FIELDS: &[&str] = &["version", "vlad", "foot", "head", "entries"];

/// the readable collector of the log struct
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum LogField {
    Version,
    Vlad,
    Foot,
    Head,
    Entries,
}

/// the map visitor of the readable log
struct LogVisitor;

impl<'de> Visitor<'de> for LogVisitor {
    type Value = Log;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("struct Log")
    }

    fn visit_map<V>(self, mut map: V) -> Result<Log, V::Error>
    where
        V: MapAccess<'de>,
    {
        let mut version: Option<u64> = None;
        let mut vlad: Option<Vlad> = None;
        let mut foot: Option<Cid> = None;
        let mut head: Option<Cid> = None;
        let mut records: Vec<(Cid, Entry)> = Vec::new();
        while let Some(key) = map.next_key()? {
            match key {
                LogField::Version => {
                    version = Some(map.next_value()?);
                }
                LogField::Vlad => {
                    vlad = Some(map.next_value()?);
                }
                LogField::Foot => {
                    foot = Some(map.next_value()?);
                }
                LogField::Head => {
                    head = Some(map.next_value()?);
                }
                LogField::Entries => {
                    records = map.next_value()?;
                }
            }
        }
        let version = version.ok_or_else(|| Error::missing_field("version"))?;
        let vlad = vlad.ok_or_else(|| Error::missing_field("vlad"))?;
        let foot = foot.ok_or_else(|| Error::missing_field("foot"))?;
        let head = head.ok_or_else(|| Error::missing_field("head"))?;
        let version = Version::new(version);
        if !version.is_supported() {
            return Err(Error::custom("the log version is not the current version"));
        }
        if vlad.is_null() {
            return Err(Error::custom("the log carries the null vlad"));
        }
        if records.len() > crate::limits::MAX_ENTRIES_PER_LOG {
            return Err(Error::custom(
                "the log carries entries above the cap of the entry count",
            ));
        }
        let mut entries = Entries::new();
        for (link, entry) in records {
            if entries.insert(link, entry).is_some() {
                return Err(Error::custom(
                    "the log carries the same entry link on two records",
                ));
            }
        }
        let mut rebuilt = Log {
            version,
            vlad,
            foot,
            head,
            entries,
            consumed_one_time: Vec::new(),
            verified_chain: None,
        };
        rebuilt
            .rebuild_one_time_record()
            .map_err(|why| Error::custom(why.to_string()))?;
        Ok(rebuilt)
    }
}

/// the byte visitor of the log wire
struct LogBinaryVisitor;

impl<'de> Visitor<'de> for LogBinaryVisitor {
    type Value = Log;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("log wire bytes")
    }

    fn visit_bytes<E: Error>(self, bytes: &[u8]) -> Result<Log, E> {
        let (log, rest) =
            multi_trait::TryDecodeFrom::try_decode_from(bytes).map_err(Error::custom)?;
        if !rest.is_empty() {
            return Err(E::custom("trailing octets follow the log wire"));
        }
        Ok(log)
    }

    fn visit_byte_buf<E: Error>(self, bytes: Vec<u8>) -> Result<Log, E> {
        self.visit_bytes(bytes.as_slice())
    }
}
