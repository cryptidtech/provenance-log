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
/// Every name is one validated proof-name form, the op and binding
/// indexes of every name range over the entry, and every byte string
/// decodes under the cap of the proof size.
///
/// # Errors
///
/// Reports the serde error of every proof rule of the entry wire.
fn proofs_from_readable<E: Error>(
    proofs: ReadableProofs,
    num_ops: usize,
    num_locks: usize,
) -> Result<Vec<(ProofName, Vec<u8>)>, E> {
    let mut named = Vec::with_capacity(proofs.0.len());
    for (name, encoded) in proofs.0 {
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
    vlad: Option<Vlad>,
    vlad_cid: Option<Cid>,
    prev: &Cid,
    lipmaa: &Cid,
    seqno: u64,
    ops: Vec<Op>,
    locks: Vec<LockBinding>,
    proofs: ReadableProofs,
) -> Result<Entry, E> {
    let version = Version::new(version);
    if !version.is_supported() {
        return Err(E::custom("the entry version is not the current version"));
    }
    if proofs.0.len() > MAX_PROOFS_PER_ENTRY {
        return Err(E::custom(EntryError::TooManyProofs(
            proofs.0.len(),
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
    // the slot form: the genesis entry carries the full VLAD and every
    // entry above it carries the CID of the VLAD, so the two readable
    // fields resolve keyed to the sequence number: the field the rule
    // requires not rejects at its own error, and an entry whose fields
    // carry no VLAD identifier rejects closed
    let seqno = SeqNo::new(seqno);
    let vlad = match (seqno == SeqNo::FIRST, vlad, vlad_cid) {
        (true, _, Some(_)) => {
            return Err(E::custom(EntryError::GenesisCarriesVladCid.to_string()));
        }
        (false, Some(_), _) => {
            return Err(E::custom(EntryError::LaterEntryCarriesVlad.to_string()));
        }
        (true, Some(vlad), None) => crate::entry::EntryVlad::Full(vlad),
        (false, None, Some(cid)) => crate::entry::EntryVlad::Cid(cid),
        (_, None, None) => {
            return Err(E::custom("the entry carries no VLAD identifier"));
        }
    };
    let mut entry = Entry::staged(
        version,
        vlad,
        prev.clone(),
        lipmaa.clone(),
        seqno,
        ops,
        locks,
    )
    .map_err(|e| E::custom(e.to_string()))?;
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
///
/// The slot rides two field names: the genesis entry carries the `vlad`
/// field, and every entry above it carries the `vlad_cid` field, so the
/// readable entry carries one of the two as its sequence number names.
const ENTRY_FIELDS: &[&str] = &[
    "version", "vlad", "vlad_cid", "prev", "lipmaa", "seqno", "ops", "locks", "proofs",
];

/// the readable collector of the entry struct
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum EntryField {
    Version,
    Vlad,
    #[serde(rename = "vlad_cid")]
    VladCid,
    Prev,
    Lipmaa,
    Seqno,
    Ops,
    Locks,
    Proofs,
}

/// the readable proofs map, which keeps the pairs of the input
///
/// The plain map decode folds the pairs of the readable object into one
/// map entry per name, whose repeat the object carries silently, and
/// the plain map names no cap over the count of the pairs it decodes.
/// The collector keeps every pair the object carries, whose repeated
/// name rejects, and whose count stops at the cap of the proofs of one
/// entry.
#[derive(Debug, Default)]
struct ReadableProofs(Vec<(String, String)>);

impl<'de> Deserialize<'de> for ReadableProofs {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ProofsVisitor;

        impl<'de> Visitor<'de> for ProofsVisitor {
            type Value = ReadableProofs;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a map of proof names and proofs")
            }

            fn visit_map<V>(self, mut map: V) -> Result<ReadableProofs, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut proofs = Vec::new();
                while let Some(name) = map.next_key::<String>()? {
                    // the names carry one occurrence each: the repeated
                    // name rejects
                    if proofs.iter().any(|(seen, _)| *seen == name) {
                        return Err(Error::custom(EntryError::DuplicateProof));
                    }
                    // the pairs stop at the cap of the proofs of one
                    // entry: the count above the cap rejects
                    if proofs.len() >= MAX_PROOFS_PER_ENTRY {
                        return Err(Error::custom(EntryError::TooManyProofs(
                            proofs.len() + 1,
                            MAX_PROOFS_PER_ENTRY,
                        )));
                    }
                    let proof = map.next_value::<String>()?;
                    proofs.push((name, proof));
                }
                Ok(ReadableProofs(proofs))
            }
        }
        deserializer.deserialize_map(ProofsVisitor)
    }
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
        // the fields carry one occurrence each: the repeated field of
        // the readable entry rejects
        let mut version: Option<u64> = None;
        let mut vlad: Option<Vlad> = None;
        let mut vlad_cid: Option<Cid> = None;
        let mut prev: Option<Cid> = None;
        let mut lipmaa: Option<Cid> = None;
        let mut seqno: Option<u64> = None;
        let mut ops: Option<Vec<Op>> = None;
        let mut locks: Option<Vec<LockBinding>> = None;
        let mut proofs: Option<ReadableProofs> = None;
        while let Some(key) = map.next_key()? {
            match key {
                EntryField::Version => {
                    if version.is_some() {
                        return Err(Error::duplicate_field("version"));
                    }
                    version = Some(map.next_value()?);
                }
                EntryField::Vlad => {
                    if vlad.is_some() {
                        return Err(Error::duplicate_field("vlad"));
                    }
                    vlad = Some(map.next_value()?);
                }
                EntryField::VladCid => {
                    if vlad_cid.is_some() {
                        return Err(Error::duplicate_field("vlad_cid"));
                    }
                    vlad_cid = Some(map.next_value()?);
                }
                EntryField::Prev => {
                    if prev.is_some() {
                        return Err(Error::duplicate_field("prev"));
                    }
                    prev = Some(map.next_value()?);
                }
                EntryField::Lipmaa => {
                    if lipmaa.is_some() {
                        return Err(Error::duplicate_field("lipmaa"));
                    }
                    lipmaa = Some(map.next_value()?);
                }
                EntryField::Seqno => {
                    if seqno.is_some() {
                        return Err(Error::duplicate_field("seqno"));
                    }
                    seqno = Some(map.next_value()?);
                }
                EntryField::Ops => {
                    if ops.is_some() {
                        return Err(Error::duplicate_field("ops"));
                    }
                    ops = Some(map.next_value()?);
                }
                EntryField::Locks => {
                    if locks.is_some() {
                        return Err(Error::duplicate_field("locks"));
                    }
                    locks = Some(map.next_value()?);
                }
                EntryField::Proofs => {
                    if proofs.is_some() {
                        return Err(Error::duplicate_field("proofs"));
                    }
                    proofs = Some(map.next_value()?);
                }
            }
        }
        let version = version.ok_or_else(|| Error::missing_field("version"))?;
        // the slot: the readable entry carries one of the two slot
        // fields, and an entry that carries neither rejects ahead of the
        // build
        if vlad.is_none() && vlad_cid.is_none() {
            return Err(Error::custom("the entry carries no VLAD identifier"));
        }
        let prev = prev.ok_or_else(|| Error::missing_field("prev"))?;
        let lipmaa = lipmaa.ok_or_else(|| Error::missing_field("lipmaa"))?;
        let seqno = seqno.ok_or_else(|| Error::missing_field("seqno"))?;
        let ops = ops.ok_or_else(|| Error::missing_field("ops"))?;
        let locks = locks.ok_or_else(|| Error::missing_field("locks"))?;
        let proofs = proofs.unwrap_or_default();
        entry_from_readable(
            version, vlad, vlad_cid, &prev, &lipmaa, seqno, ops, locks, proofs,
        )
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
        let mut records: Option<Vec<(Cid, Entry)>> = None;
        // the fields carry one occurrence each: the repeated field of
        // the readable log rejects
        while let Some(key) = map.next_key()? {
            match key {
                LogField::Version => {
                    if version.is_some() {
                        return Err(Error::duplicate_field("version"));
                    }
                    version = Some(map.next_value()?);
                }
                LogField::Vlad => {
                    if vlad.is_some() {
                        return Err(Error::duplicate_field("vlad"));
                    }
                    vlad = Some(map.next_value()?);
                }
                LogField::Foot => {
                    if foot.is_some() {
                        return Err(Error::duplicate_field("foot"));
                    }
                    foot = Some(map.next_value()?);
                }
                LogField::Head => {
                    if head.is_some() {
                        return Err(Error::duplicate_field("head"));
                    }
                    head = Some(map.next_value()?);
                }
                LogField::Entries => {
                    if records.is_some() {
                        return Err(Error::duplicate_field("entries"));
                    }
                    records = Some(map.next_value()?);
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
        let records = records.unwrap_or_default();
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

#[cfg(test)]
mod tests {
    use crate::entry::{Entry, EntryVlad};
    use crate::types::{SeqNo, Version};
    use multi_cid::Cid;
    use multi_trait::Null as _;
    use multi_vlad::Vlad;

    /// the test VLAD of the readable forms, one key-carrying VLAD over
    /// the suite the build defaults to
    fn test_vlad() -> Vlad {
        use crate::proof::{Family, Purpose};
        use multi_proof::PublicValue;
        use std::sync::OnceLock;
        static VLAD: OnceLock<Vlad> = OnceLock::new();
        VLAD.get_or_init(|| {
            #[cfg(not(feature = "fips"))]
            let codec = multi_codec::Codec::LamportMerkleBlake3512Priv;
            #[cfg(feature = "fips")]
            let codec = multi_codec::Codec::LamportMerkleSha2512Priv;
            let key = multi_key::Builder::new_from_random_bytes_with_depth(
                codec,
                1,
                &mut rand_010::rng(),
            )
            .expect("the vlad key builder stages")
            .try_build()
            .expect("the vlad key mints");
            let message =
                multi_proof::Builder::<Purpose, Family, crate::engine::PlogEngine>::engine(
                    Purpose::EventAuthorization,
                    Family::Signature,
                )
                .public_values(vec![
                    PublicValue::Bytes(b"one".to_vec()),
                    PublicValue::Bytes(b"two".to_vec()),
                ])
                .verifier(vec![
                    crate::engine::LockInstruction::Push(multi_transcript::ValueIndex::new(0)),
                    crate::engine::LockInstruction::Push(multi_transcript::ValueIndex::new(1)),
                    crate::engine::LockInstruction::CheckEqVerify,
                ])
                .try_build()
                .expect("the test container compiles");
            multi_vlad::Builder::default()
                .with_signing_key(&key)
                .with_message(&crate::wire::vlad_message_bytes(&message))
                .try_build_advance()
                .expect("the vlad signs")
                .0
                .vlad
        })
        .clone()
    }

    /// one staged entry the readable JSON builds from
    fn staged_entry(slot: EntryVlad, seqno: u64) -> Entry {
        Entry::staged(
            Version::CURRENT,
            slot,
            Cid::null(),
            Cid::null(),
            SeqNo::new(seqno),
            Vec::new(),
            Vec::new(),
        )
        .expect("the staged entry stages")
    }

    /// the rule CID of the test VLAD
    fn rule_cid() -> Cid {
        crate::entry::log_vlad_cid(&test_vlad()).expect("the rule CID mints")
    }

    /// the readable genesis entry carrying both VLAD fields rejects
    /// keyed to the sequence number
    ///
    /// The readable slot resolves from the `vlad` and `vlad_cid`
    /// fields: the genesis entry carries the VLAD alone, so the extra
    /// CID field rejects at the keyed slot rule.
    #[test]
    fn test_the_readable_genesis_entry_rejects_both_vlad_fields() {
        let genesis = staged_entry(EntryVlad::Full(test_vlad()), 0);
        let mut readable = serde_json::to_value(&genesis).expect("the entry serializes");
        readable
            .as_object_mut()
            .expect("the readable entry is a map")
            .insert(
                String::from("vlad_cid"),
                serde_json::to_value(rule_cid()).expect("the CID serializes"),
            );
        let error = serde_json::from_value::<Entry>(readable)
            .expect_err("the both-fields genesis entry rejects");
        assert!(
            error
                .to_string()
                .contains("the genesis entry carries the VLAD CID"),
            "the both-fields genesis entry rejects keyed: {error}",
        );
    }

    /// the readable later entry carrying both VLAD fields rejects keyed
    /// to the sequence number
    #[test]
    fn test_the_readable_later_entry_rejects_both_vlad_fields() {
        let later = staged_entry(EntryVlad::Cid(rule_cid()), 1);
        let mut readable = serde_json::to_value(&later).expect("the entry serializes");
        readable
            .as_object_mut()
            .expect("the readable entry is a map")
            .insert(
                String::from("vlad"),
                serde_json::to_value(test_vlad()).expect("the VLAD serializes"),
            );
        let error = serde_json::from_value::<Entry>(readable)
            .expect_err("the both-fields later entry rejects");
        assert!(
            error
                .to_string()
                .contains("carries a full VLAD in its VLAD slot"),
            "the both-fields later entry rejects keyed: {error}",
        );
    }

    /// the readable entry carrying the CID alone rejects at the genesis
    /// sequence number
    #[test]
    fn test_the_readable_genesis_entry_rejects_the_cid_only_slot() {
        let later = staged_entry(EntryVlad::Cid(rule_cid()), 1);
        let mut readable = serde_json::to_value(&later).expect("the entry serializes");
        readable
            .as_object_mut()
            .expect("the readable entry is a map")
            .insert(String::from("seqno"), serde_json::Value::from(0u64));
        let error =
            serde_json::from_value::<Entry>(readable).expect_err("the cid-only genesis rejects");
        assert!(
            error
                .to_string()
                .contains("the genesis entry carries the VLAD CID"),
            "the cid-only genesis entry rejects keyed: {error}",
        );
    }

    /// the readable genesis entry whose `vlad` field carries the null
    /// VLAD rejects
    ///
    /// The null VLAD names no identity: the readable form rejects it
    /// through the multi-vlad structural rules the field decode runs.
    #[test]
    fn test_the_readable_genesis_entry_rejects_the_null_vlad() {
        let genesis = staged_entry(EntryVlad::Full(Vlad::null()), 0);
        let readable = serde_json::to_value(&genesis).expect("the entry serializes");
        if let Ok(entry) = serde_json::from_value::<Entry>(readable) {
            panic!("the null-VLAD readable genesis entry must reject: {entry:?}");
        }
    }
}
