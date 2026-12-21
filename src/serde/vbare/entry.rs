// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire form of [`Entry`]
//!
//! Present only with the `vbare` feature. One sealed entry is the
//! schema version as a little-endian `u16` of two bytes, and then the
//! BARE body of the `entry` schema: the `body` field, which holds the
//! sealed bytes of the body schema, and the proofs map, whose byte
//! values ride the entry verbatim. Every nested type of the body rides
//! its own sealed bytes: the VLAD, the two links, the value of every
//! update op, and the lock container of every binding.

use ::vbare::{DecodeError, Encode};
use multi_hash::Multihash;
use multi_util::serde::vbare::VbareValue as _;
use multi_util::serde::vbare::WireError;
use multi_vlad::Vlad;

use crate::entry::Entry;
use crate::key::Key;
use crate::limits::{MAX_LOCKS_PER_ENTRY, MAX_OPS_PER_ENTRY, MAX_PROOF_SIZE};
use crate::lock::{LockBinding, ProofName};
use crate::op::Op;
use crate::proof::Multiproof;
use crate::types::{SeqNo, Version};
use crate::value::Value;

use super::{EntryBodyVersioned, EntryVersioned, SCHEMA_VERSION, Versioned as _, entry_v1};

/// the body of the wire entry of one core entry
fn wire_body(entry: &Entry) -> entry_v1::EntryBody {
    entry_v1::EntryBody {
        version: entry.version.as_u64(),
        vlad: multi_util::serde::vbare::VbareValue::seal(&entry.vlad).into(),
        prev: wire_link(&entry.prev, entry.form),
        lipmaa: wire_link(&entry.lipmaa, entry.form),
        seqno: entry.seqno.as_u64(),
        ops: entry.ops.iter().map(wire_op).collect(),
        locks: entry.locks.iter().map(wire_lock).collect(),
    }
}

/// the sealed bytes of the body schema message of one core entry
///
/// The body bytes are the bytes the possession challenges hash and the
/// `/ctx/entry/body` value carries.
pub fn body_seal(entry: &Entry) -> Vec<u8> {
    let body = wire_body(entry);
    let mut sealed = Vec::with_capacity(EntryBodyVersioned::sealed_len(&body));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    body.encode(&mut sealed);
    sealed
}

/// the framed bytes of one stored link, as the sealed bytes of its
/// multihash
///
/// The entry stores its links in the frames of its own form. The
/// multiformats frame carries exactly one multihash, whose conversion
/// is the header and the BARE body of the same multihash; the sealed
/// form stores the sealed bytes of the multihash, which the wire
/// carries as they stand.
fn wire_link(bytes: &[u8], form: crate::wire::WireForm) -> ::vbare::Bytes {
    match form {
        #[cfg(feature = "multiformats")]
        crate::wire::WireForm::Multiformats => {
            let (multihash, _rest) =
                <Multihash as multi_trait::TryDecodeFrom>::try_decode_from(bytes)
                    .expect("the stored link of the entry is one multihash form");
            multi_util::serde::vbare::VbareValue::seal(&multihash).into()
        }
        crate::wire::WireForm::Vbare => ::vbare::Bytes::from(bytes.to_vec()),
    }
}

/// the wire op of one core op
fn wire_op(op: &Op) -> entry_v1::Op {
    match op {
        Op::Update(path, value) => entry_v1::Op::OpUpdate(entry_v1::OpUpdate {
            path: ::vbare::Str::from(path.as_str().to_string()),
            value: multi_util::serde::vbare::VbareValue::seal(value).into(),
        }),
        Op::Delete(path) => entry_v1::Op::OpDelete(entry_v1::OpDelete {
            path: ::vbare::Str::from(path.as_str().to_string()),
        }),
    }
}

/// the wire lock binding of one core binding
///
/// The seal of the container cannot fail for the container of an entry:
/// the strict container decode and the engine runs of the crate reject
/// every instruction outside the instruction schema, so the schema seal
/// carries no rejection for it.
fn wire_lock(binding: &LockBinding) -> entry_v1::LockBinding {
    entry_v1::LockBinding {
        path: ::vbare::Str::from(binding.path().as_str().to_string()),
        lock: binding
            .lock()
            .seal()
            .expect("the lock container of the entry encodes the instruction schema")
            .into(),
    }
}

/// the core op of one wire op
///
/// # Errors
///
/// Reports the path form, and the sealed value form of the update op.
fn core_op(op: &entry_v1::Op) -> Result<Op, WireError> {
    match op {
        entry_v1::Op::OpUpdate(op) => {
            let path = Key::try_from(op.path.as_str()).map_err(rejected)?;
            let value = Value::open(&op.value)?;
            Ok(Op::Update(path, value))
        }
        entry_v1::Op::OpDelete(op) => {
            let path = Key::try_from(op.path.as_str()).map_err(rejected)?;
            Ok(Op::Delete(path))
        }
    }
}

/// the sealed VBARE bytes of one entry
///
/// The proofs map rides the entry verbatim, so the seal of one build
/// carries the proof bytes the provider emitted in the build's form.
pub fn seal(entry: &Entry) -> Vec<u8> {
    let wire = entry_v1::Entry {
        body: body_seal(entry).into(),
        proofs: entry
            .proofs()
            .map(|(name, proof_bytes)| {
                (
                    ::vbare::Str::from(name.as_str().to_string()),
                    ::vbare::Bytes::from(proof_bytes.to_vec()),
                )
            })
            .collect(),
    };
    let mut sealed = Vec::with_capacity(EntryVersioned::sealed_len(&wire));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    wire.encode(&mut sealed);
    sealed
}

/// the sealed VBARE message of one core entry, with one named proof
/// dropped from the proofs map
///
/// The `/entry` value of the reserve names is this wire with the
/// [`ProofName::entry()`] name dropped, in the form of the entry.
pub fn seal_without_proof(entry: &Entry, exclude: Option<&ProofName>) -> Vec<u8> {
    let wire = entry_v1::Entry {
        body: body_seal(entry).into(),
        proofs: entry
            .proofs()
            .filter(|(name, _)| Some(*name) != exclude)
            .map(|(name, proof_bytes)| {
                (
                    ::vbare::Str::from(name.as_str().to_string()),
                    ::vbare::Bytes::from(proof_bytes.to_vec()),
                )
            })
            .collect(),
    };
    let mut sealed = Vec::with_capacity(EntryVersioned::sealed_len(&wire));
    sealed.extend_from_slice(&SCHEMA_VERSION.to_le_bytes());
    wire.encode(&mut sealed);
    sealed
}

/// the core entry of one sealed VBARE message, which carries exactly
/// the message
///
/// # Errors
///
/// Reports the sealed form of one nested type, the version, and the
/// entry rules the wire holds: the link forms, the caps, the binding
/// order, the proof names, and the proof indexes.
pub fn open(bytes: &[u8]) -> Result<Entry, WireError> {
    let wire = EntryVersioned::decode(::vbare::Bytes::copy_from_slice(bytes))?;
    let body = EntryBodyVersioned::decode(wire.body.clone())?;
    let version = Version::new(body.version);
    if !version.is_supported() {
        return Err(rejected(format!(
            "the entry version {} is not the current version",
            body.version
        )));
    }
    let vlad = Vlad::open(&body.vlad)?;
    let prev = {
        let multihash = Multihash::open(&body.prev)?;
        crate::entry::check_link(&multihash).map_err(rejected)?;
        body.prev.to_vec()
    };
    let lipmaa = {
        let multihash = Multihash::open(&body.lipmaa)?;
        crate::entry::check_link(&multihash).map_err(rejected)?;
        body.lipmaa.to_vec()
    };
    let seqno = SeqNo::new(body.seqno);
    if body.ops.len() > MAX_OPS_PER_ENTRY {
        return Err(rejected(format!(
            "the entry carries {} ops against the cap of {MAX_OPS_PER_ENTRY}",
            body.ops.len()
        )));
    }
    let mut ops = Vec::with_capacity(body.ops.len());
    for op in &body.ops {
        ops.push(core_op(op)?);
    }
    if body.locks.len() > MAX_LOCKS_PER_ENTRY {
        return Err(rejected(format!(
            "the entry carries {} bindings against the cap of {MAX_LOCKS_PER_ENTRY}",
            body.locks.len()
        )));
    }
    let mut locks: Vec<LockBinding> = Vec::with_capacity(body.locks.len());
    for lock in &body.locks {
        let path = Key::try_from(lock.path.as_str()).map_err(rejected)?;
        // the canonical binding list encodes in ascending path order
        // with one binding per path, so a descent, a repeat, and a
        // duplicate path all reject
        if let Some(previous) = locks.last()
            && &path <= previous.path()
        {
            return Err(rejected(format!(
                "the binding list carries the path {} out of the ascending order",
                path.as_str()
            )));
        }
        let container = Multiproof::open(&lock.lock).map_err(rejected)?;
        let binding = LockBinding::new(path, container).map_err(rejected)?;
        locks.push(binding);
    }
    let mut proofs = std::collections::BTreeMap::new();
    for (name, proof_bytes) in &wire.proofs {
        let name = ProofName::parse(name.as_str()).map_err(rejected)?;
        // the op index and the added binding index name the entry, so
        // an index outside the entry rejects
        if let Some(index) = name.op_index()
            && index >= ops.len()
        {
            return Err(rejected(format!(
                "the proof name {} names an op outside the entry",
                name.as_str()
            )));
        }
        if let Some(index) = name.bind_index()
            && index >= locks.len()
        {
            return Err(rejected(format!(
                "the proof name {} names a binding outside the entry",
                name.as_str()
            )));
        }
        if proof_bytes.len() > MAX_PROOF_SIZE {
            return Err(rejected(format!(
                "the proof {} carries {} bytes against the cap of {MAX_PROOF_SIZE}",
                name.as_str(),
                proof_bytes.len()
            )));
        }
        proofs.insert(name, proof_bytes.to_vec());
    }
    let mut entry = Entry::staged(
        crate::wire::WireForm::Vbare,
        version,
        vlad,
        prev,
        lipmaa,
        seqno,
        ops,
        locks,
    );
    for (name, proof_bytes) in proofs {
        entry.insert_proof(name, proof_bytes);
    }
    entry.seal().map_err(rejected)
}

/// the rejection of one body rule of the sealed form
fn rejected(detail: impl std::fmt::Display) -> WireError {
    WireError::Decode(DecodeError::conversion(anyhow::anyhow!("{detail}")))
}
