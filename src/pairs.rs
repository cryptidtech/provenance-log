// SPDX-License-Identifier: Apache-2.0

//! The name-value store of the log namespace
//!
//! The [`Kvp`] carries the names and values of one log: one
//! name-value map ([`BTreeMap`](std::collections::BTreeMap)) of the [`Key`] paths onto
//! their [`Value`] payloads. The ops of one entry ([`Op::Update`],
//! [`Op::Delete`]) apply in order, and each applied op records one undo
//! record on the undo stack of the store, so an entry rewinds to its
//! exact prior state.
//!
//! The apply rules of one entry op are:
//!
//! 1. An op on a reserved name of the entry mapping rejects. The
//!    reserved names are `/version`, `/vlad`, `/prev`, `/lipmaa`,
//!    `/seqno`, `/ops`, `/locks`, and `/proofs` with their subtrees, and
//!    the standing root `/` itself.
//! 2. An op that puts a value under the `/ctx` prefix rejects. The
//!    deletes under `/ctx` follow the ordinary delete rules, and they
//!    find no value there.
//! 3. A folder of the namespace is a prefix of the stored names, so an
//!    op on a folder path (with the trailing separator) rejects: a
//!    folder carries no value and no op.
//! 4. An update puts the value it carries at the name path, on a missing
//!    path and on an existing path alike.
//! 5. A delete removes the value at the name path, and a delete on a
//!    missing path rejects.
//!
//! The one op paths are canonical: the store holds leaf paths alone, and
//! a path with a trailing separator names a folder. The
//! [`OneTimePairs`] record carries the one-time state positions the log
//! verification consumed, which the site persists across admissions.

use crate::Value;
use crate::entry::Entry;
use crate::error::{KvpError, ProposalError};
use crate::key::Key;
use crate::op::Op;
use multi_trait::{EncodeInto as _, EncodeIntoBuffer as _, TryDecodeFrom as _};
use multi_util::{Varbytes, Varuint};
use std::collections::{BTreeMap, BTreeSet};

/// The one-time state positions one verification run consumed, keyed by
/// the key material of the declared key that consumed them
///
/// The pair surface of the reported `(count, entry, kvp)` items: the
/// winning pairing run of an entry reports the one-time state positions
/// its verified family step consumed, one ascending position set per
/// declared key material. The winner rules of multi-proof order competing
/// entries with this data — the entry whose declared key consumed the
/// later one-time state position wins — and the per-key record also serves
/// the site's reuse rejection: a position a declared key already carries
/// is a reuse.
///
/// The record also carries the contested positions the fork rules
/// recorded: one sequence number per contested position, with the
/// `(key, position)` pairs two or more entries of the contest consumed
/// alike. The contested positions are provenance the restore only adds
/// and never removes.
///
/// The record parses the canonical byte form the stateful-key guard
/// serializes: the varuint count of the keys, then per key in ascending
/// key-byte order the varbytes key, the varuint count of the consumed
/// positions, and the positions as ascending varuints. A record that
/// carries contested positions exports the same pairs form framed by the
/// null tag byte: the tag, the varuint length of the pairs blob, the
/// pairs blob, and the contested blob of the form the varuint count of
/// positions, then per position in ascending sequence-number order the
/// varuint seqno, the varuint count of the pairs, and per pair the
/// varbytes key and the varuint position. A record with no contested
/// position exports the plain guard form alone, so the guard's own
/// readers keep their byte form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OneTimePairs {
    /// the consumed positions, one ascending set per key material
    pairs: BTreeMap<Vec<u8>, BTreeSet<u64>>,
    /// the contested positions the fork rules recorded, one shared-pair
    /// set per sequence number
    contested: BTreeMap<u64, BTreeSet<(Vec<u8>, u64)>>,
}

impl OneTimePairs {
    /// an empty record
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// parse the canonical guard-export byte form into the record
    ///
    /// # Errors
    ///
    /// Reports [`ProposalError::ConsumedState`] when the bytes do not
    /// parse in the canonical form: the key count does not decode, a key
    /// or position segment is truncated, a key material or a position
    /// repeats, or the blob carries trailing bytes.
    pub fn parse(export: &[u8]) -> Result<Self, ProposalError> {
        // the framed form of a record with contested positions: the tag
        // byte is the null varuint, which no plain guard export with more
        // bytes can carry, for a zero key count leaves no trailing bytes
        if export.len() > 1 && export[0] == 0 {
            return Self::parse_framed(export);
        }
        let mut pairs = BTreeMap::new();
        for (key, positions) in guard_pairs(export)? {
            if pairs.contains_key(&key) {
                return Err(malformed_record());
            }
            let mut consumed = BTreeSet::new();
            for position in positions {
                if !consumed.insert(position) {
                    return Err(malformed_record());
                }
            }
            pairs.insert(key, consumed);
        }
        Ok(Self {
            pairs,
            contested: BTreeMap::new(),
        })
    }

    /// parse the tagged byte form of a record with contested positions
    ///
    /// The tag is the null byte, the varuint byte length of the pairs
    /// blob, the pairs blob itself in the plain guard form, and the
    /// contested blob. No byte may sit after the contested blob.
    ///
    /// # Errors
    ///
    /// Reports [`ProposalError::ConsumedState`] when the framing does not
    /// decode, the pairs blob does not parse in the plain guard form, a
    /// contested entry repeats, or the blob carries trailing bytes.
    fn parse_framed(export: &[u8]) -> Result<Self, ProposalError> {
        let rest = export.get(1..).ok_or_else(malformed_record)?;
        let (pairs_len, mut rest) =
            Varuint::<u64>::try_decode_from(rest).map_err(|_| malformed_record())?;
        let pairs_len = usize::try_from(pairs_len.to_inner()).map_err(|_| malformed_record())?;
        let pairs_blob = rest.get(..pairs_len).ok_or_else(malformed_record)?;
        rest = rest.get(pairs_len..).ok_or_else(malformed_record)?;
        let mut pairs = BTreeMap::new();
        for (key, positions) in guard_pairs(pairs_blob)? {
            if pairs.contains_key(&key) {
                return Err(malformed_record());
            }
            let mut consumed = BTreeSet::new();
            for position in positions {
                if !consumed.insert(position) {
                    return Err(malformed_record());
                }
            }
            pairs.insert(key, consumed);
        }
        let (contested_count, mut rest) =
            Varuint::<u64>::try_decode_from(rest).map_err(|_| malformed_record())?;
        let mut contested = BTreeMap::new();
        for _ in 0..*contested_count {
            let (seqno, tail) =
                Varuint::<u64>::try_decode_from(rest).map_err(|_| malformed_record())?;
            rest = tail;
            let seqno = seqno.to_inner();
            if contested.contains_key(&seqno) {
                return Err(malformed_record());
            }
            let (pair_count, tail) =
                Varuint::<u64>::try_decode_from(rest).map_err(|_| malformed_record())?;
            rest = tail;
            let mut shared = BTreeSet::new();
            for _ in 0..*pair_count {
                let (key, tail) =
                    Varbytes::try_decode_from(rest).map_err(|_| malformed_record())?;
                rest = tail;
                let (position, tail) =
                    Varuint::<u64>::try_decode_from(rest).map_err(|_| malformed_record())?;
                rest = tail;
                if !shared.insert((key.to_inner(), position.to_inner())) {
                    return Err(malformed_record());
                }
            }
            contested.insert(seqno, shared);
        }
        if !rest.is_empty() {
            return Err(malformed_record());
        }
        Ok(Self { pairs, contested })
    }

    /// whether no key material carries a consumed position
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// an iterator over the key materials and their ascending consumed
    /// positions, in ascending key-byte order
    pub fn pairs(&self) -> impl Iterator<Item = (&[u8], &BTreeSet<u64>)> {
        self.pairs
            .iter()
            .map(|(key, positions)| (key.as_slice(), positions))
    }

    /// the ascending consumed positions of one declared key material
    #[must_use]
    pub fn positions(&self, key: &[u8]) -> Option<&BTreeSet<u64>> {
        self.pairs.get(key)
    }

    /// the later consumed position of one declared key material
    ///
    /// The one-time-state rung of the winner rules compares candidates
    /// with this position: the declared key that consumed the later
    /// position of its one-time state outranks the other competitor.
    #[must_use]
    pub fn latest(&self, key: &[u8]) -> Option<u64> {
        self.pairs
            .get(key)
            .and_then(|positions| positions.iter().next_back().copied())
    }

    /// record one consumed position of a key material
    pub fn insert(&mut self, key: &[u8], position: u64) {
        self.pairs.entry(key.to_vec()).or_default().insert(position);
    }

    /// an iterator over the consumed records, one ascending position
    /// set per key material, in ascending key order
    pub fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &BTreeSet<u64>)> {
        self.pairs.iter()
    }

    /// the pairs two records hold alike, one pair per shared key
    /// position
    ///
    /// A `(key, position)` pair both records carry is the leaf two
    /// entries of one position consumed alike, and the pairs the
    /// contests of the log name. The list ascends by key and position.
    #[must_use]
    pub fn shared_with(&self, other: &Self) -> Vec<(Vec<u8>, u64)> {
        let mut shared = Vec::new();
        for (key, positions) in &self.pairs {
            if let Some(theirs) = other.pairs.get(key) {
                for position in positions.intersection(theirs) {
                    shared.push((key.clone(), *position));
                }
            }
        }
        shared
    }

    /// the canonical byte form of the record
    ///
    /// The export is the form [`OneTimePairs::parse`] reads back. A
    /// record with no contested positions exports the plain guard form
    /// alone: the varuint count of the keys, then per key in ascending
    /// key-byte order the varbytes key, the varuint count of the consumed
    /// positions, and the positions as ascending varuints. A record with
    /// contested positions exports the null tag, the varuint length of
    /// that pairs blob, the pairs blob, and the contested blob.
    ///
    /// # Errors
    ///
    /// Reports the [`crate::Error::Multiutil`] rejection when a key
    /// material sits outside the varbytes cap the record carries.
    pub fn export(&self) -> Result<Vec<u8>, crate::Error> {
        let mut out = Vec::new();
        self.pairs.len().encode_into_buffer(&mut out);
        for (key, positions) in &self.pairs {
            out.extend(Varbytes::try_new(key.clone())?.encode_into());
            positions.len().encode_into_buffer(&mut out);
            for position in positions {
                position.encode_into_buffer(&mut out);
            }
        }
        if self.contested.is_empty() {
            return Ok(out);
        }
        // the tagged form: the null tag, the varuint byte length of the
        // pairs blob, the pairs blob, and the contested blob
        let mut framed = Vec::new();
        framed.push(0);
        u64::try_from(out.len())
            .map_err(|_| malformed_record())?
            .encode_into_buffer(&mut framed);
        framed.extend(&out);
        self.contested.len().encode_into_buffer(&mut framed);
        for (seqno, shared) in &self.contested {
            seqno.encode_into_buffer(&mut framed);
            shared.len().encode_into_buffer(&mut framed);
            for (key, position) in shared {
                framed.extend(Varbytes::try_new(key.clone())?.encode_into());
                position.encode_into_buffer(&mut framed);
            }
        }
        Ok(framed)
    }

    /// record one contested position and the pairs the contest shared
    ///
    /// Contested state only grows: the position joins the record, and
    /// every pair the contest shared joins position's shared set.
    pub fn insert_contested(&mut self, seqno: u64, pairs: Vec<(Vec<u8>, u64)>) {
        let shared = self.contested.entry(seqno).or_default();
        for (key, position) in pairs {
            shared.insert((key, position));
        }
    }

    /// an iterator over the contested positions the record carries, in
    /// ascending sequence-number order, one shared-pair set per position
    pub fn contested(&self) -> impl Iterator<Item = (u64, &BTreeSet<(Vec<u8>, u64)>)> {
        self.contested
            .iter()
            .map(|(seqno, shared)| (*seqno, shared))
    }

    /// merge another record into this one
    ///
    /// Consumed state only grows: every key material and position the
    /// other record carries joins this record's sets, and every
    /// contested position and pair the other record carries joins this
    /// record's contested sets.
    pub fn merge(&mut self, other: &Self) {
        for (key, positions) in other.pairs.iter() {
            for position in positions {
                self.insert(key, *position);
            }
        }
        for (seqno, shared) in other.contested.iter() {
            self.insert_contested(
                *seqno,
                shared
                    .iter()
                    .map(|(key, position)| (key.clone(), *position))
                    .collect(),
            );
        }
    }

    /// the un-recording of one contested position
    ///
    /// The contested sets of the record lose the sequence number: the
    /// resubmission the freeze lets through replaced the position,
    /// whose contest the commit resolves, and the record keeps its
    /// consumed pairs.
    pub fn un_contest(&mut self, seqno: u64) {
        self.contested.remove(&seqno);
    }

    /// the exclusion of one record's pairs from this record
    ///
    /// Consumed state loses every key position the other record carries:
    /// a pair the other record consumes leaves this record's sets, whose
    /// emptied sets leave the record. The contested sets stay, for a
    /// contested pair rides its recorded position and no pair exclusion
    /// un-records it.
    pub fn exclude(&mut self, other: &Self) {
        for (key, positions) in other.pairs.iter() {
            if let Some(consumed) = self.pairs.get_mut(key) {
                for position in positions {
                    consumed.remove(position);
                }
                if consumed.is_empty() {
                    self.pairs.remove(key);
                }
            }
        }
    }
}

impl TryFrom<&[u8]> for OneTimePairs {
    type Error = ProposalError;

    fn try_from(export: &[u8]) -> Result<Self, ProposalError> {
        Self::parse(export)
    }
}

/// the malformed one-time-state record error the export parser reports
fn malformed_record() -> ProposalError {
    ProposalError::ConsumedState {
        msg: "the one-time-state record is malformed".to_string(),
    }
}

/// the key material and consumed position pairs of a guard export
type GuardPairs = Vec<(Vec<u8>, Vec<u64>)>;

/// the key material and consumed positions of a canonical guard export
///
/// The export is the canonical byte form the stateful-key guard serializes:
/// the varuint count of keys, then per key in ascending key-byte order the
/// varbytes key, the varuint count of the consumed positions, and the
/// positions as ascending varuints. A blob that does not parse in that form
/// is malformed.
pub(crate) fn guard_pairs(export: &[u8]) -> Result<GuardPairs, ProposalError> {
    let (count, mut rest) =
        Varuint::<u64>::try_decode_from(export).map_err(|_| malformed_record())?;
    let mut pairs = Vec::new();
    for _ in 0..*count {
        let (key, tail) = Varbytes::try_decode_from(rest).map_err(|_| malformed_record())?;
        rest = tail;
        let (position_count, tail) =
            Varuint::<u64>::try_decode_from(rest).map_err(|_| malformed_record())?;
        rest = tail;
        let mut positions = Vec::new();
        for _ in 0..*position_count {
            let (position, tail) =
                Varuint::<u64>::try_decode_from(rest).map_err(|_| malformed_record())?;
            rest = tail;
            positions.push(position.to_inner());
        }
        pairs.push((key.as_bytes().to_vec(), positions));
    }
    if !rest.is_empty() {
        return Err(malformed_record());
    }
    Ok(pairs)
}

/// the reserved names of the entry mapping, and their subtrees
pub(crate) const RESERVED_PATHS: [&str; 8] = [
    "/version", "/vlad", "/prev", "/lipmaa", "/seqno", "/ops", "/locks", "/proofs",
];

/// the context prefix of the run state of an entry
pub(crate) const CTX_PREFIX: &str = "/ctx";

/// the undo record of one applied op
///
/// An op carries the prior value of its name path, and nothing when the
/// key was absent before the op. The rewind of a batch replays the
/// records in the reverse op order, so it restores the exact prior
/// state.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Undo {
    /// the op put or removed the value at the key
    Set(Key, Option<Value>),
}

/// the name-value store of one log
///
/// The store keeps one value per name path, and it starts empty. The ops
/// of one entry apply in order, each applied op records its undo, and
/// the rewind of one entry reverts the whole batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kvp {
    /// the names and values, keyed on the canonical path
    pairs: BTreeMap<Key, Value>,
    /// the undo batch of every applied entry, one batch per apply, and
    /// one record per applied op inside a batch
    undo: Vec<Vec<Undo>>,
}

impl Kvp {
    /// the fresh store with no names and no entries
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// the value at one name path, and nothing on a missing path
    #[must_use]
    pub fn get_value(&self, path: &Key) -> Option<&Value> {
        self.pairs.get(path)
    }

    /// whether the store carries no name at all
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// an iterator over the stored names and their values, in ascending
    /// path order
    pub fn iter(&self) -> impl Iterator<Item = (&Key, &Value)> {
        self.pairs.iter()
    }

    /// apply one op outside an entry, and record its one-op undo batch
    ///
    /// A failed op changes nothing and records nothing.
    ///
    /// # Errors
    ///
    /// Reports the [`KvpError`] of the apply rules for the op.
    pub fn apply_op(&mut self, op: &Op) -> Result<(), KvpError> {
        let undo = self.apply_one(op)?;
        self.undo.push(vec![undo]);
        Ok(())
    }

    /// apply the ops of one entry in order
    ///
    /// Every op that applied records its undo, and the batch pushes even
    /// when the first failed op aborts the entry, so the rewind reaches
    /// the partial state. An entry with no ops records the empty batch.
    ///
    /// # Errors
    ///
    /// Reports the [`KvpError`] of the first failed op. The state keeps
    /// the ops of the entry that applied before the failure.
    pub fn apply_entry_ops(&mut self, entry: &Entry) -> Result<(), KvpError> {
        let mut batch = Vec::new();
        for op in entry.ops() {
            match self.apply_one(op) {
                Ok(undo) => batch.push(undo),
                Err(why) => {
                    self.undo.push(batch);
                    return Err(why);
                }
            }
        }
        self.undo.push(batch);
        Ok(())
    }

    /// apply the ops of one entry, and record no undo batch
    ///
    /// The quiet form serves the replay pass, whose state no caller
    /// rewinds: the batch the entry's ops would record rides no stack,
    /// so a store whose entries the replay applies in order carries no
    /// history, and the copies the pass makes of its state carry no
    /// history either. The applied ops of a rejected entry restore the
    /// pairs they replaced in the reverse order, so the store a
    /// rejection leaves holds the pairs the entry touched before.
    ///
    /// # Errors
    ///
    /// Reports [`KvpError`] when one op rejects, with the pairs the
    /// entry's earlier ops applied restored.
    pub fn apply_entry_ops_quiet(&mut self, entry: &Entry) -> Result<(), KvpError> {
        let mut applied = Vec::new();
        for op in entry.ops() {
            match self.apply_one(op) {
                Ok(undo) => applied.push(undo),
                Err(why) => {
                    for record in applied.into_iter().rev() {
                        let Undo::Set(key, prior) = record;
                        match prior {
                            Some(value) => {
                                self.pairs.insert(key, value);
                            }
                            None => {
                                self.pairs.remove(&key);
                            }
                        }
                    }
                    return Err(why);
                }
            }
        }
        Ok(())
    }

    /// rewind the last applied batch to its prior state
    ///
    /// # Errors
    ///
    /// Reports [`KvpError`] when the rewind rejects, which the apply
    /// rules keep out of the store.
    pub fn undo_entry(&mut self) -> Result<Option<()>, KvpError> {
        match self.undo.pop() {
            Some(batch) => {
                for record in batch.into_iter().rev() {
                    let Undo::Set(key, prior) = record;
                    match prior {
                        Some(value) => {
                            self.pairs.insert(key, value);
                        }
                        None => {
                            self.pairs.remove(&key);
                        }
                    }
                }
                Ok(Some(()))
            }
            // an empty undo stack carries no batch: the count of nothing
            // to rewind is not a store error
            None => Ok(None),
        }
    }

    /// the count of the undo batches on the stack
    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.undo.len()
    }

    /// apply one op, and answer the undo record of what it replaced
    ///
    /// The rules read the canonical path of the op: the put rules and
    /// the delete rules run on one branch each.
    fn apply_one(&mut self, op: &Op) -> Result<Undo, KvpError> {
        match op {
            Op::Update(path, value) => self.apply_put(path, value),
            Op::Delete(path) => self.apply_delete(path),
        }
    }

    /// run the put rules for one canonical path
    ///
    /// The folder path reads first, so the standing root rejects its put
    /// as a folder op, and the reserved names reject the leaf puts.
    fn apply_put(&mut self, path: &Key, value: &Value) -> Result<Undo, KvpError> {
        let name = path.as_str();
        if path.is_branch() {
            return Err(KvpError::FolderOp {
                path: name.to_string(),
            });
        }
        if reserved_node_op(name) {
            return Err(KvpError::ReservedNodeOp {
                path: name.to_string(),
            });
        }
        if under_ctx_path(name) {
            return Err(KvpError::UnderCtx {
                path: name.to_string(),
            });
        }
        let prior = self.pairs.insert(path.clone(), value.clone());
        Ok(Undo::Set(path.clone(), prior))
    }

    /// run the delete rules for one canonical path
    ///
    /// A delete removes the value at a stored name, and a delete on a
    /// missing path rejects. The standing root and the reserved names
    /// reject the same way on a delete.
    fn apply_delete(&mut self, path: &Key) -> Result<Undo, KvpError> {
        let name = path.as_str();
        if reserved_node_op(name) {
            return Err(KvpError::ReservedNodeOp {
                path: name.to_string(),
            });
        }
        if path.is_branch() {
            return Err(KvpError::FolderOp {
                path: name.to_string(),
            });
        }
        match self.pairs.remove(path) {
            Some(prior) => Ok(Undo::Set(path.clone(), Some(prior))),
            None => Err(KvpError::MissingPath {
                path: name.to_string(),
            }),
        }
    }
}

/// whether one canonical path names a reserved node of the entry mapping
///
/// The op touches a reserved node when the path is the standing root,
/// when the path matches a reserved name, and when the path names a node
/// under one reserved name.
fn reserved_node_op(canonical: &str) -> bool {
    canonical == "/"
        || RESERVED_PATHS.iter().any(|reserved| {
            canonical == *reserved
                || (canonical.len() > reserved.len()
                    && canonical.starts_with(*reserved)
                    && canonical.as_bytes()[reserved.len()] == b'/')
        })
}

/// whether one canonical path sits under the context prefix
fn under_ctx_path(canonical: &str) -> bool {
    canonical == CTX_PREFIX
        || (canonical.len() > CTX_PREFIX.len()
            && canonical.starts_with(CTX_PREFIX)
            && canonical.as_bytes()[CTX_PREFIX.len()] == b'/')
}

#[cfg(test)]
mod tests {
    use super::{Kvp, OneTimePairs, RESERVED_PATHS, guard_pairs, reserved_node_op, under_ctx_path};
    use crate::entry::EntryVlad;
    use crate::error::KvpError;
    use crate::key::Key;
    use crate::op::Op;
    use crate::types::{SeqNo, Version};
    use crate::{Entry, Value};
    use multi_cid::Cid;
    use multi_trait::Null as _;
    use multi_util::{Varbytes, Varuint};
    use multi_vlad::Vlad;
    use std::collections::BTreeMap;

    /// the key of one name path
    fn key(path: &str) -> Key {
        Key::try_from(path.to_string()).unwrap()
    }

    /// the put op of one name path
    fn put(path: &str, value: Value) -> Op {
        Op::Update(key(path), value)
    }

    /// the delete op of one name path
    fn delete(path: &str) -> Op {
        Op::Delete(key(path))
    }

    /// the string value of one test name
    fn value_text(text: &str) -> Value {
        Value::Str(text.to_string())
    }

    /// the canonical byte form of one guard export: the key count, then
    /// per key the key bytes, the position count, and the ascending
    /// positions
    fn record(keys: &[(&[u8], Vec<u64>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&Vec::from(Varuint(u64::try_from(keys.len()).unwrap())));
        for (key_material, mut positions) in keys
            .iter()
            .map(|(key, positions)| (key.to_vec(), positions.clone()))
        {
            out.extend_from_slice(&Vec::from(
                Varbytes::try_new(key_material).expect("the key material fits the varbytes cap"),
            ));
            out.extend_from_slice(&Vec::from(Varuint(u64::try_from(positions.len()).unwrap())));
            positions.sort_unstable();
            for position in positions {
                out.extend_from_slice(&Vec::from(Varuint(position)));
            }
        }
        out
    }

    /// one entry with the ops: the entry fields carry their in-memory
    /// defaults, and the apply of the store reads the ops alone
    fn entry_with_ops(ops: &[Op]) -> Entry {
        Entry {
            version: Version::CURRENT,
            vlad: EntryVlad::Full(Vlad::default()),
            prev: Cid::null(),
            lipmaa: Cid::null(),
            seqno: SeqNo::FIRST,
            ops: ops.to_vec(),
            locks: Vec::new(),
            proofs: BTreeMap::new(),
            address: Cid::null(),
        }
    }

    #[test]
    fn test_new_is_empty() {
        let kvp = Kvp::new();
        assert_eq!(kvp, Kvp::default());
        assert!(kvp.is_empty());
        assert_eq!(kvp.undo_len(), 0);
        assert_eq!(kvp.iter().count(), 0);
        // the entries of the reserved list answer the path rules
        assert!(reserved_node_op(RESERVED_PATHS[0]));
        assert!(reserved_node_op("/"));
        assert!(under_ctx_path("/ctx"));
        assert!(under_ctx_path("/ctx/one"));
        assert!(!under_ctx_path("/ctxx"));
    }

    #[test]
    fn test_reserved_node_ops_reject() {
        // any op on a reserved name rejects, on the exact name and on the
        // names under it, and the standing root rejects the same way
        let mut kvp = Kvp::new();
        for reserved in RESERVED_PATHS {
            let child = format!("{reserved}/one");
            for path in [(*reserved).to_string(), child] {
                let op = put(&path, value_text("one"));
                assert!(matches!(
                    kvp.apply_op(&op),
                    Err(KvpError::ReservedNodeOp { .. })
                ));
                assert!(matches!(
                    kvp.apply_op(&delete(&path)),
                    Err(KvpError::ReservedNodeOp { .. })
                ));
            }
        }
        // the standing root carries a folder path, so the put reads the
        // folder rule first, and the delete reads the reserved name
        assert!(matches!(
            kvp.apply_op(&put("/", value_text("no"))),
            Err(KvpError::FolderOp { path }) if path == "/"
        ));
        assert!(matches!(
            kvp.apply_op(&delete("/")),
            Err(KvpError::ReservedNodeOp { path }) if path == "/"
        ));
        // the store stays empty
        assert!(kvp.is_empty());
    }

    #[test]
    fn test_ctx_ops_reject() {
        // a put under the /ctx prefix rejects as an op under the context
        // prefix, on the exact and on the deeper form
        let mut kvp = Kvp::new();
        let create = put("/ctx/one", value_text("one"));
        assert!(matches!(
            kvp.apply_op(&create),
            Err(KvpError::UnderCtx { path }) if path == "/ctx/one"
        ));
        // the put on the prefix name itself rejects the same way
        let on_name = put("/ctx", value_text("ctx"));
        assert!(matches!(
            kvp.apply_op(&on_name),
            Err(KvpError::UnderCtx { path }) if path == "/ctx"
        ));
        // the deletes follow the ordinary rules and find no value
        assert!(matches!(
            kvp.apply_op(&delete("/ctx/one")),
            Err(KvpError::MissingPath { path }) if path == "/ctx/one"
        ));
    }

    #[test]
    fn test_folder_path_ops_reject() {
        // a folder of the namespace is a prefix of the stored names, and
        // an op on a folder path rejects
        let mut kvp = Kvp::new();
        assert!(matches!(
            kvp.apply_op(&put("/group/", value_text("no"))),
            Err(KvpError::FolderOp { path }) if path == "/group/"
        ));
        assert!(matches!(
            kvp.apply_op(&delete("/group/")),
            Err(KvpError::FolderOp { path }) if path == "/group/"
        ));
        // the store stays empty
        assert!(kvp.is_empty());
    }

    #[test]
    fn test_put_and_get() {
        let mut kvp = Kvp::new();
        // a put on a missing path creates the value
        kvp.apply_op(&put("/one", value_text("one"))).unwrap();
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("one")));
        // a put on an existing path replaces the value
        kvp.apply_op(&put("/one", value_text("two"))).unwrap();
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("two")));
        // a put needs no parent: the store holds names and values alone
        kvp.apply_op(&put("/deep/middle/low", value_text("low")))
            .unwrap();
        assert_eq!(
            kvp.get_value(&key("/deep/middle/low")),
            Some(&value_text("low"))
        );
        // the binary and nil values store like the strings
        kvp.apply_op(&put("/binary", Value::Data(vec![0x01, 0x02])))
            .unwrap();
        assert_eq!(
            kvp.get_value(&key("/binary")),
            Some(&Value::Data(vec![0x01, 0x02]))
        );
        kvp.apply_op(&put("/nil", Value::Nil)).unwrap();
        assert_eq!(kvp.get_value(&key("/nil")), Some(&Value::Nil));
    }

    #[test]
    fn test_delete_rules() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&put("/one", value_text("one"))).unwrap();
        // the delete of a stored name removes the value
        kvp.apply_op(&delete("/one")).unwrap();
        assert_eq!(kvp.get_value(&key("/one")), None);
        // the delete of a missing path rejects
        assert!(matches!(
            kvp.apply_op(&delete("/one")),
            Err(KvpError::MissingPath { path }) if path == "/one"
        ));
        // the delete of a deeper sibling leaves the rest of the tree
        kvp.apply_op(&put("/group/one", value_text("one"))).unwrap();
        kvp.apply_op(&put("/group/two", value_text("two"))).unwrap();
        kvp.apply_op(&delete("/group/one")).unwrap();
        assert_eq!(kvp.get_value(&key("/group/one")), None);
        assert_eq!(kvp.get_value(&key("/group/two")), Some(&value_text("two")));
    }

    #[test]
    fn test_iter_walks_the_stored_names() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&put("/two", value_text("one"))).unwrap();
        kvp.apply_op(&put("/one", value_text("two"))).unwrap();
        // the iterator walks the stored paths in ascending path order
        let paths: Vec<String> = kvp
            .iter()
            .map(|(path, _)| path.as_str().to_string())
            .collect();
        assert_eq!(paths, vec!["/one".to_string(), "/two".to_string()]);
        assert_eq!(kvp.iter().count(), 2);
    }

    #[test]
    fn test_undo_of_one_op() {
        let mut kvp = Kvp::new();
        let op = put("/one", value_text("one"));
        kvp.apply_op(&op).unwrap();
        assert_eq!(kvp.undo_len(), 1);
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("one")));
        // the rewind restores the prior state: the value with no key
        let rewound = kvp.undo_entry().unwrap();
        assert_eq!(rewound, Some(()));
        assert_eq!(kvp.get_value(&key("/one")), None);
        assert_eq!(kvp.undo_len(), 0);
        // the next rewind carries nothing to rewind
        assert_eq!(kvp.undo_entry().unwrap(), None);
    }

    #[test]
    fn test_undo_restores_the_exact_prior_state() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&put("/one", value_text("one"))).unwrap();
        let prior = kvp.clone();
        // the entry creates a value, changes a value, and deletes a value
        let ops = [
            put("/two", value_text("two")),
            put("/one", value_text("three")),
            delete("/two"),
        ];
        let prior_entry = entry_with_ops(&ops);
        kvp.apply_entry_ops(&prior_entry).unwrap();
        assert_ne!(kvp, prior);
        // the rewind carries the exact prior state back
        kvp.undo_entry().unwrap();
        assert_eq!(kvp, prior);
    }

    #[test]
    fn test_undo_entry_rewinds_a_partial_apply() {
        let mut kvp = Kvp::new();
        let prior = kvp.clone();
        // the first op applies, and the second op rejects
        let ops = [put("/one", value_text("one")), delete("/one/missing")];
        let partial = entry_with_ops(&ops);
        assert!(kvp.apply_entry_ops(&partial).is_err());
        // the batch of the partial apply sits on the undo stack
        assert_eq!(kvp.undo_len(), 1);
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("one")));
        // the rewind carries the exact prior state back
        kvp.undo_entry().unwrap();
        assert_eq!(kvp, prior);
        assert_eq!(kvp.undo_len(), 0);
    }

    #[test]
    fn test_apply_entry_ops_records_the_empty_batch() {
        let mut kvp = Kvp::new();
        // an entry with no ops records the empty batch
        let empty = entry_with_ops(&[]);
        kvp.apply_entry_ops(&empty).unwrap();
        assert_eq!(kvp.undo_len(), 1);
        // the rewind of the empty batch carries the store back, and the
        // rewind consumes its batch
        let prior_names = kvp.pairs.clone();
        kvp.undo_entry().unwrap();
        assert_eq!(kvp.pairs, prior_names);
        assert_eq!(kvp.undo_len(), 0);
    }

    #[test]
    fn test_apply_op_failure_records_nothing() {
        let mut kvp = Kvp::new();
        let before = kvp.clone();
        // a failed op changes nothing and records no batch
        assert!(kvp.apply_op(&delete("/missing")).is_err());
        assert_eq!(kvp, before);
        assert_eq!(kvp.undo_len(), 0);
    }

    #[test]
    fn test_one_time_pairs_parse_and_ordering() {
        // a guard export of two stateful keys with three consumed
        // positions parses into the record, and the accessors report the
        // pair and ordering data: the ascending positions per key and the
        // later consumed position per key material
        let export = record(&[(&[0x09u8; 32], vec![0, 7]), (&[0x10u8; 32], vec![3])]);
        let pairs = OneTimePairs::parse(&export).unwrap();
        assert_eq!(pairs.pairs().count(), 2);
        // the keys walk in ascending key-byte order
        let keys: Vec<&[u8]> = pairs.pairs().map(|(key, _)| key).collect();
        assert_eq!(keys[0], [0x09u8; 32].as_slice());
        assert_eq!(keys[1], [0x10u8; 32].as_slice());
        // the ascending positions of one key material
        let positions = pairs.positions(&[0x09u8; 32]).unwrap();
        let consumed: Vec<u64> = positions.iter().copied().collect();
        assert_eq!(consumed, vec![0, 7]);
        // the later consumed position per key material
        assert_eq!(pairs.latest(&[0x09u8; 32]), Some(7));
        assert_eq!(pairs.latest(&[0x10u8; 32]), Some(3));
        assert_eq!(pairs.latest(&[0x00u8; 32]), None);
        assert!(!pairs.is_empty());
        // the TryFrom path parses the same record
        assert_eq!(OneTimePairs::try_from(export.as_slice()).unwrap(), pairs);
        // the guard pairs parse the same export
        let pairs = guard_pairs(&export).unwrap();
        assert_eq!(pairs.len(), 2);
    }

    #[test]
    fn test_one_time_pairs_parses_the_empty_record() {
        // the canonical empty record carries the key count alone
        let empty = OneTimePairs::parse(&record(&[])).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty, OneTimePairs::new());
    }

    #[test]
    fn test_one_time_pairs_rejects_malformed_records() {
        // an empty blob, a truncated record, a record with trailing bytes,
        // a blob that repeats one key material, and a blob that repeats one
        // position each fail the parse
        assert!(OneTimePairs::parse(b"").is_err());

        let export = record(&[(&[7u8; 4], vec![0])]);
        assert!(OneTimePairs::parse(&export[..export.len() - 1]).is_err());
        let mut trailing = export.clone();
        trailing.push(0x00);
        assert!(OneTimePairs::parse(&trailing).is_err());

        // a blob that declares two keys and repeats one
        let mut duplicate_key = Vec::new();
        duplicate_key.extend_from_slice(&Vec::from(Varuint(2u64)));
        duplicate_key.extend_from_slice(&Vec::from(
            Varbytes::try_new([7u8; 4].to_vec()).expect("the filler fits"),
        ));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(1u64)));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(0u64)));
        duplicate_key.extend_from_slice(&Vec::from(
            Varbytes::try_new([7u8; 4].to_vec()).expect("the filler fits"),
        ));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(1u64)));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(1u64)));
        assert!(OneTimePairs::parse(&duplicate_key).is_err());

        // a blob that repeats one position of a key
        let mut duplicate_position = Vec::new();
        duplicate_position.extend_from_slice(&Vec::from(Varuint(1u64)));
        duplicate_position.extend_from_slice(&Vec::from(
            Varbytes::try_new([7u8; 4].to_vec()).expect("the filler fits"),
        ));
        duplicate_position.extend_from_slice(&Vec::from(Varuint(2u64)));
        duplicate_position.extend_from_slice(&Vec::from(Varuint(0u64)));
        duplicate_position.extend_from_slice(&Vec::from(Varuint(0u64)));
        assert!(OneTimePairs::parse(&duplicate_position).is_err());
    }

    #[test]
    fn test_one_time_pairs_insert_and_merge() {
        // a set-insert merges on repeat, and one merge grows each side's
        // keys and positions
        let mut pairs = OneTimePairs::new();
        pairs.insert(&[7u8; 8], 3);
        pairs.insert(&[7u8; 8], 3);
        pairs.insert(&[7u8; 8], 9);
        pairs.insert(&[1u8; 4], 0);
        assert_eq!(pairs.positions(&[7u8; 8]).unwrap().len(), 2);
        assert_eq!(pairs.latest(&[7u8; 8]), Some(9));
        let mut merged = OneTimePairs::new();
        merged.insert(&[7u8; 8], 5);
        merged.insert(&[2u8; 4], 1);
        pairs.merge(&merged);
        assert_eq!(pairs.positions(&[7u8; 8]).unwrap().len(), 3);
        assert_eq!(pairs.latest(&[7u8; 8]), Some(9));
        assert_eq!(pairs.latest(&[2u8; 4]), Some(1));
        assert_eq!(pairs.latest(&[1u8; 4]), Some(0));
    }

    #[test]
    fn test_one_time_pairs_export_round_trips() {
        // the export of a grown record parses back to the same record,
        // and the empty record exports as the empty count
        let mut pairs = OneTimePairs::new();
        pairs.insert(&[1u8; 4], 0);
        pairs.insert(&[2u8; 4], 1);
        pairs.insert(&[2u8; 4], 7);
        let record = pairs.export().expect("the record exports");
        assert_eq!(OneTimePairs::parse(&record).unwrap(), pairs);
        assert_eq!(
            OneTimePairs::parse(
                &OneTimePairs::new()
                    .export()
                    .expect("the empty record exports")
            )
            .unwrap(),
            OneTimePairs::new()
        );
    }

    #[test]
    fn test_proof_names_carry_in_the_undo_records() {
        // the undo records of one batch revert in the reverse op order,
        // so a batch of puts and deletes of one name restores the prior
        // value on every form
        let mut kvp = Kvp::new();
        kvp.apply_op(&put("/one", value_text("one"))).unwrap();
        let ops = [
            put("/one", Value::Nil),
            put("/two", value_text("two")),
            delete("/two"),
        ];
        kvp.apply_entry_ops(&entry_with_ops(&ops)).unwrap();
        assert_eq!(kvp.get_value(&key("/one")), Some(&Value::Nil));
        assert_eq!(kvp.get_value(&key("/two")), None);
        kvp.undo_entry().unwrap();
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("one")));
        assert_eq!(kvp.get_value(&key("/two")), None);
    }
}
