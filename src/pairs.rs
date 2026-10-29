// SPDX-License-Identifier: FSL-1.1
use crate::{
    error::{KvpError, ProposalError},
    Entry, Error, Key, Op, SeqNo, Value,
};
use multi_trait::TryDecodeFrom as _;
use multi_util::{Varbytes, Varuint};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// The one-time state positions one verification run consumed, keyed by
/// the key material of the declared key that consumed them
///
/// The pair surface of the reported `(count, entry, kvp)` items: the
/// dominant lock script run of an entry reports the one-time state
/// positions its verified evidence consumed, one ascending position set
/// per declared key material. The winner rules of multi-proof order
/// competing entries with this data — the entry whose declared key
/// consumed the later one-time state position wins — and the per-key
/// record also serves the site's reuse rejection: a position a declared
/// key already carries is a reuse.
///
/// The record parses the canonical byte form the stateful-key guard
/// serializes: the varuint count of the keys, then per key in ascending
/// key-byte order the varbytes key, the varuint count of the consumed
/// positions, and the positions as ascending varuints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OneTimePairs {
    /// the consumed positions, one ascending set per key material
    pairs: BTreeMap<Vec<u8>, BTreeSet<u64>>,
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
        Ok(Self { pairs })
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

    /// merge another record into this one
    ///
    /// Consumed state only grows: every key material and position the
    /// other record carries joins this record's sets.
    pub(crate) fn merge(&mut self, other: &Self) {
        for (key, positions) in other.pairs.iter() {
            for position in positions {
                self.insert(key, *position);
            }
        }
    }

    /// record one consumed position of a key material
    pub(crate) fn insert(&mut self, key: &[u8], position: u64) {
        self.pairs.entry(key.to_vec()).or_default().insert(position);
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

/// Kvp is the virtual key-value pair storage system that builds up the state
/// encoded in provenance logs as time series of verifiable state changes.
#[derive(Clone, Debug, Default)]
pub struct Kvp<'a> {
    /// the key-value pair store itself
    kvp: BTreeMap<Key, Value>,
    /// the entry so we can expose it as part of the key-vale store
    entry: Option<&'a Entry>,
    /// this stores state snapshots from just before applying an entry.
    undo: Vec<(Option<&'a Entry>, BTreeMap<Key, Value>)>,
    /// the one-time state positions the reported entry's dominant lock
    /// script run consumed; the verification iterator resets the record
    /// when it starts the next entry, and the record never rides the undo
    /// snapshots, so the report carries one entry's consumption alone
    one_time: OneTimePairs,
}

impl<'a> wacc::Pairs for Kvp<'a> {
    fn get(&self, key: &str) -> Option<wacc::Value> {
        let k = match Key::try_from(key) {
            Ok(k) => k,
            _ => return None,
        };
        match self.kvp.get(&k) {
            Some(ref v) => match v {
                Value::Nil => Some(wacc::Value::Bin {
                    hint: key.to_string(),
                    data: Vec::default().into(),
                }),
                Value::Str(ref s) => Some(wacc::Value::Str {
                    hint: key.to_string(),
                    data: s.clone().into(),
                }),
                Value::Data(ref v) => Some(wacc::Value::Bin {
                    hint: key.to_string(),
                    data: v.clone().into(),
                }),
            },
            None => {
                if let Some(entry) = self.entry {
                    entry.get(key)
                } else {
                    None
                }
            }
        }
    }

    fn put(&mut self, key: &str, value: &wacc::Value) -> Option<wacc::Value> {
        let k = match Key::try_from(key) {
            Ok(k) => k,
            _ => return None,
        };
        let v = match value {
            wacc::Value::Str {
                hint: _,
                data: ref s,
            } => Value::Str(s.to_string()),
            wacc::Value::Bin {
                hint: _,
                data: ref v,
            } => Value::Data(v.to_vec()),
            _ => return None,
        };
        match self.kvp.insert(k, v) {
            Some(Value::Nil) => Some(wacc::Value::Bin {
                hint: key.to_string(),
                data: Vec::default().into(),
            }),
            Some(Value::Str(s)) => Some(wacc::Value::Str {
                hint: key.to_string(),
                data: s.into(),
            }),
            Some(Value::Data(v)) => Some(wacc::Value::Bin {
                hint: key.to_string(),
                data: v.into(),
            }),
            None => None,
        }
    }
}

impl<'a> fmt::Display for Kvp<'a> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (k, v) in self.kvp.iter() {
            match v {
                Value::Nil => writeln!(f, "'{}' -> nil", k)?,
                Value::Str(s) => writeln!(f, "'{}' -> {}", k, s)?,
                Value::Data(v) => writeln!(f, "'{}' -> data of length: {}", k, v.len())?,
            }
        }
        write!(f, "")
    }
}

impl<'a> Kvp<'a> {
    /// get an iterator over the keys and values
    pub fn iter(&self) -> impl Iterator<Item = (&Key, &Value)> {
        self.kvp.iter()
    }

    /// sets the entry to look for values in as well
    pub fn set_entry(&mut self, entry: &'a Entry) -> Result<Option<SeqNo>, Error> {
        match self.entry {
            // if this is the first entry processed, make sure the entry's seqno is 0
            None => {
                if entry.seqno() != SeqNo::FIRST {
                    return Err(KvpError::NonZeroSeqNo.into());
                }
            }
            // if the seqno is > 0, make sure the entry's seqno is seqno + 1
            Some(e) => {
                if entry.seqno() != e.seqno.next() {
                    return Err(KvpError::InvalidSeqNo.into());
                }
            }
        }

        // take a snapshot for the undo stack
        self.snapshot();

        // update the entry
        self.entry = Some(entry);
        Ok(self.seqno())
    }

    /// function for processing the operatios in a given entry and updating the
    /// state of the key-value pair store.
    pub fn apply_entry_ops(&mut self, entry: &'a Entry) -> Result<(), Error> {
        // insert the op mutations and record an undo snapshot with the current
        // seqno so when this is undone, we're back in the proper state
        self.insert_op_mutations(entry)?;
        Ok(())
    }

    /// get the seqno of the current entry if there is one
    pub fn seqno(&self) -> Option<SeqNo> {
        self.entry.map(|entry| entry.seqno)
    }

    /// function to undo the last apply_entry
    pub fn undo_entry(&mut self) -> Result<Option<SeqNo>, Error> {
        // revert the kvp state to just before this entry was added
        if let Some((entry, kvp)) = self.undo.pop() {
            self.kvp = kvp;
            self.entry = entry;
            Ok(self.seqno())
        } else {
            Err(KvpError::EmptyUndoStack.into())
        }
    }

    /// function to take a state snapshot and push it onto the undo stack
    pub(crate) fn snapshot(&mut self) {
        self.undo.push((self.entry, self.kvp.clone()));
    }

    /// function to add the op mutations to the kvp
    pub(crate) fn insert_op_mutations(&mut self, entry: &Entry) -> Result<(), Error> {
        // process the mutation operations
        for op in entry.ops() {
            match op {
                Op::Update(k, v) => {
                    self.kvp.insert(k.clone(), v.clone());
                }
                Op::Delete(k) => {
                    self.kvp.remove(k);
                }
                Op::Noop(_) => {}
            }
        }

        Ok(())
    }

    /// returns the number of key-value pairs in the virtual store
    pub fn len(&self) -> usize {
        self.kvp.len()
    }

    /// returns if the kvp is empty
    pub fn is_empty(&self) -> bool {
        self.kvp.is_empty()
    }

    /// returns the number of entries in the undo sctack
    pub fn undo_len(&self) -> usize {
        self.undo.len()
    }

    /// the one-time state positions the reported entry's dominant lock
    /// script run consumed
    ///
    /// The verification iterator resets the record when it starts the
    /// next entry, and the dominant run's reported consumption merges
    /// into it before the item returns, so the report carries one
    /// entry's consumption alone.
    pub fn consumed_one_time(&self) -> &OneTimePairs {
        &self.one_time
    }

    /// merge a pair record into the reported consumption of the entry
    pub(crate) fn merge_one_time(&mut self, pairs: &OneTimePairs) {
        self.one_time.merge(pairs);
    }

    /// clear the reported consumption of the entry
    pub(crate) fn reset_one_time(&mut self) {
        self.one_time = OneTimePairs::new();
    }

    /// Returns a new Kvp with the same key-value pairs but without the entry reference.
    /// This is needed for wasmtime 37 compatibility where we need 'static lifetimes.
    pub fn without_entry(&self) -> Kvp<'static> {
        Kvp {
            kvp: self.kvp.clone(),
            entry: None,
            undo: Vec::new(),
            one_time: OneTimePairs::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{entry, Script};
    use multi_vlad::Vlad;

    #[test]
    fn test_default() {
        let p = Kvp::default();
        assert_eq!(p.seqno(), None);
        assert_eq!(p.len(), 0);
        assert_eq!(p.undo_len(), 0);
    }

    #[test]
    #[should_panic]
    fn test_bad_undo() {
        let mut p = Kvp::default();
        // this should panic because no entries have been applied
        let _ = p.undo_entry().unwrap();
    }

    #[test]
    #[should_panic]
    fn test_same_seqno() {
        let mut p = Kvp::default();

        let e1 = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        let _ = p.set_entry(&e1).unwrap();
        p.apply_entry_ops(&e1).unwrap();

        let e2 = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        // this panics because the seqno of e1 is the same
        let _ = p.set_entry(&e2).unwrap();
        p.apply_entry_ops(&e2).unwrap();
    }

    #[test]
    fn test_one_entry() {
        let entry = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Update(
                "/one".try_into().unwrap(),
                Value::Str("foo".to_string()),
            ))
            .add_op(&Op::Noop("/foo".try_into().unwrap()))
            .add_op(&Op::Update(
                "/two".try_into().unwrap(),
                Value::Str("bar".to_string()),
            ))
            .add_op(&Op::Noop("/bar".try_into().unwrap()))
            .add_op(&Op::Update(
                "/three".try_into().unwrap(),
                Value::Str("baz".to_string()),
            ))
            .try_build(|_| Ok(BTreeMap::new()))
            .unwrap();

        let mut p = Kvp::default();

        // apply the entry
        let mut seqno = p.set_entry(&entry).unwrap();
        p.apply_entry_ops(&entry).unwrap();

        assert_eq!(seqno, Some(SeqNo::FIRST));
        assert_eq!(p.len(), 3);
        assert_eq!(p.undo_len(), 1);
        assert_eq!(
            p.kvp.get(&"/one".try_into().unwrap()),
            Some(&Value::Str("foo".to_string()))
        );

        // undo it and revert back to default state
        seqno = p.undo_entry().unwrap();

        assert_eq!(seqno, None);
        assert_eq!(p.len(), 0);
        assert_eq!(p.undo_len(), 0);
        assert_eq!(p.kvp.get(&"/one".try_into().unwrap()), None);
    }

    /*
    #[test]
    fn test_entries() {
        let mut p = Kvp::default();

        let e1 = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Update(
                "one".to_string(),
                Value::Str("foo".to_string()),
            ))
            .add_op(&Op::Noop)
            .add_op(&Op::Update(
                "two".to_string(),
                Value::Str("bar".to_string()),
            ))
            .add_op(&Op::Noop)
            .add_op(&Op::Update(
                "three".to_string(),
                Value::Str("baz".to_string()),
            ))
            .try_build(|e| {
                e.proofs = std::collections::BTreeMap::new();
                Ok(())
            })
            .unwrap();

        let mut seqno = p.set_entry(&e1).unwrap();
        p.apply_entry_ops(&e1).unwrap();
        /*
            seqno: 0,
            kvp: {
                // entry op mutations
                "one": "foo",
                "two": "bar",
                "three": "baz"
            }
        */
        assert_eq!(seqno, Some(0));
        assert_eq!(p.kvp.len(), 3);
        assert_eq!(p.undo.len(), 1);
        assert_eq!(
            p.kvp.get(&"one".to_string()),
            Some(Value::Str("foo".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"two".to_string()),
            Some(Value::Str("bar".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"three".to_string()),
            Some(Value::Str("baz".to_string())).as_ref()
        );

        let e2 = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(1)
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Delete("one".to_string()))
            .add_op(&Op::Update(
                "two".to_string(),
                Value::Str("blah".to_string()),
            ))
            .add_op(&Op::Noop)
            .try_build(|e| {
                e.proofs = std::collections::BTreeMap::new();
                Ok(())
            })
            .unwrap();

        seqno = p.set_entry(&e2).unwrap();
        p.apply_entry_ops(&e2).unwrap();
        /*
            seqno: 1,
            kvp: {
                // entry op mutations
                "two": "blah",
                "three": "baz"
            }
        */
        assert_eq!(seqno, Some(1));
        assert_eq!(p.kvp.len(), 2);
        assert_eq!(p.undo.len(), 2);
        assert_eq!(p.kvp.get(&"one".to_string()), None);
        assert_eq!(
            p.kvp.get(&"two".to_string()),
            Some(Value::Str("blah".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"three".to_string()),
            Some(Value::Str("baz".to_string())).as_ref()
        );

        let e3 = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(2)
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Update(
                "one".to_string(),
                Value::Str("foo".to_string()),
            ))
            .add_op(&Op::Update(
                "four".to_string(),
                Value::Str("qux".to_string()),
            ))
            .add_op(&Op::Delete("five".to_string()))
            .try_build(|e| {
                e.proofs = std::collections::BTreeMap::new();
                Ok(())
            })
            .unwrap();

        seqno = p.set_entry(&e3).unwrap();
        p.apply_entry_ops(&e3).unwrap();
        /*
            seqno: 2,
            kvp: {
                // entry op mutations
                "one": "foo",
                "two": "blah",
                "three": "baz",
                "four": "qux"
            }
        */

        assert_eq!(seqno, Some(2));
        assert_eq!(p.kvp.len(), 4);
        assert_eq!(p.undo.len(), 3);
        assert_eq!(
            p.kvp.get(&"one".to_string()),
            Some(Value::Str("foo".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"two".to_string()),
            Some(Value::Str("blah".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"three".to_string()),
            Some(Value::Str("baz".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"four".to_string()),
            Some(Value::Str("qux".to_string())).as_ref()
        );
        assert_eq!(p.kvp.get(&"five".to_string()), None);
    }

    #[test]
    fn test_undo_redo() {
        let mut p = Kvp::default();

        let e1 = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Update(
                "one".to_string(),
                Value::Str("foo".to_string()),
            ))
            .add_op(&Op::Noop)
            .add_op(&Op::Update(
                "two".to_string(),
                Value::Str("bar".to_string()),
            ))
            .add_op(&Op::Noop)
            .add_op(&Op::Update(
                "three".to_string(),
                Value::Str("baz".to_string()),
            ))
            .try_build(|e| {
                e.proofs = std::collections::BTreeMap::new();
                Ok(())
            })
            .unwrap();

        let mut seqno = p.set_entry(&e1).unwrap();
        p.apply_entry_ops(&e1).unwrap();
        /*
            seqno: 0,
            kvp: {
                // entry op mutations
                "one": "foo",
                "two": "bar",
                "three": "baz"
            }
        */
        assert_eq!(seqno, Some(0));
        assert_eq!(p.kvp.len(), 3);
        // 2 because one snapshot from before the op mutations were applied and
        // one from before the entry attributes were applied
        assert_eq!(p.undo.len(), 1);
        assert_eq!(
            p.kvp.get(&"one".to_string()),
            Some(Value::Str("foo".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"two".to_string()),
            Some(Value::Str("bar".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"three".to_string()),
            Some(Value::Str("baz".to_string())).as_ref()
        );

        let e2a = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(1)
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Delete("one".to_string()))
            .add_op(&Op::Update(
                "two".to_string(),
                Value::Str("blah".to_string()),
            ))
            .add_op(&Op::Noop)
            .try_build(|e| {
                e.proofs = std::collections::BTreeMap::new();
                Ok(())
            })
            .unwrap();

        seqno = p.set_entry(&e2a).unwrap();
        p.apply_entry_ops(&e2a).unwrap();
        /*
            seqno: 1,
            kvp: {
                // entry op mutations
                "two": "blah",
                "three": "baz"
            }
        */
        assert_eq!(seqno, Some(1));
        assert_eq!(p.kvp.len(), 2);
        assert_eq!(p.undo.len(), 2);
        assert_eq!(p.kvp.get(&"one".to_string()), None);
        assert_eq!(
            p.kvp.get(&"two".to_string()),
            Some(Value::Str("blah".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"three".to_string()),
            Some(Value::Str("baz".to_string())).as_ref()
        );

        seqno = p.undo_entry().unwrap();
        /*
            seqno: 0,
            kvp: {
                // entry op mutations
                "one": "foo",
                "two": "bar",
                "three": "baz"
            }
        */
        assert_eq!(seqno, Some(0));
        assert_eq!(p.kvp.len(), 3);
        assert_eq!(p.undo.len(), 1);
        assert_eq!(
            p.kvp.get(&"one".to_string()),
            Some(Value::Str("foo".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"two".to_string()),
            Some(Value::Str("bar".to_string())).as_ref()
        );
        assert_eq!(
            p.kvp.get(&"three".to_string()),
            Some(Value::Str("baz".to_string())).as_ref()
        );

        let e2b = entry::Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(1)
            .add_lock(&Script::default())
            .with_unlock(&Script::default())
            .add_op(&Op::Update(
                "one".to_string(),
                Value::Str("foo".to_string()),
            ))
            .add_op(&Op::Update(
                "four".to_string(),
                Value::Str("qux".to_string()),
            ))
            .add_op(&Op::Delete("five".to_string()))
            .try_build(|e| {
                e.proofs = std::collections::BTreeMap::new();
                Ok(())
            })
            .unwrap();

        seqno = p.set_entry(&e2b).unwrap();
        p.apply_entry_ops(&e2b).unwrap();
        /*
            seqno: 1,
            kvp: {
                // entry op mutations
                "one": "foo",
                "two": "bar",
                "three": "baz",
                "four": "qux"
            }
        */

        assert_eq!(seqno, Some(1));
        assert_eq!(p.kvp.len(), 4);
        assert_eq!(p.undo.len(), 2);
        assert_eq!(
            p.get(&"one"),
            Some(Value::Str("foo".to_string())).as_ref()
        );
        assert_eq!(
            p.get(&"two"),
            Some(Value::Str("bar".to_string())).as_ref()
        );
        assert_eq!(
            p.get(&"three"),
            Some(Value::Str("baz".to_string())).as_ref()
        );
        assert_eq!(
            p.get(&"four"),
            Some(Value::Str("qux".to_string()))
        );
        assert_eq!(p.get(&"five", None));
    }
    */

    #[test]
    fn test_one_time_pairs_parse_and_ordering() {
        // a real guard export of two stateful keys with three consumed
        // positions parses into the record, and the accessors report the
        // pair and ordering data: the ascending positions per key and the
        // later consumed position per key material
        let mut guard = multi_proof::SignStateGuard::new();
        guard.record(vec![0x09u8; 32], 0).unwrap();
        guard.record(vec![0x09u8; 32], 7).unwrap();
        guard.record(vec![0x10u8; 32], 3).unwrap();
        let pairs = OneTimePairs::parse(&guard.export()).unwrap();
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
        assert_eq!(
            OneTimePairs::try_from(guard.export().as_slice()).unwrap(),
            pairs
        );
    }

    #[test]
    fn test_one_time_pairs_parses_the_empty_record() {
        // the export of an empty guard is the canonical empty record
        let empty = OneTimePairs::parse(&multi_proof::SignStateGuard::new().export()).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty, OneTimePairs::new());
    }

    #[test]
    fn test_one_time_pairs_rejects_malformed_records() {
        // an empty blob, a truncated record, a record with trailing bytes,
        // a blob that repeats one key material, and a blob that repeats one
        // position each fail the parse
        assert!(OneTimePairs::parse(b"").is_err());

        let mut guard = multi_proof::SignStateGuard::new();
        guard.record([7u8; 4].to_vec(), 0).unwrap();
        let export = guard.export();
        assert!(OneTimePairs::parse(&export[..export.len() - 1]).is_err());
        let mut trailing = export.clone();
        trailing.push(0x00);
        assert!(OneTimePairs::parse(&trailing).is_err());

        // a blob that declares two keys and repeats one
        let mut duplicate_key = Vec::new();
        duplicate_key.extend_from_slice(&Vec::from(Varuint(2u64)));
        duplicate_key.extend_from_slice(&Vec::from(Varbytes::new([7u8; 4].to_vec())));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(1u64)));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(0u64)));
        duplicate_key.extend_from_slice(&Vec::from(Varbytes::new([7u8; 4].to_vec())));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(1u64)));
        duplicate_key.extend_from_slice(&Vec::from(Varuint(1u64)));
        assert!(OneTimePairs::parse(&duplicate_key).is_err());

        // a blob that repeats one position of a key
        let mut duplicate_position = Vec::new();
        duplicate_position.extend_from_slice(&Vec::from(Varuint(1u64)));
        duplicate_position.extend_from_slice(&Vec::from(Varbytes::new([7u8; 4].to_vec())));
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
    fn test_kvp_reports_and_resets_the_one_time_state() {
        // the merge grows the reported record over merges, the reset
        // clears it, and the without_entry copy carries the field inertly:
        // the copy's record stays empty while the store's record carries
        // the merged consumption
        let mut p = Kvp::default();
        assert!(p.consumed_one_time().is_empty());
        let mut pairs = OneTimePairs::new();
        pairs.insert(&[7u8; 8], 2);
        p.merge_one_time(&pairs);
        assert!(p.without_entry().consumed_one_time().is_empty());
        pairs.insert(&[7u8; 8], 5);
        p.merge_one_time(&pairs);
        assert_eq!(p.consumed_one_time().latest(&[7u8; 8]), Some(5));
        assert_eq!(p.consumed_one_time().latest(&[1u8; 8]), None);
        p.reset_one_time();
        assert!(p.consumed_one_time().is_empty());
    }
}
