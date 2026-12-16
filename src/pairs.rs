// SPDX-License-Identifier: Apache-2.0

//! The name-path node store of the log namespace
//!
//! The [`Kvp`] carries the name-path nodes of one log: one
//! [`BTreeMap`] of the [`Key`] paths onto their [`Node`] content. The
//! ops of one entry ([`Op::Update`], [`Op::Delete`]) apply in order, and
//! each applied op records one undo record on the undo stack of the
//! store, so an entry rewinds to its exact prior state.
//!
//! The apply rules of one entry op are:
//!
//! 1. An op on a reserved node of the entry mapping rejects. The
//!    reserved names are `/version`, `/vlad`, `/prev`, `/lipmaa`,
//!    `/seqno`, `/ops`, `/locks`, and `/proofs`, and their subtrees. A
//!    delete of the standing root `/` and of the standing `/entry` file
//!    rejects the same way.
//! 2. An update that creates or changes a node under the `/ctx` prefix
//!    rejects. The deletes under `/ctx` follow the ordinary delete
//!    rules, and they find no node there.
//! 3. A delete removes a file, or a folder that carries no children. A
//!    delete on a missing path rejects, and a delete of a folder with
//!    children names the child count.
//! 4. An update on an existing node changes only the fields it carries.
//!    The kind of the node never changes, and a folder never takes a
//!    value.
//! 5. An update on a missing path creates the node. The create needs an
//!    existing folder parent, a lock, and the value of a file. A create
//!    that names no kind creates a folder.
//! 6. The standing `/entry` file carries its lock alone: its value is
//!    virtual. The create takes the lock and ignores the kind and value
//!    the update carries, and the update on the created entry must carry
//!    the lock alone.
//! 7. The undo rewind restores the exact prior state: each applied op
//!    carries the prior node it replaced, or the node a delete removed,
//!    and the rewind reverts the batch in the reverse op order.
//!
//! The one op paths canonicalize on the string form: a path with a
//! trailing separator names the same node as the path without it, and a
//! folder node sits at the path without the trailing separator. The
//! [`OneTimePairs`] record carries the one-time state positions the log
//! verification consumed, which the site persists across admissions.

use crate::entry::Entry;
use crate::error::{KvpError, ProposalError};
use crate::key::Key;
use crate::node::{LockAddress, Node, NodeKind, NodeUpdate};
use crate::op::Op;
use crate::Value;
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

    /// record one consumed position of a key material
    pub fn insert(&mut self, key: &[u8], position: u64) {
        self.pairs.entry(key.to_vec()).or_default().insert(position);
    }

    /// merge another record into this one
    ///
    /// Consumed state only grows: every key material and position the
    /// other record carries joins this record's sets.
    pub fn merge(&mut self, other: &Self) {
        for (key, positions) in other.pairs.iter() {
            for position in positions {
                self.insert(key, *position);
            }
        }
    }

    /// the canonical guard-export byte form of the record
    ///
    /// The export is the form [`OneTimePairs::parse`] reads back: the
    /// varuint count of the keys, then per key in ascending key-byte
    /// order the varbytes key, the varuint count of the consumed
    /// positions, and the positions as ascending varuints.
    #[must_use]
    pub fn export(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.pairs.len().encode_into_buffer(&mut out);
        for (key, positions) in &self.pairs {
            out.extend(Varbytes::new(key.clone()).encode_into());
            positions.len().encode_into_buffer(&mut out);
            for position in positions {
                position.encode_into_buffer(&mut out);
            }
        }
        out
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

/// the reserved node paths of the entry mapping, and their subtrees
const RESERVED_PATHS: [&str; 8] = [
    "/version", "/vlad", "/prev", "/lipmaa", "/seqno", "/ops", "/locks", "/proofs",
];

/// the context prefix of the run state of an entry
const CTX_PREFIX: &str = "/ctx";

/// the standing entry path of the entry mapping
const ENTRY_PATH: &str = "/entry";

/// the undo record of one applied op
///
/// A put carries the prior node the op replaced, and nothing when the key
/// was absent before the op. A remove carries the node the delete took
/// off the store. The rewind of a batch replays the records in the
/// reverse op order, so it restores the exact prior state.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Undo {
    /// the op put or changed the node at the key
    Put(Key, Option<Node>),
    /// the op removed the node at the key
    Remove(Key, Node),
}

/// the name-path node store of one log
///
/// The store keeps one node per name path, and it carries the standing
/// root folder from its start. The ops of one entry apply in order, each
/// applied op records its undo, and the rewind of one entry reverts the
/// whole batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kvp {
    /// the name-path nodes, keyed on the canonical path
    nodes: BTreeMap<Key, Node>,
    /// the undo batch of every applied entry, one batch per apply, and
    /// one record per applied op inside a batch
    undo: Vec<Vec<Undo>>,
}

impl Default for Kvp {
    /// the fresh store carries the standing root folder
    fn default() -> Self {
        Self::new()
    }
}

impl Kvp {
    /// the fresh store with the standing root folder and no entries
    #[must_use]
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(Key::default(), Node::folder_without_lock());
        Self {
            nodes,
            undo: Vec::new(),
        }
    }

    /// the node at one name path, and nothing when the path carries no
    /// node
    #[must_use]
    pub fn node(&self, path: &Key) -> Option<&Node> {
        self.nodes.get(&canonical_key(path))
    }

    /// the lock address of the node at one name path
    #[must_use]
    pub fn node_lock(&self, path: &Key) -> Option<&LockAddress> {
        self.node(path)?.lock()
    }

    /// the value of the file at one name path, and nothing on a folder,
    /// on the virtual value of the entry, and on a missing path
    #[must_use]
    pub fn get_value(&self, path: &Key) -> Option<&Value> {
        self.node(path)?.value()
    }

    /// the direct children of one folder node, in ascending byte order
    /// of the child path strings
    ///
    /// Nothing on a missing path and on a file: only a folder carries
    /// children.
    pub fn get_children(&self, path: &Key) -> Option<Vec<&Key>> {
        let folder = canonical_key(path);
        match self.nodes.get(&folder) {
            Some(node) if node.is_folder() => Some(self.children_of(folder.as_str())),
            _ => None,
        }
    }

    /// whether the store carries no node at all
    ///
    /// The standing root folder is a node, so the fresh store is not
    /// empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// the direct children of the standing root node, in ascending byte
    /// order of the child path strings
    ///
    /// # Errors
    ///
    /// Reports [`KvpError::MissingPath`] when the standing root node is
    /// absent, which only a store that dropped the root carries.
    pub fn root(&self) -> Result<Vec<&Key>, KvpError> {
        if self.nodes.contains_key(&Key::default()) {
            Ok(self.children_of("/"))
        } else {
            Err(KvpError::MissingPath {
                path: "/".to_string(),
            })
        }
    }

    /// an iterator over the stored nodes and their paths, in ascending
    /// path order
    pub fn iter(&self) -> impl Iterator<Item = (&Key, &Node)> {
        self.nodes.iter()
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

    /// rewind the last applied batch to its prior state
    ///
    /// # Errors
    ///
    /// Reports the rewrite rejection of a rewind step, which the apply
    /// rules keep out of the store.
    pub fn undo_entry(&mut self) -> Result<Option<()>, KvpError> {
        match self.undo.pop() {
            Some(batch) => {
                for record in batch.into_iter().rev() {
                    match record {
                        Undo::Put(key, prior) => match prior {
                            Some(node) => {
                                self.nodes.insert(key, node);
                            }
                            None => {
                                self.nodes.remove(&key);
                            }
                        },
                        Undo::Remove(key, node) => {
                            self.nodes.insert(key, node);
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
    /// The rules read the canonical path of the op: the update rules and
    /// the delete rules run on one branch each.
    fn apply_one(&mut self, op: &Op) -> Result<Undo, KvpError> {
        let path = canonical_key(op.path());
        match op {
            Op::Update(_, update) => self.apply_update(&path, update),
            Op::Delete(_) => self.apply_delete(&path),
        }
    }

    /// run the update rules for one canonical path
    fn apply_update(&mut self, path: &Key, update: &NodeUpdate) -> Result<Undo, KvpError> {
        let name = path.as_str();
        if name == "/" {
            // the standing root takes the ordinary existing-node rules:
            // no op of a well-formed log removes it, so the update finds
            // the node
            return self.update_existing_node(path, update);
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
        if name == ENTRY_PATH {
            return self.apply_entry_update(path, update);
        }
        if self.nodes.contains_key(path) {
            self.update_existing_node(path, update)
        } else {
            self.create_node(path, update)
        }
    }

    /// change one existing node through the fields the update carries
    ///
    /// The kind of an existing node never changes, and a folder never
    /// takes a value. The value the update carries replaces the stored
    /// value, the lock the update carries rebinds the stored lock, and
    /// every field the update carries none of keeps its content.
    fn update_existing_node(&mut self, path: &Key, update: &NodeUpdate) -> Result<Undo, KvpError> {
        let name = path.as_str();
        let prior = match self.nodes.get(path) {
            Some(node) => node,
            // the routes above reach this step on existing nodes alone:
            // the fail-closed rejection names the store with no node
            None => {
                return Err(KvpError::MissingPath {
                    path: name.to_string(),
                })
            }
        };
        if let Some(kind) = update.kind {
            if kind != prior.kind() {
                return Err(KvpError::KindChange {
                    path: name.to_string(),
                });
            }
        }
        if prior.is_folder() && update.value.is_some() {
            return Err(KvpError::FolderWithValue {
                path: name.to_string(),
            });
        }
        let prior = prior.clone();
        let node = prior.updated(update);
        self.nodes.insert(path.clone(), node);
        Ok(Undo::Put(path.clone(), Some(prior)))
    }

    /// run the update rules of the standing entry path
    ///
    /// The entry value is virtual: the create takes the lock alone and
    /// ignores the kind and value the update carries, and the update on
    /// the created entry must carry the lock alone.
    fn apply_entry_update(&mut self, path: &Key, update: &NodeUpdate) -> Result<Undo, KvpError> {
        let name = path.as_str();
        if self.nodes.contains_key(path) {
            if update.kind.is_some() || update.value.is_some() {
                return Err(KvpError::EntryNotLockOnly {
                    path: name.to_string(),
                });
            }
            self.update_existing_node(path, update)
        } else {
            let lock = match update.lock.clone() {
                Some(lock) => lock,
                None => {
                    return Err(KvpError::NodeWithoutLock {
                        path: name.to_string(),
                    })
                }
            };
            let node = Node::file_without_value(Some(lock));
            self.nodes.insert(path.clone(), node);
            Ok(Undo::Put(path.clone(), None))
        }
    }

    /// create one node at a missing path
    ///
    /// The create needs an existing folder parent, a lock, and the value
    /// of a file. A create that names no kind creates a folder.
    fn create_node(&mut self, path: &Key, update: &NodeUpdate) -> Result<Undo, KvpError> {
        let name = path.as_str();
        let parent = match parent_path(name) {
            Some(parent) => parent,
            // the root node carries a node before every apply, so the
            // create under the root form cannot reach this step: the
            // fail-closed rejection names the parentless root form
            None => {
                return Err(KvpError::MissingParent {
                    path: name.to_string(),
                })
            }
        };
        let parent_key = match Key::try_from(parent.to_string()) {
            Ok(key) => key,
            // a parent string that fails the key rules fails closed
            Err(_) => {
                return Err(KvpError::MissingParent {
                    path: name.to_string(),
                })
            }
        };
        match self.nodes.get(&parent_key) {
            Some(node) if node.is_folder() => {}
            Some(_) => {
                return Err(KvpError::ParentNotFolder {
                    path: name.to_string(),
                })
            }
            None => {
                return Err(KvpError::MissingParent {
                    path: name.to_string(),
                })
            }
        }
        let lock = match update.lock.clone() {
            Some(lock) => lock,
            None => {
                return Err(KvpError::NodeWithoutLock {
                    path: name.to_string(),
                })
            }
        };
        // a create that names no kind creates a folder, so the kind the
        // file rules read resolves before they run
        let kind = update.kind.unwrap_or(NodeKind::Folder);
        if kind == NodeKind::File && update.value.is_none() {
            return Err(KvpError::FileWithoutValue {
                path: name.to_string(),
            });
        }
        if kind == NodeKind::Folder && update.value.is_some() {
            return Err(KvpError::FolderWithValue {
                path: name.to_string(),
            });
        }
        let node = match (kind, update.value.clone()) {
            (NodeKind::File, Some(value)) => Node::file(value, Some(lock)),
            _ => Node::folder(Some(lock)),
        };
        self.nodes.insert(path.clone(), node);
        Ok(Undo::Put(path.clone(), None))
    }

    /// run the delete rules for one canonical path
    ///
    /// A delete removes a file, or a folder that carries no children.
    /// The standing root and the standing entry reject the same way the
    /// reserved nodes reject.
    fn apply_delete(&mut self, path: &Key) -> Result<Undo, KvpError> {
        let name = path.as_str();
        if name == "/" || name == ENTRY_PATH || reserved_node_op(name) {
            return Err(KvpError::ReservedNodeOp {
                path: name.to_string(),
            });
        }
        // the deletes under the context prefix follow the ordinary
        // delete rules: no node ever reaches the prefix, so the delete
        // finds the missing path
        let children = match self.nodes.get(path) {
            Some(node) if node.is_folder() => self.child_count(name),
            Some(_) => 0,
            None => {
                return Err(KvpError::MissingPath {
                    path: name.to_string(),
                })
            }
        };
        if children > 0 {
            return Err(KvpError::NonEmptyFolderDelete {
                path: name.to_string(),
                children,
            });
        }
        match self.nodes.remove(path) {
            Some(node) => Ok(Undo::Remove(path.clone(), node)),
            None => Err(KvpError::MissingPath {
                path: name.to_string(),
            }),
        }
    }

    /// the direct children of one canonical folder path, in ascending
    /// byte order of the child path strings
    fn children_of(&self, folder: &str) -> Vec<&Key> {
        let mut children: Vec<&Key> = self
            .nodes
            .keys()
            .filter(|child| is_direct_child(folder, child))
            .collect();
        children.sort_by(|one, other| one.as_str().as_bytes().cmp(other.as_str().as_bytes()));
        children
    }

    /// the count of the direct children of one canonical folder path
    fn child_count(&self, folder: &str) -> usize {
        self.nodes
            .keys()
            .filter(|child| is_direct_child(folder, child))
            .count()
    }
}

/// whether one canonical path names a reserved node of the entry mapping
///
/// The op touches a reserved node when the path matches the name, and
/// when the path names a node under the name.
fn reserved_node_op(canonical: &str) -> bool {
    RESERVED_PATHS.iter().any(|reserved| {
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

/// drop one trailing separator from a name path, and keep the root intact
fn canonical_str(path: &str) -> &str {
    if path.len() > 1 {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    }
}

/// the canonical key of one name path: the path without the trailing
/// separator
fn canonical_key(path: &Key) -> Key {
    let stripped = canonical_str(path.as_str());
    if stripped.len() == path.as_str().len() {
        return path.clone();
    }
    match Key::try_from(stripped.to_string()) {
        Ok(key) => key,
        Err(_) => path.clone(),
    }
}

/// the parent name path of one canonical node path, and the root path for
/// the top-level names
///
/// Nothing for the root path itself: the root names no parent.
fn parent_path(name: &str) -> Option<&str> {
    if name == "/" {
        return None;
    }
    let cut = name.rfind('/')?;
    if cut == 0 {
        return Some("/");
    }
    Some(&name[..cut])
}

/// whether one stored key is one direct child of one canonical folder
/// path
///
/// The child name sits behind one separator boundary after the folder
/// path, and it carries no further boundary in its own name.
fn is_direct_child(folder: &str, child: &Key) -> bool {
    let child_path = child.as_str();
    // the root path carries its own separator, so its children start
    // right behind it and the boundary needs no separator read
    let rest = if folder == "/" {
        child_path.strip_prefix('/')
    } else {
        child_path
            .strip_prefix(folder)
            .and_then(|rest| rest.strip_prefix('/'))
    };
    match rest {
        Some(rest) => !rest.is_empty() && !rest.contains('/'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        is_direct_child, reserved_node_op, under_ctx_path, Kvp, OneTimePairs, RESERVED_PATHS,
    };
    use crate::error::KvpError;
    use crate::key::Key;
    use crate::node::{LockAddress, NodeKind, NodeUpdate};
    use crate::op::Op;
    use crate::types::{SeqNo, Version};
    use crate::{Entry, Value};
    use multi_hash::Multihash;
    use multi_util::{Varbytes, Varuint};
    use multi_vlad::Vlad;
    use std::collections::BTreeMap;

    /// the key of one name path
    fn key(path: &str) -> Key {
        Key::try_from(path.to_string()).unwrap()
    }

    /// the update op of one name path
    fn update(path: &str, update: NodeUpdate) -> Op {
        Op::Update(key(path), update)
    }

    /// the delete op of one name path
    fn delete(path: &str) -> Op {
        Op::Delete(key(path))
    }

    /// the lock address of one test seed
    fn lock(seed: u8) -> LockAddress {
        let mut seed_bytes = vec![seed];
        seed_bytes.extend_from_slice(b"kvp test lock");
        LockAddress::digest(&seed_bytes)
    }

    /// the string value of one test name
    fn value_text(text: &str) -> Value {
        Value::Str(text.to_string())
    }

    /// the file create op of one name path
    fn create_file(path: &str, seed: u8) -> Op {
        update(
            path,
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(value_text(path)),
                lock: Some(lock(seed)),
            },
        )
    }

    /// the folder create op of one name path
    fn create_folder(path: &str, seed: u8) -> Op {
        update(
            path,
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: None,
                lock: Some(lock(seed)),
            },
        )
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
            out.extend_from_slice(&Vec::from(Varbytes::new(key_material)));
            out.extend_from_slice(&Vec::from(Varuint(u64::try_from(positions.len()).unwrap())));
            positions.sort_unstable();
            for position in positions {
                out.extend_from_slice(&Vec::from(Varuint(position)));
            }
        }
        out
    }

    /// one entry with the ops: the entry fields carry their in-memory
    /// defaults, and the apply of the node store reads the ops alone
    fn entry_with_ops(ops: &[Op]) -> Entry {
        Entry {
            version: Version::CURRENT,
            vlad: Vlad::default(),
            prev: Vec::new(),
            lipmaa: Vec::new(),
            seqno: SeqNo::FIRST,
            ops: ops.to_vec(),
            locks: Vec::new(),
            proofs: BTreeMap::new(),
            address: Multihash::default(),
        }
    }

    #[test]
    fn test_new_carries_the_standing_root() {
        let kvp = Kvp::new();
        assert_eq!(kvp, Kvp::default());
        let root = key("/");
        assert!(kvp.node(&root).map_or(false, |node| node.is_folder()));
        assert_eq!(kvp.node_lock(&root), None);
        assert_eq!(kvp.get_value(&root), None);
        assert!(!kvp.is_empty());
        assert_eq!(kvp.undo_len(), 0);
        assert_eq!(kvp.iter().count(), 1);
        // the standing root carries no lock
        assert!(kvp
            .node(&root)
            .map(|node| matches!(node.lock(), None))
            .unwrap_or(false));
        // the entries of the reserved list answer the path rules
        assert!(reserved_node_op(&RESERVED_PATHS[0].to_string()));
        assert!(under_ctx_path("/ctx"));
        assert!(under_ctx_path("/ctx/one"));
        assert!(!under_ctx_path("/ctxx"));
    }

    #[test]
    fn test_reserved_node_ops_reject() {
        // edge 16: any op on a reserved node rejects, on the exact name
        // and on the nodes under it
        let mut kvp = Kvp::new();
        for reserved in RESERVED_PATHS {
            let child = format!("{reserved}/one");
            for path in [(*reserved).to_string(), child] {
                let op = update(
                    &path,
                    NodeUpdate {
                        kind: Some(NodeKind::File),
                        value: Some(value_text("one")),
                        lock: Some(lock(1)),
                    },
                );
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
        // the store stays unchanged
        assert_eq!(kvp.iter().count(), 1);
    }

    #[test]
    fn test_delete_of_root_and_entry_reject() {
        // edge 16: a delete of the standing root and of the standing
        // entry rejects as a reserved node op
        for path in ["/", "/entry"] {
            let mut kvp;
            if path == "/entry" {
                kvp = Kvp::new();
                kvp.apply_op(&update(
                    path,
                    NodeUpdate {
                        kind: None,
                        value: None,
                        lock: Some(lock(1)),
                    },
                ))
                .unwrap();
            } else {
                kvp = Kvp::new();
            }
            assert!(matches!(
                kvp.apply_op(&delete(path)),
                Err(KvpError::ReservedNodeOp { .. })
            ));
            assert!(kvp.node(&key(path)).is_some());
        }
    }

    #[test]
    fn test_root_update_follows_the_ordinary_rules() {
        // edge 16: an update on the root is an ordinary existing-node
        // update, not a reserved node op
        let mut kvp = Kvp::new();
        let bound = update(
            "/",
            NodeUpdate {
                kind: None,
                value: None,
                lock: Some(lock(1)),
            },
        );
        kvp.apply_op(&bound).unwrap();
        assert!(kvp
            .node(&key("/"))
            .map_or(false, |node| node.is_folder() && node.lock().is_some()));
        // a folder with a value rejects
        let with_value = update(
            "/",
            NodeUpdate {
                kind: None,
                value: Some(value_text("no")),
                lock: None,
            },
        );
        assert!(matches!(
            kvp.apply_op(&with_value),
            Err(KvpError::FolderWithValue { path }) if path == "/"
        ));
        // a kind change rejects
        let kind_change = update(
            "/",
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: None,
                lock: None,
            },
        );
        assert!(matches!(
            kvp.apply_op(&kind_change),
            Err(KvpError::KindChange { path }) if path == "/"
        ));
    }

    #[test]
    fn test_ctx_ops_reject() {
        // edge 16: a create under the /ctx prefix rejects as an op under
        // the context prefix, on the exact and on the deeper form
        let mut kvp = Kvp::new();
        let create = update(
            "/ctx/one",
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(value_text("one")),
                lock: Some(lock(1)),
            },
        );
        assert!(matches!(
            kvp.apply_op(&create),
            Err(KvpError::UnderCtx { path }) if path == "/ctx/one"
        ));
        // the op on the prefix name itself rejects the same way
        let on_name = create_folder("/ctx", 2);
        assert!(matches!(
            kvp.apply_op(&on_name),
            Err(KvpError::UnderCtx { path }) if path == "/ctx"
        ));
        // the deletes follow the ordinary rules and find no node
        assert!(matches!(
            kvp.apply_op(&delete("/ctx/one")),
            Err(KvpError::MissingPath { path }) if path == "/ctx/one"
        ));
    }

    #[test]
    fn test_create_file_and_folder() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&create_file("/one", 1)).unwrap();
        let node = kvp.node(&key("/one")).unwrap().clone();
        assert!(node.is_file());
        assert_eq!(node.value(), Some(&value_text("/one")));
        assert_eq!(node.lock(), Some(&lock(1)));
        // the folder create stores the node at the path without the
        // trailing separator
        kvp.apply_op(&create_folder("/group/", 2)).unwrap();
        assert!(kvp.node(&key("/group")).unwrap().is_folder());
        assert!(kvp
            .node(&key("/group"))
            .map_or(false, |node| node.is_folder()));
        // a create that names no kind creates a folder
        let bare_folder = update(
            "/other",
            NodeUpdate {
                kind: None,
                value: None,
                lock: Some(lock(3)),
            },
        );
        kvp.apply_op(&bare_folder).unwrap();
        assert!(kvp
            .node(&key("/other"))
            .map_or(false, |node| node.is_folder()));
        // a folder create with a value rejects
        let folder_value = update(
            "/wrong",
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: Some(value_text("no")),
                lock: Some(lock(4)),
            },
        );
        assert!(matches!(
            kvp.apply_op(&folder_value),
            Err(KvpError::FolderWithValue { path }) if path == "/wrong"
        ));
    }

    #[test]
    fn test_create_rejects_missing_parent() {
        // edge 17: a create under a missing parent rejects, on the
        // deeper and on the shallower form
        let mut kvp = Kvp::new();
        for path in ["/a/b/c", "/a/b"] {
            assert!(matches!(
                kvp.apply_op(&create_file(path, 1)),
                Err(KvpError::MissingParent { path: missing }) if missing == path
            ));
        }
        // a top-level create rides the standing root, which every store
        // carries
        kvp.apply_op(&create_file("/a", 1)).unwrap();
        // a missing parent deeper in the tree rejects before the node
        // rules read it
        let deep = op_create("/top/middle/low");
        assert!(matches!(
            kvp.apply_op(&deep),
            Err(KvpError::MissingParent { path: missing }) if missing == "/top/middle/low"
        ));
    }

    /// the create of one middle path that carries no parent chain
    fn op_create(path: &str) -> Op {
        update(
            path,
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: None,
                lock: Some(lock(9)),
            },
        )
    }

    #[test]
    fn test_create_rejects_parent_not_folder() {
        // edge 17: a create under a file rejects
        let mut kvp = Kvp::new();
        kvp.apply_op(&create_file("/one", 1)).unwrap();
        let under_file = update(
            "/one/child",
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(value_text("child")),
                lock: Some(lock(2)),
            },
        );
        assert!(matches!(
            kvp.apply_op(&under_file),
            Err(KvpError::ParentNotFolder { path }) if path == "/one/child"
        ));
        // the file keep its own content
        assert!(kvp.node(&key("/one")).map_or(false, |node| node.is_file()));
    }

    #[test]
    fn test_create_rejects_without_lock() {
        // edge 18: a created node without a lock rejects
        let mut kvp = Kvp::new();
        let file_without_lock = update(
            "/one",
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(value_text("one")),
                lock: None,
            },
        );
        assert!(matches!(
            kvp.apply_op(&file_without_lock),
            Err(KvpError::NodeWithoutLock { path }) if path == "/one"
        ));
        // a bare update with no fields creates nothing
        assert!(matches!(
            kvp.apply_op(&update("/bare", NodeUpdate::EMPTY)),
            Err(KvpError::NodeWithoutLock { path }) if path == "/bare"
        ));
    }

    #[test]
    fn test_create_rejects_file_without_value() {
        // edge 18: a created file without a value rejects
        let mut kvp = Kvp::new();
        let file_without_value = update(
            "/one",
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: None,
                lock: Some(lock(1)),
            },
        );
        assert!(matches!(
            kvp.apply_op(&file_without_value),
            Err(KvpError::FileWithoutValue { path }) if path == "/one"
        ));
    }

    #[test]
    fn test_update_on_existing_node() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&create_file("/one", 1)).unwrap();
        // a value update carries no kind and no lock, and it keeps both
        let set_value = update(
            "/one",
            NodeUpdate {
                kind: None,
                value: Some(value_text("two")),
                lock: None,
            },
        );
        kvp.apply_op(&set_value).unwrap();
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("two")));
        assert_eq!(kvp.node_lock(&key("/one")), Some(&lock(1)));
        // a lock update keeps the value
        let rebind = update(
            "/one",
            NodeUpdate {
                kind: None,
                value: None,
                lock: Some(lock(2)),
            },
        );
        kvp.apply_op(&rebind).unwrap();
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("two")));
        assert_eq!(kvp.node_lock(&key("/one")), Some(&lock(2)));
        // an update that carries no field keeps the whole content
        let absent = update("/one", NodeUpdate::EMPTY);
        kvp.apply_op(&absent).unwrap();
        assert_eq!(kvp.get_value(&key("/one")), Some(&value_text("two")));
        assert_eq!(kvp.node_lock(&key("/one")), Some(&lock(2)));
        // a kind change rejects
        let kind_change = update(
            "/one",
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: None,
                lock: None,
            },
        );
        assert!(matches!(
            kvp.apply_op(&kind_change),
            Err(KvpError::KindChange { path }) if path == "/one"
        ));
        // a folder with a value rejects
        kvp.apply_op(&create_folder("/group", 3)).unwrap();
        let folder_value = update(
            "/group",
            NodeUpdate {
                kind: None,
                value: Some(value_text("no")),
                lock: None,
            },
        );
        assert!(matches!(
            kvp.apply_op(&folder_value),
            Err(KvpError::FolderWithValue { path }) if path == "/group"
        ));
    }

    #[test]
    fn test_delete_rules() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&create_file("/one", 1)).unwrap();
        // the delete of a file removes the node
        kvp.apply_op(&delete("/one")).unwrap();
        assert_eq!(kvp.node(&key("/one")), None);
        // the delete of a missing path rejects
        assert!(matches!(
            kvp.apply_op(&delete("/one")),
            Err(KvpError::MissingPath { path }) if path == "/one"
        ));
        // the delete of a folder without children removes it
        kvp.apply_op(&create_folder("/group/", 2)).unwrap();
        kvp.apply_op(&delete("/group")).unwrap();
        assert_eq!(kvp.node(&key("/group")), None);
        // the delete of a folder with children names the child count
        kvp.apply_op(&create_folder("/group", 3)).unwrap();
        kvp.apply_op(&create_file("/group/one", 4)).unwrap();
        kvp.apply_op(&create_folder("/group/middle/", 5)).unwrap();
        assert!(matches!(
            kvp.apply_op(&delete("/group")),
            Err(KvpError::NonEmptyFolderDelete { path, children }) if path == "/group" && children == 2
        ));
        // the direct children count alone gates the delete: the folder
        // under the folder carries no weight
        kvp.apply_op(&create_file("/group/middle/two", 6)).unwrap();
        assert!(matches!(
            kvp.apply_op(&delete("/group")),
            Err(KvpError::NonEmptyFolderDelete { children, .. }) if children == 2
        ));
    }

    #[test]
    fn test_entry_create_and_update() {
        // edge 16: the create, the value update, and the lock-only
        // update of the standing entry path
        let mut kvp = Kvp::new();
        // the create takes the lock alone
        kvp.apply_op(&update(
            "/entry",
            NodeUpdate {
                kind: None,
                value: None,
                lock: Some(lock(1)),
            },
        ))
        .unwrap();
        // the store carries the node of the created entry, and nothing
        // else beyond the standing root
        let created = kvp.node(&key("/entry")).unwrap();
        assert!(created.is_file());
        // the entry value is virtual: the store carries the lock alone
        assert_eq!(created.value(), None);
        assert_eq!(kvp.get_value(&key("/entry")), None);
        assert_eq!(kvp.node_lock(&key("/entry")), Some(&lock(1)));
        // the create ignores the kind the update carries
        let mut kvp2 = Kvp::new();
        kvp2.apply_op(&update(
            "/entry",
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: Some(value_text("ignored")),
                lock: Some(lock(2)),
            },
        ))
        .unwrap();
        assert!(kvp2
            .node(&key("/entry"))
            .map_or(false, |node| node.is_file()));
        assert_eq!(kvp2.get_value(&key("/entry")), None);
        // the create without a lock rejects
        let mut kvp3 = Kvp::new();
        assert!(matches!(
            kvp3.apply_op(&update("/entry", NodeUpdate::EMPTY)),
            Err(KvpError::NodeWithoutLock { path }) if path == "/entry"
        ));
        // the lock-only update rebinds the entry lock
        let rebind = update(
            "/entry",
            NodeUpdate {
                kind: None,
                value: None,
                lock: Some(lock(3)),
            },
        );
        kvp.apply_op(&rebind).unwrap();
        assert_eq!(kvp.node_lock(&key("/entry")), Some(&lock(3)));
        // an update that carries a kind rejects
        let with_kind = update(
            "/entry",
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: None,
                lock: None,
            },
        );
        assert!(matches!(
            kvp.apply_op(&with_kind),
            Err(KvpError::EntryNotLockOnly { path }) if path == "/entry"
        ));
        // an update that carries a value rejects
        let with_value = update(
            "/entry",
            NodeUpdate {
                kind: None,
                value: Some(value_text("no")),
                lock: None,
            },
        );
        assert!(matches!(
            kvp.apply_op(&with_value),
            Err(KvpError::EntryNotLockOnly { path }) if path == "/entry"
        ));
    }

    #[test]
    fn test_undo_of_one_op() {
        let mut kvp = Kvp::new();
        let op = create_file("/one", 1);
        kvp.apply_op(&op).unwrap();
        assert_eq!(kvp.undo_len(), 1);
        assert!(kvp.node(&key("/one")).map_or(false, |node| node.is_file()));
        // the rewind restores the prior state: the node with no key
        let rewound = kvp.undo_entry().unwrap();
        assert_eq!(rewound, Some(()));
        assert_eq!(kvp.node(&key("/one")), None);
        assert_eq!(kvp.undo_len(), 0);
        // the next rewind carries nothing to rewind
        assert_eq!(kvp.undo_entry().unwrap(), None);
    }

    #[test]
    fn test_undo_restores_the_exact_prior_state() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&create_file("/one", 1)).unwrap();
        kvp.apply_op(&create_folder("/group", 2)).unwrap();
        let prior = kvp.clone();
        // the entry creates a node, changes a node, and deletes a node
        let ops = [
            create_file("/two", 3),
            update(
                "/one",
                NodeUpdate {
                    kind: None,
                    value: Some(value_text("three")),
                    lock: Some(lock(4)),
                },
            ),
            delete("/group"),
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
        let ops = [create_file("/one", 1), op_create("/one/child")];
        let partial = entry_with_ops(&ops);
        assert!(kvp.apply_entry_ops(&partial).is_err());
        // the batch of the partial apply sits on the undo stack
        assert_eq!(kvp.undo_len(), 1);
        assert!(kvp.node(&key("/one")).is_some());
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
        // the rewind of the empty batch carries the node store back,
        // and the rewind consumes its batch
        let prior_nodes = kvp.nodes.clone();
        kvp.undo_entry().unwrap();
        assert_eq!(kvp.nodes, prior_nodes);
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
    fn test_children_reads() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&create_folder("/group", 1)).unwrap();
        kvp.apply_op(&create_file("/group/three", 2)).unwrap();
        kvp.apply_op(&create_folder("/group/middle/", 3)).unwrap();
        kvp.apply_op(&create_file("/group/middle/inner", 4))
            .unwrap();
        kvp.apply_op(&create_file("/single", 5)).unwrap();
        // the direct children of a folder, in ascending byte order
        let children = kvp.get_children(&key("/group")).unwrap();
        let names: Vec<String> = children
            .iter()
            .map(|child| child.as_str().to_string())
            .collect();
        assert_eq!(
            names,
            vec!["/group/middle".to_string(), "/group/three".to_string()]
        );
        // the grandchildren stay out of the direct child read
        assert_eq!(children.len(), 2);
        // the read of a file and of a missing path carries nothing
        assert_eq!(kvp.get_children(&key("/group/three")), None);
        assert_eq!(kvp.get_children(&key("/missing")), None);
        // the children of the standing root, in ascending byte order
        let root_children = kvp.root().unwrap();
        let root_names: Vec<String> = root_children
            .iter()
            .map(|child| child.as_str().to_string())
            .collect();
        assert_eq!(
            root_names,
            vec!["/group".to_string(), "/single".to_string()]
        );
        // the child rule reads direct children alone
        assert!(is_direct_child("/", &key("/single")));
        assert!(!is_direct_child("/", &key("/group/one")));
        assert!(!is_direct_child("/group", &key("/single")));
        assert!(!is_direct_child("/group", &key("/group")));
        // a file node reads its value, and a folder node reads no value
        assert_eq!(kvp.get_value(&key("/single")), Some(&value_text("/single")));
        assert_eq!(kvp.get_value(&key("/group")), None);
    }

    #[test]
    fn test_iter_reports_the_stored_nodes() {
        let mut kvp = Kvp::new();
        kvp.apply_op(&create_file("/two", 1)).unwrap();
        kvp.apply_op(&create_file("/one", 2)).unwrap();
        // the iterator walks the stored paths in ascending path order
        let paths: Vec<String> = kvp
            .iter()
            .map(|(path, _)| path.as_str().to_string())
            .collect();
        assert_eq!(
            paths,
            vec!["/".to_string(), "/one".to_string(), "/two".to_string()]
        );
        assert_eq!(kvp.iter().count(), 3);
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
    fn test_one_time_pairs_export_round_trips() {
        // the export of a grown record parses back to the same record,
        // and the empty record exports as the empty count
        let mut pairs = OneTimePairs::new();
        pairs.insert(&[1u8; 4], 0);
        pairs.insert(&[2u8; 4], 1);
        pairs.insert(&[2u8; 4], 7);
        let record = pairs.export();
        assert_eq!(OneTimePairs::parse(&record).unwrap(), pairs);
        assert_eq!(
            OneTimePairs::parse(&OneTimePairs::new().export()).unwrap(),
            OneTimePairs::new()
        );
    }
}
