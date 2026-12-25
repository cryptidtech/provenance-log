// SPDX-License-Identifier: Apache-2.0

//! The lock bindings and the proof names of an entry
//!
//! An entry carries one [`LockBinding`] per name-path-scoped verifier
//! container. The binding list of the entry is the full binding set of
//! the log after the entry, in ascending path order, and the decision
//! rule of the acceptance gate ([`crate::proposal`]) evaluates the runs
//! the bindings of the previous list govern.
//!
//! The proof data of the runs sits in the proofs map of the entry, keyed
//! by one validated [`ProofName`]. The names use indexes, not paths, so
//! no name needs escaping, and one name form covers every run the
//! decision rule evaluates.
//!
//! A grant is a lock whose verifier transcript carries at least one
//! signature, threshold, or possession check ([`is_grant`](crate::lock::is_grant)). The binding
//! at `/` must be a grant, so every collection of the decision rule
//! holds one.

use crate::Error;
use crate::error::EntryError;
use crate::key::Key;
use crate::proof::Multiproof;
use std::fmt;

/// the instruction tags whose presence makes a verifier transcript a
/// grant
///
/// A grant is a lock whose verifier transcript holds at least one
/// combined-signature, detached-signature, threshold, or possession
/// check: one instruction of the tags of
/// [`LockInstruction::CheckCombinedSignature`](crate::engine::LockInstruction::CheckCombinedSignature),
/// [`LockInstruction::CheckCombinedSignatureVerify`](crate::engine::LockInstruction::CheckCombinedSignatureVerify),
/// [`LockInstruction::CheckDetachedSignature`](crate::engine::LockInstruction::CheckDetachedSignature),
/// [`LockInstruction::CheckDetachedSignatureVerify`](crate::engine::LockInstruction::CheckDetachedSignatureVerify),
/// [`LockInstruction::CheckThreshold`](crate::engine::LockInstruction::CheckThreshold),
/// [`LockInstruction::CheckThresholdVerify`](crate::engine::LockInstruction::CheckThresholdVerify), or
/// [`LockInstruction::CheckPossessionVerify`](crate::engine::LockInstruction::CheckPossessionVerify).
pub const GRANT_TAGS: [u64; 7] = [12, 13, 14, 15, 26, 27, 30];

/// whether the verifier transcript of one lock carries at least one
/// grant instruction
///
/// The decision rule of the acceptance gate holds every binding of a
/// collection to carry a grant, and the binding at `/` is a grant on the
/// same rule.
#[must_use]
pub fn is_grant(lock: &Multiproof) -> bool {
    lock.verifier_transcript()
        .instructions()
        .iter()
        .any(|instruction| GRANT_TAGS.contains(&instruction.tag()))
}

/// one name-path-scoped verifier container of the binding list of an
/// entry
///
/// The binding carries the path the container governs and the container
/// itself. A binding path is one leaf path, which governs the value at
/// the path, or one branch path (with the trailing separator), which
/// governs the whole subtree under the folder. The reserved names and
/// their subtrees and the `/ctx` prefix of the run state take no
/// binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockBinding {
    /// the name path the container governs
    path: Key,
    /// the verifier container of the binding
    lock: Multiproof,
}

impl LockBinding {
    /// the binding on one name path
    ///
    /// The path rejects when it names a reserved node of the entry
    /// mapping or a path under the `/ctx` prefix of the run state.
    ///
    /// # Errors
    ///
    /// Reports [`EntryError::ReservedBindingPath`] for a reserved
    /// binding path.
    pub fn new(path: Key, lock: Multiproof) -> Result<Self, Error> {
        if binding_path_reserved(&path) {
            return Err(EntryError::ReservedBindingPath {
                path: path.to_string(),
            }
            .into());
        }
        Ok(Self { path, lock })
    }

    /// the name path the binding governs
    #[must_use]
    pub fn path(&self) -> &Key {
        &self.path
    }

    /// the verifier container of the binding
    #[must_use]
    pub fn lock(&self) -> &Multiproof {
        &self.lock
    }

    /// the canonical form of one binding list: sorted by path, one
    /// binding per path
    ///
    /// The canonical list of an entry encodes in ascending path order,
    /// and the decode of the wire accepts only the ascending order.
    ///
    /// # Errors
    ///
    /// Reports [`EntryError::DuplicateBindingPath`] when two bindings
    /// carry one path.
    pub fn canonical(bindings: Vec<Self>) -> Result<Vec<Self>, Error> {
        let mut sorted = bindings;
        sorted.sort_by(|one, other| one.path.cmp(&other.path));
        let mut previous: Option<&Key> = None;
        for binding in &sorted {
            if previous.is_some_and(|prior| prior == &binding.path) {
                return Err(EntryError::DuplicateBindingPath {
                    path: binding.path.to_string(),
                }
                .into());
            }
            previous = Some(&binding.path);
        }
        Ok(sorted)
    }
}

/// whether one binding path names a reserved node of the entry mapping
///
/// The binding path rejects on the exact reserved name, on a path under
/// one reserved name, and on the `/ctx` prefix of the run state with its
/// subtree.
#[must_use]
pub fn binding_path_reserved(path: &Key) -> bool {
    let name = path.as_str();
    crate::pairs::RESERVED_PATHS.iter().any(|reserved| {
        name == *reserved
            || (name.len() > reserved.len()
                && name.starts_with(*reserved)
                && name.as_bytes()[reserved.len()] == b'/')
    }) || name == crate::pairs::CTX_PREFIX
        || (name.len() > crate::pairs::CTX_PREFIX.len()
            && name.starts_with(crate::pairs::CTX_PREFIX)
            && name.as_bytes()[crate::pairs::CTX_PREFIX.len()] == b'/')
}

/// the validated name of one proof of the proofs map of an entry
///
/// A proof name takes one of five forms, and each decimal index in a
/// name is a count with no leading zero:
///
/// - `entry`: the run of the binding at `/` over the entry.
/// - `vlad`: the combined identity commit of the VLAD, which the genesis
///   entry alone carries: the one-time signature whose digest the VLAD
///   names, over the genesis lock the VLAD carries.
/// - `op/<i>/lock/<j>`: the run of binding `j` of the previous binding
///   list for op `i`. The run of the binding at `/keys` checks the
///   possession of the key the op publishes.
/// - `bind/<k>/lock/<j>`: the run of previous binding `j` for the added
///   or replaced binding `k` of the new list.
/// - `unbind/<k>/lock/<j>`: the run of previous binding `j` for the
///   removed binding `k` of the previous list.
///
/// The order of the names is the plain string order of the canonical
/// forms, so the proofs map of the wire encodes in ascending order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProofName(String);

impl ProofName {
    /// the name of the authorization run of the binding at `/`
    #[must_use]
    pub fn entry() -> Self {
        Self(String::from("entry"))
    }

    /// the name of the identity commit of the VLAD, which the genesis
    /// entry alone carries
    #[must_use]
    pub fn vlad() -> Self {
        Self(String::from("vlad"))
    }

    /// the name of the run of previous binding `j` for op `i`
    #[must_use]
    pub fn op_lock(op: usize, binding: usize) -> Self {
        Self(format!("op/{op}/lock/{binding}"))
    }

    /// the name of the run of previous binding `j` for the added or
    /// replaced binding `k` of the new list
    #[must_use]
    pub fn bind_lock(added: usize, binding: usize) -> Self {
        Self(format!("bind/{added}/lock/{binding}"))
    }

    /// the name of the run of previous binding `j` for the removed
    /// binding `k` of the previous list
    #[must_use]
    pub fn unbind_lock(removed: usize, binding: usize) -> Self {
        Self(format!("unbind/{removed}/lock/{binding}"))
    }

    /// the canonical string form of the name
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// the op index of an op-scoped name, and nothing on the other forms
    #[must_use]
    pub fn op_index(&self) -> Option<usize> {
        match self.segments().as_slice() {
            ["op", op, "lock", _] => index_ok(op).ok(),
            _ => None,
        }
    }

    /// the added binding index of a bind name, and nothing on the other
    /// forms
    #[must_use]
    pub fn bind_index(&self) -> Option<usize> {
        match self.segments().as_slice() {
            ["bind", added, "lock", _] => index_ok(added).ok(),
            _ => None,
        }
    }

    /// the removed binding index of an unbind name, and nothing on the
    /// other forms
    #[must_use]
    pub fn unbind_index(&self) -> Option<usize> {
        match self.segments().as_slice() {
            ["unbind", removed, "lock", _] => index_ok(removed).ok(),
            _ => None,
        }
    }

    /// the canonical segments of the name form
    fn segments(&self) -> Vec<&str> {
        self.0.split('/').collect()
    }

    /// the validated proof name of one canonical string form
    ///
    /// The form must name one proof-name form of the set, and each index
    /// in a form must be a decimal count with no leading zero.
    ///
    /// # Errors
    ///
    /// Reports [`ProofNameError`] when the form names no form of the
    /// set, or when one index of the form rejects.
    pub fn parse(form: &str) -> Result<Self, ProofNameError> {
        if form.is_empty() {
            return Err(ProofNameError::Empty);
        }
        let segments: Vec<&str> = form.split('/').collect();
        match segments.as_slice() {
            ["entry"] => Ok(Self::entry()),
            ["vlad"] => Ok(Self::vlad()),
            ["op", op, "lock", binding] => {
                Ok(Self::op_lock(index_of(op, form)?, index_of(binding, form)?))
            }
            ["bind", added, "lock", binding] => Ok(Self::bind_lock(
                index_of(added, form)?,
                index_of(binding, form)?,
            )),
            ["unbind", removed, "lock", binding] => Ok(Self::unbind_lock(
                index_of(removed, form)?,
                index_of(binding, form)?,
            )),
            _ => Err(ProofNameError::UnknownForm(form.to_string())),
        }
    }
}

impl fmt::Display for ProofName {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// the rejection of one proof-name form
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProofNameError {
    /// the proof name is empty
    #[error("the proof name is empty")]
    Empty,
    /// the proof name names no form of the proof-name set
    #[error("the proof name {0:?} names no form of the proof-name set")]
    UnknownForm(String),
    /// one index of the form is not a decimal count without a leading
    /// zero
    #[error("the proof name {0:?} carries an index that is not a decimal count: {1:?}")]
    InvalidIndex(String, String),
}

/// one decimal index of a proof-name form, without a leading zero
fn index_of(text: &str, form: &str) -> Result<usize, ProofNameError> {
    index_ok(text).map_err(|_| ProofNameError::InvalidIndex(form.to_string(), text.to_string()))
}

/// the index value of one decimal text of the proof-name rules
fn index_ok(text: &str) -> Result<usize, ProofNameError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ProofNameError::UnknownForm(text.to_string()));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(ProofNameError::UnknownForm(text.to_string()));
    }
    text.parse::<usize>()
        .map_err(|_| ProofNameError::UnknownForm(text.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{
        LockBinding, ProofName, ProofNameError, binding_path_reserved, index_of, is_grant,
    };
    use crate::engine::LockInstruction;
    use crate::error::EntryError;
    use crate::key::Key;
    use crate::proof::{Family, Multiproof, Purpose};
    use multi_proof::{Builder, PublicValue};
    use multi_trait::EncodeIntoBuffer;
    use multi_transcript::ValueIndex;

    /// the varuint bytes of one small number, for the hand-built frames
    fn varint(number: u8) -> Vec<u8> {
        let mut out = Vec::new();
        number.encode_into_buffer(&mut out);
        out
    }

    /// one small container of the log purpose, for the grant checks
    fn container(instructions: Vec<LockInstruction>) -> Multiproof {
        Builder::<Purpose, Family, crate::engine::PlogEngine>::engine(
            Purpose::EventAuthorization,
            Family::Signature,
        )
        .public_values(vec![
            PublicValue::Bytes(b"one".to_vec()),
            PublicValue::Bytes(b"two".to_vec()),
        ])
        .verifier(instructions)
        .try_build()
        .expect("the test container compiles")
    }

    /// the check program of one plain test container: two pushed values
    /// and the equality check the verifier role ends with
    fn pushes() -> Vec<LockInstruction> {
        vec![
            LockInstruction::Push(ValueIndex::new(0)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::CheckEqVerify,
        ]
    }

    /// seven pushed values, the operands of one threshold check of a
    /// two-of-three pairing
    fn threshold_pushes() -> Vec<LockInstruction> {
        let push = LockInstruction::Push(ValueIndex::new(0));
        Vec::from([push; 7])
    }

    #[test]
    fn test_grant_forms() {
        let grant = vec![
            LockInstruction::Push(ValueIndex::new(0)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::CheckDetachedSignature,
        ];
        let (check, signers) =
            multi_transcript::ThresholdMinimum::pair(2, 3).expect("the pair builds");
        let mut threshold = threshold_pushes();
        threshold.push(LockInstruction::CheckThreshold(check, signers));
        threshold.extend(threshold_pushes());
        threshold.push(LockInstruction::CheckThresholdVerify(check, signers));
        assert!(is_grant(&container(grant)));
        assert!(!is_grant(&container(pushes())));
        assert!(is_grant(&container(threshold)));
    }

    #[test]
    fn test_possession_grant_form() {
        let grant = vec![
            LockInstruction::Push(ValueIndex::new(0)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::Push(ValueIndex::new(1)),
            LockInstruction::CheckPossessionVerify,
        ];
        let lock = container(grant);
        assert!(is_grant(&lock));
    }

    #[test]
    fn test_binding_new_and_accessors() {
        let path = Key::try_from("/keys/").expect("the path builds");
        let lock = container(pushes());
        let binding = LockBinding::new(path.clone(), lock.clone()).expect("the binding builds");
        assert_eq!(binding.path(), &path);
        assert_eq!(binding.lock(), &lock);
    }

    #[test]
    fn test_binding_new_rejects_reserved_paths() {
        let lock = container(pushes());
        for path in ["/version", "/version/one", "/ctx", "/ctx/one", "/seqno"] {
            let path = Key::try_from(path).expect("the path builds");
            let why = LockBinding::new(path, lock.clone()).unwrap_err();
            assert!(
                matches!(
                    why,
                    crate::Error::Entry(EntryError::ReservedBindingPath { .. })
                ),
                "the reserved path rejects"
            );
        }
        // the forms of the reserved rule
        assert!(binding_path_reserved(
            &Key::try_from("/locks/").expect("the path builds")
        ));
        assert!(
            !binding_path_reserved(&Key::try_from("/").expect("the path builds")),
            "the root takes the standing binding"
        );
        assert!(!binding_path_reserved(
            &Key::try_from("/keys/primary").expect("the path builds")
        ));
    }

    #[test]
    fn test_canonical_sorts_and_rejects_duplicates() {
        let lock = container(pushes());
        let one = LockBinding::new(Key::try_from("/b/").unwrap(), lock.clone()).unwrap();
        let two = LockBinding::new(Key::try_from("/a/one").unwrap(), lock.clone()).unwrap();
        let canonical = LockBinding::canonical(vec![one.clone(), two.clone()]).unwrap();
        assert_eq!(
            canonical.iter().map(LockBinding::path).collect::<Vec<_>>(),
            vec![two.path(), one.path()],
            "the canonical list sorts by path"
        );
        // one binding per path
        let why = LockBinding::canonical(vec![one.clone(), one.clone()]).unwrap_err();
        assert!(matches!(
            why,
            crate::Error::Entry(EntryError::DuplicateBindingPath { .. })
        ));
    }

    /// the constructors of the names, in ascending string order
    #[test]
    fn test_name_constructors() {
        let names = vec![
            ProofName::bind_lock(0, 1),
            ProofName::entry(),
            ProofName::op_lock(0, 1),
            ProofName::unbind_lock(0, 1),
        ];
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "the canonical forms ascend");
        assert_eq!(ProofName::entry().as_str(), "entry");
        assert_eq!(ProofName::op_lock(3, 7).as_str(), "op/3/lock/7");
        assert_eq!(ProofName::bind_lock(5, 0).as_str(), "bind/5/lock/0");
        assert_eq!(ProofName::unbind_lock(1, 4).as_str(), "unbind/1/lock/4");
    }

    #[test]
    fn test_name_parse_forms() {
        for (form, expected) in [
            ("entry", ProofName::entry()),
            ("op/0/lock/1", ProofName::op_lock(0, 1)),
            ("op/12/lock/0", ProofName::op_lock(12, 0)),
            ("bind/1/lock/2", ProofName::bind_lock(1, 2)),
            ("unbind/3/lock/0", ProofName::unbind_lock(3, 0)),
        ] {
            assert_eq!(ProofName::parse(form).expect("the form parses"), expected);
        }
    }

    #[test]
    fn test_name_parse_rejects() {
        // one name with a leading zero, one name out of the forms, one
        // empty name, and one truncation each reject, and the possession
        // form the earlier wire carried rejects
        assert!(matches!(
            ProofName::parse("op/01/lock/1"),
            Err(ProofNameError::InvalidIndex(..))
        ));
        assert!(matches!(
            ProofName::parse("op/1/lock/00"),
            Err(ProofNameError::InvalidIndex(..))
        ));
        assert!(matches!(
            ProofName::parse("bind/0x/lock/1"),
            Err(ProofNameError::InvalidIndex(..))
        ));
        assert!(matches!(
            ProofName::parse("op/1/locks/1"),
            Err(ProofNameError::UnknownForm(..))
        ));
        assert!(matches!(
            ProofName::parse("op/1/possession"),
            Err(ProofNameError::UnknownForm(..))
        ));
        assert!(matches!(
            ProofName::parse("entry/"),
            Err(ProofNameError::UnknownForm(..))
        ));
        assert!(matches!(
            ProofName::parse("bind/1"),
            Err(ProofNameError::UnknownForm(..))
        ));
        assert!(matches!(ProofName::parse(""), Err(ProofNameError::Empty)));
    }

    #[test]
    fn test_name_index_accessors() {
        let op = ProofName::op_lock(5, 2);
        assert_eq!(op.op_index(), Some(5));
        assert_eq!(op.bind_index(), None);
        let bind = ProofName::bind_lock(3, 1);
        assert_eq!(bind.bind_index(), Some(3));
        assert_eq!(bind.op_index(), None);
        let unbind = ProofName::unbind_lock(6, 0);
        assert_eq!(unbind.unbind_index(), Some(6));
        assert_eq!(unbind.bind_index(), None);
        assert_eq!(ProofName::entry().op_index(), None);
        assert_eq!(ProofName::entry().unbind_index(), None);
    }

    #[test]
    fn test_index_of_rejects_the_bad_forms() {
        assert!(index_of("0", "form").is_ok());
        assert!(index_of("10", "form").is_ok());
        assert!(index_of("00", "form").is_err());
        assert!(index_of("01", "form").is_err());
        assert!(index_of("", "form").is_err());
        assert!(index_of("1x", "form").is_err());
        let varint = varint(1);
        assert_eq!(varint.len(), 1);
    }
}
