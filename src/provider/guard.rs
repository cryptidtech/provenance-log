// SPDX-License-Identifier: Apache-2.0

//! The one-time consumption ledger of the provider run
//!
//! A stateful one-time signing codec consumes one leaf per signature, and
//! the ledger backs every consumption one signature over a codec makes
//! inside one provider run. The ledger rejects a leaf index that the same
//! key already carries (`LeafViolation::Reuse`) and a leaf index below
//! the highest index the key carries (`LeafViolation::Regression`), the
//! two bookkeeping rules the stateful verification keeps:
//!
//! ```text
//! already recorded for the key          -> LeafViolation::Reuse
//! below the highest recorded for a key  -> LeafViolation::Regression
//! ```
//!
//! Both rules apply per key bytes: two signatures over two Multikey
//! encodings of one key hold one shared consumption record.
//!
//! The record rides the verify of the stateful signature: the ledger
//! takes the leaf the check named only after its verification passed,
//! so a failed verify leaves no position behind, and the ledger only
//! holds leaves a verified signature consumed. The stateless codecs
//! never touch the ledger.

use std::collections::{BTreeMap, BTreeSet};

/// the rejection a one-time leaf consumption earns from the ledger
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LeafViolation {
    /// the leaf index is already consumed for the key
    #[error("the leaf index is already consumed for this key")]
    Reuse(u64),

    /// the leaf index is below a leaf index the key already consumed
    #[error("the leaf index is below a consumed leaf of this key")]
    Regression(u64),
}

/// the one-time consumption ledger of one run
///
/// The ledger maps the per-key leaf sets the run consumed. The record
/// follows the cryptographic verify of a stateful signature, so the
/// ledger carries only entries a verified signature consumed.
#[derive(Debug, Default)]
pub struct SignStateGuard {
    /// per key bytes: the ascending set of leaf indexes the run backed
    /// for that key, so the highest backed index is the last element
    consumed: BTreeMap<Vec<u8>, BTreeSet<u64>>,
}

impl SignStateGuard {
    /// an empty ledger
    #[must_use]
    pub const fn new() -> Self {
        Self {
            consumed: BTreeMap::new(),
        }
    }

    /// record a leaf consumption for one key's bytes
    ///
    /// The ledger records the leaf index a verified signature consumed
    /// under the public key bytes the signature speaks for. One record
    /// per key is the reuse-rejection duty of the run: a second verified
    /// signature of the same stateful handle inside one run rejects
    /// here.
    ///
    /// # Errors
    ///
    /// Reports [`LeafViolation::Reuse`] when the ledger already recorded
    /// the index for the key, and [`LeafViolation::Regression`] when the
    /// index is not above the highest index recorded for the key. A
    /// rejected leaf is not recorded.
    pub(crate) fn record_leaf(&mut self, key: &[u8], leaf: u64) -> Result<(), LeafViolation> {
        let consumed = self.consumed.entry(key.to_vec()).or_default();
        if consumed.contains(&leaf) {
            return Err(LeafViolation::Reuse(leaf));
        }
        if consumed
            .iter()
            .next_back()
            .is_some_and(|&highest| leaf < highest)
        {
            return Err(LeafViolation::Regression(leaf));
        }
        consumed.insert(leaf);
        Ok(())
    }

    /// whether the key's bytes already carry a consumed leaf position
    ///
    /// The run applies this query before any comparison runs: a key whose
    /// bytes already carry the consumed one-time position is a reuse, and
    /// a reuse rejects before any further work.
    #[must_use]
    pub fn leaf_is_used(&self, key: &[u8], leaf: u64) -> bool {
        self.consumed
            .get(key)
            .is_some_and(|consumed| consumed.contains(&leaf))
    }

    /// the consumed leaf sets of the run, one ascending set per public
    /// key bytes, in ascending key order
    #[must_use]
    pub fn consumed(&self) -> &BTreeMap<Vec<u8>, BTreeSet<u64>> {
        &self.consumed
    }

    /// seed the ledger with one persisted leaf set of one key's bytes
    ///
    /// The seeded positions join the key's consumed set, so the run
    /// rejects a signature whose leaf the record already carries. The
    /// seed never removes a position.
    pub(crate) fn seed_leaf_set(&mut self, key: &[u8], positions: &BTreeSet<u64>) {
        self.consumed
            .entry(key.to_vec())
            .or_default()
            .extend(positions.iter().copied());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the key bytes the tests record under
    const KEY: &[u8] = &[0x01, 0x02, 0x03, 0x04];
    /// another key's bytes, for the isolation test
    const OTHER_KEY: &[u8] = &[0x05, 0x06, 0x07, 0x08];

    /// a leaf records once, and the consumed accessor reports it
    #[test]
    fn test_record_leaf_and_consumed_snapshot() {
        let mut ledger = SignStateGuard::new();
        ledger.record_leaf(KEY, 0).unwrap();
        ledger.record_leaf(KEY, 3).unwrap();
        ledger.record_leaf(OTHER_KEY, 1).unwrap();
        let snapshot = ledger.consumed();
        assert_eq!(
            snapshot
                .get(KEY)
                .map(|set| set.iter().copied().collect::<Vec<u64>>()),
            Some(vec![0, 3])
        );
        assert_eq!(
            snapshot
                .get(OTHER_KEY)
                .map(|set| set.iter().copied().collect::<Vec<u64>>()),
            Some(vec![1])
        );
        assert_eq!(snapshot.len(), 2);
    }

    /// a recorded leaf re-records as reuse, and a lower leaf re-records as
    /// regression. A rejected leaf is never recorded
    #[test]
    fn test_record_leaf_rejects_reuse_and_regression() {
        let mut ledger = SignStateGuard::new();
        ledger.record_leaf(KEY, 3).unwrap();
        assert_eq!(ledger.record_leaf(KEY, 3), Err(LeafViolation::Reuse(3)));
        assert_eq!(
            ledger.record_leaf(KEY, 1),
            Err(LeafViolation::Regression(1))
        );
        assert!(!ledger.leaf_is_used(KEY, 1));
        // a leaf above the highest recorded records fine
        ledger.record_leaf(KEY, 4).unwrap();
        assert!(ledger.leaf_is_used(KEY, 4));
    }

    /// two keys hold independent consumption records
    #[test]
    fn test_records_isolate_per_key() {
        let mut ledger = SignStateGuard::new();
        ledger.record_leaf(KEY, 5).unwrap();
        ledger.record_leaf(OTHER_KEY, 5).unwrap();
        assert!(ledger.leaf_is_used(KEY, 5));
        assert!(ledger.leaf_is_used(OTHER_KEY, 5));
        assert!(!ledger.leaf_is_used(KEY, 6));
        assert!(!ledger.leaf_is_used(OTHER_KEY, 6));
    }
}
