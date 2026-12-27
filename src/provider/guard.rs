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
//! The ledger holds the run's own consumption alone, beside the record
//! the run shares: the record the replay hands every run of a pass by
//! reference count, whose positions the run rejects like its own and
//! whose bytes it holds none of.
//!
//! The record rides the verify of the stateful signature: the ledger
//! takes the leaf the check named only after its verification passed,
//! so a failed verify leaves no position behind, and the ledger only
//! holds leaves a verified signature consumed. The stateless codecs
//! never touch the ledger.

use crate::pairs::OneTimePairs;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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
/// The ledger maps the per-key leaf sets the run consumed, over the
/// shared record the run reads: the map holds the positions the run
/// backs itself, and the shared record holds the positions the replay
/// threads across the entries and the runs of one entry, whose
/// positions the run rejects like its own. The record follows the
/// cryptographic verify of a stateful signature, so the ledger carries
/// only entries a verified signature consumed.
#[derive(Debug, Default)]
pub struct SignStateGuard {
    /// per key bytes: the ascending set of leaf indexes the run backed
    /// for that key, so the highest backed index is the last element
    consumed: BTreeMap<Vec<u8>, BTreeSet<u64>>,

    /// the shared one-time record the run reads, whose positions the
    /// run rejects beside its own and holds none of
    seed: Arc<OneTimePairs>,
}

impl SignStateGuard {
    /// an empty ledger over an empty shared record
    #[must_use]
    pub fn new() -> Self {
        Self {
            consumed: BTreeMap::new(),
            seed: Arc::new(OneTimePairs::new()),
        }
    }

    /// share the record the run reads
    ///
    /// The record joins the run by shared ownership: the run rejects a
    /// leaf position the record carries the way it rejects a position
    /// it backs itself, and the run's own ledger holds none of the
    /// record's positions.
    pub(crate) fn with_seed(&mut self, seed: Arc<OneTimePairs>) {
        self.seed = seed;
    }

    /// record the leaf positions the entry's earlier runs consumed
    ///
    /// The carried positions join the run's own ledger, so the run
    /// rejects a leaf position an earlier run of the entry consumed,
    /// exactly like a position the run backs itself.
    pub(crate) fn with_carry(&mut self, carry: &OneTimePairs) {
        for (key, positions) in carry.pairs() {
            self.consumed
                .entry(key.to_vec())
                .or_default()
                .extend(positions.iter().copied());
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
    /// Reports [`LeafViolation::Reuse`] when the ledger or the shared
    /// record already carries the index for the key, and
    /// [`LeafViolation::Regression`] when the index is not above the
    /// highest index either carries. A rejected leaf is not recorded.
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
        // the shared record the run reads beside its own ledger: the
        // same two rules run over the record's positions, so a leaf
        // position the pass seed carries rejects the way the run's own
        // positions reject
        let spent = self.seed.positions(key);
        if spent.is_some_and(|spent| spent.contains(&leaf)) {
            return Err(LeafViolation::Reuse(leaf));
        }
        if spent
            .and_then(|spent| spent.iter().next_back())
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
            || self
                .seed
                .positions(key)
                .is_some_and(|spent| spent.contains(&leaf))
    }

    /// the consumed leaf sets of the run, one ascending set per public
    /// key bytes, in ascending key order
    ///
    /// The sets carry the positions the run backs itself: the carry the
    /// run was built with and the leaves the run's checks and signs
    /// consumed. The shared record the run reads beside them stays out.
    #[must_use]
    pub fn consumed(&self) -> &BTreeMap<Vec<u8>, BTreeSet<u64>> {
        &self.consumed
    }

    /// the shared record the run reads
    #[must_use]
    pub(crate) fn seed(&self) -> &OneTimePairs {
        &self.seed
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

    /// a shared record the run was seeded over rejects like the run's
    /// own ledger: its positions reject as reuse, the positions below
    /// its highest reject as regression, and its positions stay out of
    /// the sets the run backs itself
    #[test]
    fn test_seed_positions_reject_like_the_run_s_own() {
        let mut ledger = SignStateGuard::new();
        let mut seed = OneTimePairs::new();
        seed.insert(KEY, 3);
        seed.insert(KEY, 5);
        ledger.with_seed(Arc::new(seed));
        // the seed's positions reject as reuse
        assert_eq!(ledger.record_leaf(KEY, 5), Err(LeafViolation::Reuse(5)));
        // the positions below the seed's highest reject as regression
        assert_eq!(
            ledger.record_leaf(KEY, 4),
            Err(LeafViolation::Regression(4))
        );
        // the leaf above the seed's highest backs fine, and the run's
        // own ledger carries it alone
        ledger.record_leaf(KEY, 7).unwrap();
        assert_eq!(ledger.consumed().get(KEY).map(BTreeSet::len), Some(1));
        assert!(ledger.leaf_is_used(KEY, 5));
        assert!(ledger.leaf_is_used(KEY, 7));
        // a seed position stays out of the run's own ledger
        assert!(
            !ledger
                .consumed()
                .get(KEY)
                .is_some_and(|set| set.contains(&5))
        );
        // another key's record reads beside the first key's
        assert!(!ledger.leaf_is_used(OTHER_KEY, 5));
    }

    /// the leaf positions an earlier run of the entry consumed ride the
    /// run's own ledger: the run rejects them like its own, and their
    /// leaf rules bind the run beside the shared record's
    #[test]
    fn test_carry_positions_reject_like_the_run_s_own() {
        let mut ledger = SignStateGuard::new();
        let mut carry = OneTimePairs::new();
        carry.insert(KEY, 2);
        carry.insert(OTHER_KEY, 0);
        ledger.with_carry(&carry);
        // the carried position rejects as reuse for its own key
        assert_eq!(ledger.record_leaf(KEY, 2), Err(LeafViolation::Reuse(2)));
        // the carried highest binds the regression below it
        assert_eq!(
            ledger.record_leaf(KEY, 1),
            Err(LeafViolation::Regression(1))
        );
        // a leaf above the carried highest backs fine
        ledger.record_leaf(KEY, 4).unwrap();
        assert!(ledger.leaf_is_used(KEY, 4));
        assert!(ledger.leaf_is_used(OTHER_KEY, 0));
        assert!(!ledger.leaf_is_used(OTHER_KEY, 2));
    }
}
