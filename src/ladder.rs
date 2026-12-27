// SPDX-License-Identifier: Apache-2.0

//! The winner ladder of competing entries
//!
//! Two or more proposed entries compete when they carry the same sequence
//! number, the same previous-entry link, and the same lipmaa link. At most
//! one of them becomes the next entry of the log, and the ladder of this
//! module is the rule that picks the winner.
//!
//! One [`crate::ladder::Candidate`] rides one competitor. The site that
//! resolves the
//! competition verifies every competitor against the same committed state
//! first, and candidates that fail a step of the entry verification leave
//! the ladder before any rung runs. Over the fully valid candidates:
//!
//! 1. the entry whose entry-authorization run has the lowest check count
//!    wins
//! 2. competitors with equal check counts resolve by the proof class of
//!    the provider registry, and a `threshold` class proof wins
//! 3. competitors of equal proof class resolve by the public key that the
//!    passed check used, and the canonically lower public key wins. No
//!    rung compares the entry content or a content identifier
//! 4. competitors with the same public key resolve by the one-time leaf
//!    position, and the entry whose proof used the later leaf wins
//!
//! The earlier rung that compared the distance of a key path to the root
//! is removed. Every entry-authorization run happens at `/entry`, so that
//! rung cannot separate competitors.
//!
//! A competitor cannot use the proof of another competitor: each proof
//! absorbs the entry it authorizes, so it verifies only for one entry.
//! Competitors whose rungs fall through on every field are
//! indistinguishable to the ladder, and the ladder drops them all as
//! equivocation: a full tie names no winner the rule can order, so
//! [`crate::ladder::select_winner`] reports the
//! [`LadderError::Equivocation`] every candidate carries to the caller.
//!
//! A leaf reuse never reaches a rung: the entry verification rejects a
//! reused one-time position, and [`crate::ladder::select_winner`]
//! re-checks the
//! positions against the log's committed record before any rung runs.

use crate::log::ReportedEntry;
use crate::pairs::OneTimePairs;
use crate::provider::registry::SchemeClass;
use crate::types::CheckCount;

/// one competitor of the ladder
///
/// The fields carry the data the entry-authorization run of one verified
/// competitor produced: the check count of its passed check, the
/// registry classification of the codec that check used, the key
/// material the check spoke for, and the one-time leaf position the
/// check consumed. A codec that carries no one-time state carries no
/// position, and `state_position` stays none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// the check count of the entry-authorization run
    pub check_count: CheckCount,
    /// the registry classification of the proof codec of the run
    pub scheme_class: SchemeClass,
    /// the key material the passed check speaks for
    pub declared_key: Vec<u8>,
    /// the one-time leaf position the passed check consumed
    pub state_position: Option<u64>,
}

impl Candidate {
    /// the candidate of one pass detail, with the key the run spoke for
    ///
    /// The typed constructor of the ingest: the key material a passed
    /// signature check speaks for is the public key byte form one
    /// multiformats `Multikey` frame carries, so the constructor decodes
    /// the frame, and the non-empty forms alone accept. The
    /// [reported-entry form](Self::from) folds a rejection of this
    /// constructor into the fallback form that names no verified
    /// competitor.
    ///
    /// # Errors
    ///
    /// Reports [`LadderError::NotMultikey`] when the key material
    /// decodes to no multikey.
    pub fn from_detail(
        check_count: CheckCount,
        scheme_class: SchemeClass,
        key: &[u8],
        state_position: Option<u64>,
    ) -> Result<Self, LadderError> {
        crate::serde::decode_multikey(key).map_err(|_| LadderError::NotMultikey)?;
        // the ladder keeps the declared bytes of the detail, whose
        // strict ingest pins them to the canonical re-encoding of the
        // key, so the positions of the run ride the bytes the check
        // named
        Ok(Self {
            check_count,
            scheme_class,
            declared_key: key.to_vec(),
            state_position,
        })
    }
}

impl From<&ReportedEntry> for Candidate {
    /// the ladder candidate of one reported entry
    ///
    /// The pass of the entry-authorization run decides the fields: the
    /// count of the pass, the class, the key, and the leaf of the
    /// detail of the passed check. The verification of an entry holds
    /// the detail of an authorization pass to the single-signer and
    /// threshold checks, so the fallback for a pass with no detail
    /// names no verified competitor, and the fallback for a detail
    /// whose key material decodes to no multikey joins it.
    fn from(reported: &ReportedEntry) -> Self {
        let fallback = Self {
            check_count: reported.pass.count,
            scheme_class: SchemeClass::SingleSigner,
            declared_key: Vec::new(),
            state_position: None,
        };
        match &reported.pass.detail {
            Some(detail) => Self::from_detail(
                reported.pass.count,
                detail.class,
                detail.key.as_slice(),
                detail.leaf,
            )
            .unwrap_or(fallback),
            None => fallback,
        }
    }
}

/// the failures of the ladder
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LadderError {
    /// the ladder received no competitor
    #[error("the ladder received no competitor")]
    NoCompetitor,

    /// a competitor reuses a one-time leaf position the committed record
    /// already holds
    ///
    /// The index names the competitor in the call order of the list.
    #[error("competitor {index} reused the one-time leaf position {position}")]
    LeafReuse {
        /// the competitor that reuses the position, in call order
        index: usize,
        /// the reused one-time leaf position
        position: u64,
    },

    /// a competitor declares key material that decodes to no `Multikey`
    ///
    /// The typed ingest of [the candidates](Candidate::from_detail)
    /// holds the declared key of a pass detail to the public key byte
    /// form one multiformats `Multikey` frame carries.
    #[error("the candidate declares key material that decodes to no multikey")]
    NotMultikey,

    /// every competitor of the position outranks and falls through on
    /// every rung, so the list names no winner the rules can order
    ///
    /// A full tie is one entry proposed under more than one proof set,
    /// and every candidate drops. The position is the bare rung tie's
    /// `None`: the caller that knows the contested sequence number
    /// enriches the report. The pairs are one `(key, position)` pair
    /// per surviving candidate, their one-time state as the pass
    /// detail carries it.
    #[error("every competitor of the position falls through on every rung")]
    Equivocation {
        /// the contested sequence number, when the caller carries one
        position: Option<u64>,
        /// one pair per surviving candidate, its declared key and
        /// one-time position
        pairs: Vec<(Vec<u8>, u64)>,
    },
}

/// resolve the winner of a set of fully valid competitors
///
/// The rungs run in order, and the first candidate that no later one
/// outranks wins. The one-time positions of the candidates are checked
/// against the committed record of the log first, and a competitor whose
/// position the record already carries rejects the whole call.
///
/// The rungs can leave more than one candidate standing: a full tie
/// across every rung is one entry proposed under more than one proof
/// set, and every candidate of the tie drops. The call reports the
/// [`LadderError::Equivocation`] of the surviving candidates instead of
/// naming the first candidate in call order the winner, so the result
/// never depends on the call order.
///
/// # Errors
///
/// Reports [`LadderError::NoCompetitor`] for an empty list,
/// [`LadderError::LeafReuse`] for a competitor whose one-time leaf
/// position the record already holds, and
/// [`LadderError::Equivocation`] for a full tie.
pub fn select_winner(
    candidates: &[Candidate],
    record: &OneTimePairs,
) -> Result<usize, LadderError> {
    if candidates.is_empty() {
        return Err(LadderError::NoCompetitor);
    }
    for (index, candidate) in candidates.iter().enumerate() {
        if let Some(position) = candidate.state_position
            && record
                .positions(&candidate.declared_key)
                .is_some_and(|consumed| consumed.contains(&position))
        {
            return Err(LadderError::LeafReuse { index, position });
        }
    }
    let survivors = ladder(candidates.iter().enumerate().collect::<Vec<_>>().as_slice());
    if survivors.len() > 1 {
        // every rung fell through: the list is one entry offered under
        // more than one proof set, and no candidate named itself the
        // winner the rules can order
        let pairs = survivors
            .iter()
            .filter_map(|index| {
                let candidate = &candidates[*index];
                candidate
                    .state_position
                    .map(|position| (candidate.declared_key.clone(), position))
            })
            .collect();
        return Err(LadderError::Equivocation {
            position: None,
            pairs,
        });
    }
    Ok(survivors[0])
}

/// the indices of the candidates that no later candidate outranks, in
/// call order
fn ladder(candidates: &[(usize, &Candidate)]) -> Vec<usize> {
    // rung 1: the lowest check count wins
    let lowest_count = candidates
        .iter()
        .map(|(index, candidate)| (*index, candidate.check_count.as_u32()))
        .min_by_key(|(index, count)| (*count, *index))
        .unwrap_or((usize::MAX, 0))
        .1;
    let mut field: Vec<usize> = candidates
        .iter()
        .filter(|(_, candidate)| candidate.check_count.as_u32() == lowest_count)
        .map(|(index, _)| *index)
        .collect();
    // rung 2: the threshold class wins over the single-signer class
    if let Some(highest_class) = field
        .iter()
        .map(|index| candidates[*index].1.scheme_class)
        .max()
    {
        field.retain(|index| candidates[*index].1.scheme_class == highest_class);
    }
    // rung 3: the canonically lower public key wins
    if let Some(lowest_key) = field
        .iter()
        .map(|index| &candidates[*index].1.declared_key)
        .min()
    {
        let lowest_key = lowest_key.clone();
        field.retain(|index| candidates[*index].1.declared_key == lowest_key);
    }
    // rung 4: the later one-time leaf position wins, and a candidate with
    // no one-time state falls through the rung
    if let Some(highest_position) = field
        .iter()
        .map(|index| candidates[*index].1.state_position.unwrap_or(u64::MIN))
        .max()
    {
        field.retain(|index| {
            candidates[*index].1.state_position.unwrap_or(u64::MIN) == highest_position
        });
    }
    // every rung that falls through keeps the call order, so the full
    // tie keeps the surviving field whole for the equivocation report
    field
}

#[cfg(test)]
mod tests {
    use super::{Candidate, LadderError, select_winner};

    use crate::provider::registry::SchemeClass;
    use crate::types::CheckCount;

    /// one candidate of the rung tests, by its fields
    fn candidate(count: u32, class: SchemeClass, key: u8, position: Option<u64>) -> Candidate {
        Candidate {
            check_count: CheckCount::new(count),
            scheme_class: class,
            declared_key: vec![key; 8],
            state_position: position,
        }
    }

    #[test]
    fn test_no_competitor() {
        let record = crate::pairs::OneTimePairs::new();
        assert!(matches!(
            select_winner(&[], &record),
            Err(LadderError::NoCompetitor)
        ));
    }

    #[test]
    fn test_lowest_check_count_wins() {
        let record = crate::pairs::OneTimePairs::new();
        let candidates = [candidate(1, SchemeClass::SingleSigner, 1, None)];
        assert_eq!(select_winner(&candidates, &record).unwrap(), 0);
        // a recovery-class candidate with the lower count outranks a
        // later-listed candidate with a higher count
        let candidates = [
            candidate(1, SchemeClass::SingleSigner, 2, None),
            candidate(0, SchemeClass::Threshold, 1, None),
        ];
        assert_eq!(select_winner(&candidates, &record).unwrap(), 1);
    }

    #[test]
    fn test_threshold_class_wins_over_single_signer() {
        let record = crate::pairs::OneTimePairs::new();
        let candidates = [
            candidate(1, SchemeClass::SingleSigner, 1, None),
            candidate(1, SchemeClass::Threshold, 2, None),
        ];
        assert_eq!(select_winner(&candidates, &record).unwrap(), 1);
    }

    #[test]
    fn test_lower_declared_key_wins() {
        let record = crate::pairs::OneTimePairs::new();
        let candidates = [
            candidate(1, SchemeClass::SingleSigner, 9, None),
            candidate(1, SchemeClass::SingleSigner, 3, None),
        ];
        assert_eq!(select_winner(&candidates, &record).unwrap(), 1);
    }

    #[test]
    fn test_later_one_time_leaf_wins() {
        let record = crate::pairs::OneTimePairs::new();
        let candidates = [
            candidate(1, SchemeClass::SingleSigner, 3, Some(4)),
            candidate(1, SchemeClass::SingleSigner, 3, Some(9)),
        ];
        assert_eq!(select_winner(&candidates, &record).unwrap(), 1);
    }

    #[test]
    fn test_a_full_tie_drops_every_candidate() {
        let record = crate::pairs::OneTimePairs::new();
        let candidates = [
            candidate(1, SchemeClass::SingleSigner, 3, Some(4)),
            candidate(1, SchemeClass::SingleSigner, 3, Some(4)),
        ];
        // the rungs leave both candidates standing, so neither wins and
        // the report names the equivocation of the shared one-time leaf
        let why = select_winner(&candidates, &record).expect_err("the full tie names no winner");
        assert!(
            matches!(
                &why,
                LadderError::Equivocation {
                    position: None,
                    pairs,
                } if pairs.len() == 2
                    && pairs.iter().all(|(key, position)| *key == [3u8; 8][..] && *position == 4)
            ),
            "the full tie reports the equivocation: {why:?}"
        );
    }

    #[test]
    fn test_the_full_tie_report_keeps_the_call_order() {
        let record = crate::pairs::OneTimePairs::new();
        // the same tie offered in the reverse call order reports the
        // same pairs in the survivor order the call gave, and still
        // names no winner
        let first = [
            candidate(1, SchemeClass::SingleSigner, 3, Some(4)),
            candidate(1, SchemeClass::SingleSigner, 3, Some(4)),
        ];
        let mut second = first.clone();
        second.reverse();
        for candidates in [&first, &second] {
            let why = select_winner(candidates, &record)
                .expect_err("the full tie names no winner either way");
            assert!(
                matches!(why, LadderError::Equivocation { position: None, .. }),
                "the tie never names a winner: {why:?}"
            );
        }
    }

    #[test]
    fn test_the_call_order_never_decides_a_plain_ranking() {
        let record = crate::pairs::OneTimePairs::new();
        // a resolved ranking must hold in both call orders
        let mut candidates = [
            candidate(1, SchemeClass::SingleSigner, 9, None),
            candidate(1, SchemeClass::SingleSigner, 3, None),
        ];
        for order in [0, 1] {
            if order == 1 {
                candidates.reverse();
            }
            let winner = select_winner(&candidates, &record).expect("a ranking resolves");
            assert_eq!(candidates[winner].declared_key, vec![3u8; 8]);
        }
    }

    #[test]
    fn test_a_recorded_position_rejects_before_the_rungs() {
        let mut record = crate::pairs::OneTimePairs::new();
        record.insert(&[3u8; 8], 4);
        let candidates = [
            candidate(0, SchemeClass::Threshold, 3, Some(4)),
            candidate(1, SchemeClass::SingleSigner, 5, None),
        ];
        assert!(matches!(
            select_winner(&candidates, &record),
            Err(LadderError::LeafReuse {
                index: 0,
                position: 4
            })
        ));
    }

    #[test]
    fn test_from_detail_accepts_the_multikey_frame() {
        let frame = Vec::<u8>::from(
            &multi_key::Builder::new(multi_codec::Codec::MlDsa65Priv)
                .with_key_bytes(&[0x11; 32])
                .try_build()
                .expect("the ML-DSA key mints"),
        );
        let candidate = Candidate::from_detail(
            CheckCount::new(2),
            SchemeClass::SingleSigner,
            &frame,
            Some(4),
        )
        .expect("the multikey frame accepts");
        assert_eq!(candidate.declared_key, frame);
        assert_eq!(candidate.state_position, Some(4));
        // the empty key material rejects the same way the foreign bytes
        // reject
        let why = Candidate::from_detail(CheckCount::new(2), SchemeClass::SingleSigner, &[], None)
            .expect_err("the empty key rejects");
        assert!(
            matches!(why, LadderError::NotMultikey),
            "the empty key rejects: {why:?}"
        );
    }

    #[test]
    fn test_from_detail_rejects_the_non_multikey_material() {
        let why = Candidate::from_detail(
            CheckCount::new(0),
            SchemeClass::Threshold,
            &[0x5a; 40],
            None,
        )
        .expect_err("the foreign key rejects");
        assert!(
            matches!(why, LadderError::NotMultikey),
            "the foreign key rejects: {why:?}"
        );
    }
}
