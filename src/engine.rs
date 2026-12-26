// SPDX-License-Identifier: Apache-2.0

//! The engine of the provenance log
//!
//! [`PlogEngine`] selects the instruction set of the run, the maximum
//! final depth of its prover runs, and the run types. Its instruction
//! set [`LockInstruction`] carries the tags 0 to 19 and the four lock
//! additions: the `CheckEqVerify` guard of tag 20, the inline threshold
//! pair of the tags 26 and 27, and the possession pair of the tags 29
//! and 30. The instructions of the tags 21 to 25 and 28 need a
//! membership source the log has none of, so [`LockInstruction`] rejects
//! each one, and the decoder of a lock rejects it with
//! [`multi_proof::Error::Transcript`] through the instruction-set
//! conversion of the transcript layer.

use multi_transcript::{
    Instruction, InstructionSet, ThresholdMinimum, ThresholdSigners, ValueIndex,
};

use crate::context::{EvalError, EvalOutcome};
use multi_proof::Engine;

/// The instruction set of the locks of the log
///
/// The set holds the 20 base instructions of the tags 0 to 19 and the
/// four additions the log interprets: the equality guard of tag 20, the
/// two inline threshold forms of the tags 26 and 27, and the possession
/// forms of the tags 29 and 30. The tags 21 to 25 and 28 stay outside
/// the set: the log has no membership source for the group and member
/// set forms, and no lock uses the other guards.
///
/// The set is exhaustive for the log: the compiler finds an
/// instruction the interpreter misses, because the interpreter of the
/// log matches this type without a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LockInstruction {
    /// `push(i)`: push public value `i`
    Push(ValueIndex),
    /// `pop`: remove the top value. `v --`
    Pop,
    /// `dup`: copy the top value. `v -- v v`
    Dup,
    /// `over`: copy the second value to the top. `a b -- a b a`
    Over,
    /// `swap`: exchange the top two values. `a b -- b a`
    Swap,
    /// `absorb`: absorb the stacked label and data. `label data --`
    Absorb,
    /// `squeeze`: squeeze 64 challenge octets under the stacked label.
    /// `label -- challenge`
    Squeeze,
    /// `hash`: multihash the stacked data under the stacked codec.
    /// `data codec -- digest`
    Hash,
    /// `sign`: sign the stacked challenge over the key the stacked
    /// handle names. `challenge key-handle -- signature`
    Sign,
    /// `encapsulate`: seal the stacked plaintext to the stacked public
    /// key. `plaintext public-key -- sealed`
    Encapsulate,
    /// `check_decapsulate`: open the sealed value and compare.
    /// `sealed expected key-handle -- result`
    CheckDecapsulate,
    /// the verify form of [`LockInstruction::CheckDecapsulate`]
    CheckDecapsulateVerify,
    /// `check_combined_signature`: check a combined signature whose
    /// embedded message must equal the expected one.
    /// `signature expected-msg public-key -- result`
    CheckCombinedSignature,
    /// the verify form of [`LockInstruction::CheckCombinedSignature`]
    CheckCombinedSignatureVerify,
    /// `check_detached_signature`: check a detached signature.
    /// `signature msg public-key -- result`
    CheckDetachedSignature,
    /// the verify form of [`LockInstruction::CheckDetachedSignature`]
    CheckDetachedSignatureVerify,
    /// `check_preimage`: hash the preimage and compare the digest.
    /// `preimage digest -- result`
    CheckPreimage,
    /// the verify form of [`LockInstruction::CheckPreimage`]
    CheckPreimageVerify,
    /// `check_mpcith`: check an MPC-in-the-head proof.
    /// `proof seed public-key circuit-steps -- result`
    CheckMpcith,
    /// the verify form of [`LockInstruction::CheckMpcith`]
    CheckMpcithVerify,
    /// `check_eq_verify`: the two byte values are equal. `a b --`
    CheckEqVerify,
    /// `check_threshold(k, n)`: a minimum of `k` of the `n` signatures
    /// verify. `message sig_1 key_1 ... sig_n key_n -- result`
    CheckThreshold(ThresholdMinimum, ThresholdSigners),
    /// the verify form of [`LockInstruction::CheckThreshold`]
    CheckThresholdVerify(ThresholdMinimum, ThresholdSigners),
    /// `prove_possession`: a proof of possession of the key that the
    /// handle names, over the stacked challenge. The challenge operand
    /// must be a challenge value that `squeeze` produced in the same
    /// run. `challenge key-handle -- proof`
    ProvePossession,
    /// `check_possession_verify`: the proof of possession of the public
    /// key verifies over the message. `message proof public-key --`
    CheckPossessionVerify,
}

impl LockInstruction {
    /// The wire tags of the set, in tag order
    ///
    /// The table holds the tag of each variant exactly one time. The
    /// tests of the engine pin the table, so a new variant without a
    /// table entry fails the tag-list test.
    pub const TAGS: [u64; 25] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 26, 27, 29, 30,
    ];

    /// The wire tag of the instruction
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::Push(_) => 0,
            Self::Pop => 1,
            Self::Dup => 2,
            Self::Over => 3,
            Self::Swap => 4,
            Self::Absorb => 5,
            Self::Squeeze => 6,
            Self::Hash => 7,
            Self::Sign => 8,
            Self::Encapsulate => 9,
            Self::CheckDecapsulate => 10,
            Self::CheckDecapsulateVerify => 11,
            Self::CheckCombinedSignature => 12,
            Self::CheckCombinedSignatureVerify => 13,
            Self::CheckDetachedSignature => 14,
            Self::CheckDetachedSignatureVerify => 15,
            Self::CheckPreimage => 16,
            Self::CheckPreimageVerify => 17,
            Self::CheckMpcith => 18,
            Self::CheckMpcithVerify => 19,
            Self::CheckEqVerify => 20,
            Self::CheckThreshold(_, _) => 26,
            Self::CheckThresholdVerify(_, _) => 27,
            Self::ProvePossession => 29,
            Self::CheckPossessionVerify => 30,
        }
    }

    /// Whether the instruction is a plain check whose pass stops the run
    /// and whose failure continues it
    ///
    /// The plain checks of the set are the plain forms of the tags 10,
    /// 12, 14, 16, and 18, and the plain threshold form of tag 26. The
    /// verify forms of the tags 11 to 19, the tags 20, 27, and 30 are
    /// not plain checks, and the tag 29 runs a generation form.
    #[must_use]
    pub const fn is_check(self) -> bool {
        matches!(
            self,
            Self::CheckDecapsulate
                | Self::CheckCombinedSignature
                | Self::CheckDetachedSignature
                | Self::CheckPreimage
                | Self::CheckMpcith
                | Self::CheckThreshold(_, _)
        )
    }
}

impl InstructionSet for LockInstruction {
    /// Convert one instruction of the full table. The instructions of
    /// the tags 21 to 25 and 28 return `None`, as does each future tag
    /// of the table, and the MPCitH pair of the tags 18 and 19 returns
    /// `None` in a build without the `mpcith` feature.
    fn from_instruction(instruction: Instruction) -> Option<Self> {
        match instruction {
            Instruction::Push(index) => Some(Self::Push(index)),
            Instruction::Pop => Some(Self::Pop),
            Instruction::Dup => Some(Self::Dup),
            Instruction::Over => Some(Self::Over),
            Instruction::Swap => Some(Self::Swap),
            Instruction::Absorb => Some(Self::Absorb),
            Instruction::Squeeze => Some(Self::Squeeze),
            Instruction::Hash => Some(Self::Hash),
            Instruction::Sign => Some(Self::Sign),
            Instruction::Encapsulate => Some(Self::Encapsulate),
            Instruction::CheckDecapsulate => Some(Self::CheckDecapsulate),
            Instruction::CheckDecapsulateVerify => Some(Self::CheckDecapsulateVerify),
            Instruction::CheckCombinedSignature => Some(Self::CheckCombinedSignature),
            Instruction::CheckCombinedSignatureVerify => Some(Self::CheckCombinedSignatureVerify),
            Instruction::CheckDetachedSignature => Some(Self::CheckDetachedSignature),
            Instruction::CheckDetachedSignatureVerify => Some(Self::CheckDetachedSignatureVerify),
            Instruction::CheckPreimage => Some(Self::CheckPreimage),
            Instruction::CheckPreimageVerify => Some(Self::CheckPreimageVerify),
            // the MPCitH pair of the table rides the `mpcith` feature: a
            // build without it rejects the two tags at the set
            // conversion, and every wire of a lock over them fails
            // closed at its decode
            #[cfg(feature = "mpcith")]
            Instruction::CheckMpcith => Some(Self::CheckMpcith),
            #[cfg(feature = "mpcith")]
            Instruction::CheckMpcithVerify => Some(Self::CheckMpcithVerify),
            Instruction::CheckEqVerify => Some(Self::CheckEqVerify),
            Instruction::CheckThreshold(minimum, signers) => {
                Some(Self::CheckThreshold(minimum, signers))
            }
            Instruction::CheckThresholdVerify(minimum, signers) => {
                Some(Self::CheckThresholdVerify(minimum, signers))
            }
            Instruction::ProvePossession => Some(Self::ProvePossession),
            Instruction::CheckPossessionVerify => Some(Self::CheckPossessionVerify),
            // the instructions of the tags 21 to 25 and 28, and each
            // future tag of the table
            _ => None,
        }
    }

    /// The instruction of the full table
    fn to_instruction(self) -> Instruction {
        match self {
            Self::Push(index) => Instruction::Push(index),
            Self::Pop => Instruction::Pop,
            Self::Dup => Instruction::Dup,
            Self::Over => Instruction::Over,
            Self::Swap => Instruction::Swap,
            Self::Absorb => Instruction::Absorb,
            Self::Squeeze => Instruction::Squeeze,
            Self::Hash => Instruction::Hash,
            Self::Sign => Instruction::Sign,
            Self::Encapsulate => Instruction::Encapsulate,
            Self::CheckDecapsulate => Instruction::CheckDecapsulate,
            Self::CheckDecapsulateVerify => Instruction::CheckDecapsulateVerify,
            Self::CheckCombinedSignature => Instruction::CheckCombinedSignature,
            Self::CheckCombinedSignatureVerify => Instruction::CheckCombinedSignatureVerify,
            Self::CheckDetachedSignature => Instruction::CheckDetachedSignature,
            Self::CheckDetachedSignatureVerify => Instruction::CheckDetachedSignatureVerify,
            Self::CheckPreimage => Instruction::CheckPreimage,
            Self::CheckPreimageVerify => Instruction::CheckPreimageVerify,
            Self::CheckMpcith => Instruction::CheckMpcith,
            Self::CheckMpcithVerify => Instruction::CheckMpcithVerify,
            Self::CheckEqVerify => Instruction::CheckEqVerify,
            Self::CheckThreshold(minimum, signers) => Instruction::CheckThreshold(minimum, signers),
            Self::CheckThresholdVerify(minimum, signers) => {
                Instruction::CheckThresholdVerify(minimum, signers)
            }
            Self::ProvePossession => Instruction::ProvePossession,
            Self::CheckPossessionVerify => Instruction::CheckPossessionVerify,
        }
    }
}

/// The engine of the provenance log
///
/// The engine carries the lock instruction set, a maximum of one proof
/// value per prover run — the proof of one signer is one signature — and
/// the run types of the interpreter: the outcome [`EvalOutcome`] and the
/// error [`EvalError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlogEngine;

impl Engine for PlogEngine {
    type Instructions = LockInstruction;
    type Output = EvalOutcome;
    type Error = EvalError;

    /// the maximum number of values a prover run of the log leaves
    const MAX_PROOF_VALUES: usize = 1;
}

#[cfg(test)]
mod tests {
    use super::LockInstruction;
    use multi_transcript::{
        Instruction, InstructionSet, MAX_THRESHOLD_SIGNERS, ThresholdMinimum, ThresholdSigners,
        ValueIndex,
    };

    /// the MPCitH pair of the full table rejects at every build
    ///
    /// Plan 0005, phase 8 removes the `mpcith` feature of the crate: the
    /// engine returns `None` for the two tags of the full table in every
    /// build, so no lock engine plays the MPCitH checks, and every wire
    /// of a lock over them fails closed at its decode.
    #[test]
    fn the_mpcith_pair_of_the_table_is_cleared() {
        assert_eq!(
            LockInstruction::from_instruction(Instruction::CheckMpcith),
            None
        );
        assert_eq!(
            LockInstruction::from_instruction(Instruction::CheckMpcithVerify),
            None
        );
    }

    /// builds the minimum/signer pair the test table names
    fn pair(minimum: u64, signers: u64) -> (ThresholdMinimum, ThresholdSigners) {
        ThresholdMinimum::pair(minimum, signers).expect("every test pair obeys the rule")
    }

    /// each instruction of the full table with one tag of the tags 0 to
    /// 30, in tag order
    fn full_table() -> Vec<Instruction> {
        vec![
            Instruction::Push(ValueIndex::new(0)),
            Instruction::Pop,
            Instruction::Dup,
            Instruction::Over,
            Instruction::Swap,
            Instruction::Absorb,
            Instruction::Squeeze,
            Instruction::Hash,
            Instruction::Sign,
            Instruction::Encapsulate,
            Instruction::CheckDecapsulate,
            Instruction::CheckDecapsulateVerify,
            Instruction::CheckCombinedSignature,
            Instruction::CheckCombinedSignatureVerify,
            Instruction::CheckDetachedSignature,
            Instruction::CheckDetachedSignatureVerify,
            Instruction::CheckPreimage,
            Instruction::CheckPreimageVerify,
            Instruction::CheckMpcith,
            Instruction::CheckMpcithVerify,
            Instruction::CheckEqVerify,
            Instruction::CheckNeVerify,
            Instruction::CheckRangeVerify,
            Instruction::CheckPrefixVerify,
            Instruction::CheckInSetVerify,
            Instruction::CheckMemberVerify,
            Instruction::CheckThreshold(pair(1, 1).0, pair(1, 1).1),
            Instruction::CheckThresholdVerify(pair(2, 3).0, pair(2, 3).1),
            Instruction::CheckGroupThresholdVerify,
            Instruction::ProvePossession,
            Instruction::CheckPossessionVerify,
        ]
        .into_iter()
        .enumerate()
        .map(|(tag, instruction)| {
            assert_eq!(instruction.tag(), tag as u64, "the table lost its order");
            instruction
        })
        .collect()
    }

    /// the tag table of the set holds exactly the tags 0 to 19, 20, 26,
    /// 27, 29, and 30
    #[test]
    fn test_tag_table() {
        assert_eq!(
            LockInstruction::TAGS,
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 26, 27,
                29, 30
            ]
        );
        assert_eq!(MAX_THRESHOLD_SIGNERS, 32);
    }

    /// the set holds 25 tags, and each selected one keeps the tag of
    /// the full table; every other tag of the table rejects, and the
    /// MPCitH pair of the table rejects with it in a build without the
    /// `mpcith` feature
    #[test]
    fn test_set_selection() {
        let table = full_table();
        #[cfg(not(feature = "mpcith"))]
        let outside = [18u64, 19, 21, 22, 23, 24, 25, 28];
        #[cfg(feature = "mpcith")]
        let outside = [21u64, 22, 23, 24, 25, 28];
        let mut selected = Vec::new();
        for instruction in &table {
            match LockInstruction::from_instruction(*instruction) {
                Some(lock) => {
                    assert_eq!(lock.tag(), instruction.tag());
                    assert_eq!(lock.to_instruction(), *instruction);
                    selected.push(instruction.tag());
                }
                None => assert!(outside.contains(&instruction.tag())),
            }
        }
        selected.sort_unstable();
        let expected = LockInstruction::TAGS
            .iter()
            .copied()
            .filter(|tag| !outside.contains(tag))
            .collect::<Vec<u64>>();
        assert_eq!(selected, expected);
    }

    /// the selection of the pushed index round trips, and every
    /// threshold conversion round trips
    #[test]
    fn test_round_trips() {
        for index in [0u32, 1, 13, 31] {
            let instruction = LockInstruction::Push(ValueIndex::new(index));
            assert_eq!(instruction.tag(), 0);
            let full = instruction.to_instruction();
            assert_eq!(LockInstruction::from_instruction(full), Some(instruction));
        }
        let thresholds = [
            LockInstruction::CheckThreshold(pair(1, 1).0, pair(1, 1).1).to_instruction(),
            LockInstruction::CheckThresholdVerify(pair(2, 2).0, pair(2, 2).1).to_instruction(),
        ];
        for full in thresholds {
            assert!(LockInstruction::from_instruction(full).is_some());
        }
    }

    /// the plain checks of the set are the plain forms of the tags 10,
    /// 12, 14, 16, and 18, and the plain threshold form of tag 26
    #[test]
    fn test_is_check() {
        let checks = [
            LockInstruction::CheckDecapsulate,
            LockInstruction::CheckCombinedSignature,
            LockInstruction::CheckDetachedSignature,
            LockInstruction::CheckPreimage,
            LockInstruction::CheckMpcith,
            LockInstruction::CheckThreshold(pair(2, 3).0, pair(2, 3).1),
        ];
        for check in checks {
            assert!(check.is_check(), "{} is a plain check", check.tag());
        }
        let verify = [
            LockInstruction::CheckDecapsulateVerify,
            LockInstruction::CheckCombinedSignatureVerify,
            LockInstruction::CheckDetachedSignatureVerify,
            LockInstruction::CheckPreimageVerify,
            LockInstruction::CheckMpcithVerify,
            LockInstruction::CheckPossessionVerify,
            LockInstruction::CheckEqVerify,
            LockInstruction::CheckThresholdVerify(pair(1, 1).0, pair(1, 1).1),
        ];
        for verify in verify {
            assert!(!verify.is_check(), "{} is no plain check", verify.tag());
        }
        let plain = [
            LockInstruction::Push(ValueIndex::new(0)),
            LockInstruction::Absorb,
            LockInstruction::Squeeze,
            LockInstruction::Sign,
        ];
        for plain in plain {
            assert!(!plain.is_check(), "{} is no plain check", plain.tag());
        }
    }
}
