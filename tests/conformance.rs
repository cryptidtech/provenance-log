// SPDX-License-Identifier: Apache-2.0

//! The conformance vectors of the run semantics over the interpreter of
//! the log.
//!
//! The conformance module of multi-transcript is pure data: every
//! [`Vector`] names one run case with its public value table, its
//! reference bindings, its scripted provider results, and the outcome
//! the run must produce. This suite proves every vector over the
//! interpreter of provenance-log in three partitions:
//!
//! - the run vectors: the lock container builds through the
//!   canonical builder, verifier vectors run through the in-suite
//!   verifier over the entry context, prover vectors run through the
//!   in-suite prover over the entry context, and the outcome compares
//!   with the expectation.
//! - two transcript-rejection vectors: the transcript constructor
//!   rejects, and its `kind()` string compares with the expectation.
//! - twenty-nine set-rejection vectors: the instruction tags 21 to 25
//!   and 28
//!   stay outside the instruction set of the log, and the possession
//!   tags 29 and 30 stay inside the set through the possession engine,
//!   so every instruction of an out-of-set vector rejects the set
//!   conversion of the lock-engine instruction list, and the decode of the
//!   hand-assembled container wire rejects with the same
//!   `InstructionNotInSet` error and the same tag. The decode is the
//!   contract: a rejected wire enters no run.
//!
//! # The mapping decisions
//!
//! - The value table shifts by one: the public value at container index
//!   0 is the hash sigil of the container, so the builder places the
//!   caller values at the indexes 1 upward. Every vector `push`
//!   immediate `i` translates to `push i + 1`, and every other
//!   instruction passes unchanged.
//! - A `Verifier` vector runs the in-suite verifier with the entry
//!   context of the log. `Pass{count}` compares
//!   with the check count of `Ok(Some(Pass))`, `NoPass` compares
//!   with `Ok(None)`, and an error kind maps to the one `EvalError`
//!   variant below.
//! - A `Prover` vector runs the in-suite prover over the same context
//!   with the empty key handle. `Proof(bytes)` compares with `Ok(bytes)`, and the
//!   error kinds map as the verifier vectors map them.
//! - The error kind mapping: `VerifyFailed` pairs with
//!   `EvalError::VerifyFailed`; `UnresolvedReference` pairs with
//!   `EvalError::UnresolvedReference` over the absent name;
//!   `OperandNotChallenge` pairs with `EvalError::OperandNotChallenge`;
//!   `Provider` pairs with `EvalError::Provider`; `DuplicateKey` pairs
//!   with `EvalError::DuplicateKey`; `InvalidOperand` pairs with
//!   `EvalError::InvalidOperand` over the possession proof operand
//!   that opens with no canonical codec sigil.
//! - The remaining vector error kinds stay unreachable in set:
//!   `PublicValueIndex` and
//!   `UnknownInstruction` are build-time and decode-time rejections;
//!   `OperandNotBytes` needs a check result where bytes are required,
//!   and every in-set script feeds bytes; `ProofData` and `ProofShape`
//!   need a prover run that reaches its end without proof data, and
//!   the in-set prover vectors end with one bytes value or stop
//!   earlier; `AlreadyRun` needs a run object reused, and every run
//!   here starts fresh; `StackViolation` and `CheckCountCap` need a
//!   static shape or a count the builder already rejects; the squeeze
//!   of the run drives its own sponge, so no in-set vector reaches the
//!   hash call of the provider.
//! - The reference bindings map into the committed state of the run:
//!   every name a vector binds creates one update whose value carries
//!   the bound bytes as its `Value::Data` payload, so the run resolves
//!   the name through the committed store. `/conformance/absent`
//!   stays unbound, so its push stops the run with
//!   `EvalError::UnresolvedReference`.
//! - The scripted provider feeds every check verdict from the `checks`
//!   queue of the vector and every generation output from the
//!   `generation` queue, both consumed lazily. The interpreter calls
//!   `check_detached_signature` with its empty context for the
//!   detached checks and for every signature slot of the threshold
//!   checks, and calls `check_preimage` for the preimage checks, so
//!   both calls consume the one verdict queue, and `sign` consumes the
//!   one generation queue. A `ProviderError` entry makes the provider
//!   call fail with the scripted error, so the run stops with
//!   `EvalError::Provider`. A queue underflow is a harness bookkeeping
//!   bug, so it stops with a panic. The vectors that script
//!   memberships and member keys exercise the tags 25 and 28, which
//!   sit outside the set of the log, so the scripted provider never
//!   serves them. The four possession vectors exercise the tags 29 and
//!   30, which the engine of the log serves, so every provider method
//!   outside the three consumed calls stops with a panic.
//! - A prover container carries a filler verifier transcript, because
//!   the builder requires a verifier transcript that holds one check.
//!   The filler pushes the last three public values of the table and
//!   runs one detached check over them; the prover run ignores it.
//! - The out-of-set decode contract rides the hand-assembled container
//!   wire: the sigil varuint, the container version, the purpose, the
//!   family, the value count, one tagged value per entry with value 0
//!   as the canonical single-octet varuint of the hash sigil the
//!   build default carries, the verifier transcript wire, and the
//!   prover transcript wire, which carries the instruction count 0
//!   when it stays empty. The decode of that wire through the engine
//!   of the log rejects with `InstructionNotInSet` before any run.

use common::Site;
use multi_proof::multiproof::CONTAINER_VERSION;
use multi_proof::{
    Builder, Context as RunContext, CryptoProvider, Error, PublicValue, Reference, SIGIL, Stack,
    Verdict,
};

#[path = "common/mod.rs"]
mod common;
use multi_trait::EncodeInto as _;
use multi_transcript::{
    ErrorKind, ExpectedOutcome, Instruction, InstructionSet, ScriptedCheck, ScriptedPossession,
    Transcript, TranscriptRole, ValueIndex, Vector, VectorValue, vectors,
};
use provenance_log::context::{EntryContext, EvalError, EvalOutcome};
use provenance_log::engine::{LockInstruction, PlogEngine};
use provenance_log::proof::{Family, Multiproof, Purpose};
use provenance_log::provider::{PassDetail, PassDetailled};
use provenance_log::types::Pass;
use provenance_log::value::Value;
use provenance_log::{Entry, Key, Kvp, Op};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;

/// The private value tag of the container: the bytes form.
const BYTES_TAG: u64 = 0;

/// The private value tag of the container: the reference form.
const REFERENCE_TAG: u64 = 1;

/// The canonical single-octet varuint of the hash sigil the build
/// default carries, the content of public value 0 of every wire.
const DEFAULT_SIGIL_VALUE: [u8; 1] = [0x13_u8];

/// The wire tag of one instruction of the full table that the vectors
/// use.
///
/// # Panics
///
/// Panics on an instruction variant outside the table the vectors
/// carry.
fn tag_of(instruction: Instruction) -> u64 {
    match instruction {
        Instruction::Push(..) => 0,
        Instruction::Pop => 1,
        Instruction::Dup => 2,
        Instruction::Over => 3,
        Instruction::Swap => 4,
        Instruction::Absorb => 5,
        Instruction::Squeeze => 6,
        Instruction::Hash => 7,
        Instruction::Sign => 8,
        Instruction::Encapsulate => 9,
        Instruction::CheckDecapsulate => 10,
        Instruction::CheckDecapsulateVerify => 11,
        Instruction::CheckCombinedSignature => 12,
        Instruction::CheckCombinedSignatureVerify => 13,
        Instruction::CheckDetachedSignature => 14,
        Instruction::CheckDetachedSignatureVerify => 15,
        Instruction::CheckPreimage => 16,
        Instruction::CheckPreimageVerify => 17,
        Instruction::CheckMpcith => 18,
        Instruction::CheckMpcithVerify => 19,
        Instruction::CheckEqVerify => 20,
        Instruction::CheckNeVerify => 21,
        Instruction::CheckRangeVerify => 22,
        Instruction::CheckPrefixVerify => 23,
        Instruction::CheckInSetVerify => 24,
        Instruction::CheckMemberVerify => 25,
        Instruction::CheckThreshold(..) => 26,
        Instruction::CheckThresholdVerify(..) => 27,
        Instruction::CheckGroupThresholdVerify => 28,
        Instruction::ProvePossession => 29,
        Instruction::CheckPossessionVerify => 30,
        other => panic!("the vectors carry no tag for {other:?}"),
    }
}

/// Whether the tag stays inside the instruction set of the log: the
/// tags 0 to 20, the tags 26 and 27, and the possession tags 29 and 30.
fn in_plog_set(tag: u64) -> bool {
    tag <= 20 || tag == 26 || tag == 27 || tag == 29 || tag == 30
}

/// The tag of the one out-of-set instruction a vector carries.
fn out_of_set_tag(vector: &Vector) -> Option<u64> {
    vector
        .instructions
        .iter()
        .map(|instruction| tag_of(*instruction))
        .find(|tag| !in_plog_set(*tag))
}

/// The translated values of one vector for the container: the caller
/// values take the positions 1 upward of the table, because the builder
/// owns the hash sigil at the front.
fn translated_values(vector: &Vector) -> Vec<PublicValue> {
    let mut values = Vec::new();
    for value in &vector.values {
        values.push(match value {
            VectorValue::Bytes(bytes) => PublicValue::Bytes(bytes.clone()),
            VectorValue::Reference(name) => PublicValue::Reference(
                Reference::new(name.clone()).expect("the vector reference parses"),
            ),
            other => panic!("the vectors carry no value form for {other:?}"),
        });
    }
    values
}

/// The values of one vector for the wire without the container type,
/// one tag and one byte string per entry: the hash sigil at the front,
/// then the vector values, then the filler values.
fn wire_values(vector: &Vector) -> Vec<(u64, Vec<u8>)> {
    let mut values = vec![(BYTES_TAG, Vec::from(DEFAULT_SIGIL_VALUE))];
    for value in &vector.values {
        values.push(match value {
            VectorValue::Bytes(bytes) => (BYTES_TAG, bytes.clone()),
            VectorValue::Reference(name) => (REFERENCE_TAG, name.as_bytes().to_vec()),
            other => panic!("the vectors carry no value form for {other:?}"),
        });
    }
    for at in 0..3 {
        values.push((BYTES_TAG, vec![at]));
    }
    values
}

/// The instructions of one vector with every `push` immediate shifted
/// by the sigil value at the front of the table.
fn translated_instructions(vector: &Vector) -> Vec<Instruction> {
    vector
        .instructions
        .iter()
        .map(|instruction| match instruction {
            Instruction::Push(index) => Instruction::Push(ValueIndex::new(index.get() + 1)),
            other => *other,
        })
        .collect()
}

/// The typed instruction list of the log engine over one vector: the
/// builder of the log carries the set of the engine as its list type,
/// so every instruction of an in-set vector converts.
fn lock_instructions(instructions: &[Instruction]) -> Vec<LockInstruction> {
    instructions
        .iter()
        .map(|instruction| {
            LockInstruction::from_instruction(*instruction)
                .expect("every in-set vector instruction converts to the lock set")
        })
        .collect()
}

/// The filler values of a prover container: the three byte strings at
/// the indexes after the vector values.
fn filler_values(vector: &Vector) -> Vec<PublicValue> {
    let _after = vector.values.len();
    vec![
        PublicValue::Bytes(vec![0_u8]),
        PublicValue::Bytes(vec![0_u8]),
        PublicValue::Bytes(vec![0_u8]),
    ]
}

/// The filler verifier transcript of a prover container: the pushes of
/// the three filler values, then one detached check.
fn filler_instructions(vector: &Vector) -> Vec<Instruction> {
    let at = u32::try_from(vector.values.len() + 1).expect("the values fit a value index");
    vec![
        Instruction::Push(ValueIndex::new(at)),
        Instruction::Push(ValueIndex::new(at + 1)),
        Instruction::Push(ValueIndex::new(at + 2)),
        Instruction::CheckDetachedSignature,
    ]
}

/// The check result the scripted provider returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScriptedVerdict(bool);

impl Verdict for ScriptedVerdict {
    fn passed(&self) -> bool {
        self.0
    }
}

impl PassDetailled for ScriptedVerdict {
    fn pass_detail(&self) -> Option<&PassDetail> {
        None
    }
}

/// The error of the scripted provider calls a `ProviderError` entry
/// scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScriptedError;

impl fmt::Display for ScriptedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the scripted provider failed the call")
    }
}

impl std::error::Error for ScriptedError {}

/// The provider of one run: the verdict queue of the vector and the
/// generation queue of the vector, both consumed lazily behind the
/// shared reference of the provider.
struct ScriptedProvider {
    name: &'static str,
    checks: RefCell<VecDeque<ScriptedCheck>>,
    possessions: RefCell<VecDeque<ScriptedPossession>>,
    generation: RefCell<VecDeque<Vec<u8>>>,
}

impl ScriptedProvider {
    fn new(vector: &Vector) -> Self {
        Self {
            name: vector.name,
            checks: RefCell::new(vector.checks.iter().copied().collect()),
            possessions: RefCell::new(vector.possessions.iter().copied().collect()),
            generation: RefCell::new(vector.generation.iter().cloned().collect()),
        }
    }

    /// The one possession verdict of the next possession check the run
    /// reaches.
    fn possession(&self) -> Result<ScriptedVerdict, ScriptedError> {
        let scripted = self
            .possessions
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| panic!("vector {} underflows its possession queue", self.name));
        match scripted {
            ScriptedPossession::Verified => Ok(ScriptedVerdict(true)),
            ScriptedPossession::Invalid => Ok(ScriptedVerdict(false)),
            _ => Err(ScriptedError),
        }
    }

    /// The one verdict of the next provider call of the run.
    fn verdict(&self) -> Result<ScriptedVerdict, ScriptedError> {
        let check = self
            .checks
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| panic!("vector {} underflows its check queue", self.name));
        match check {
            ScriptedCheck::Pass => Ok(ScriptedVerdict(true)),
            ScriptedCheck::Fail => Ok(ScriptedVerdict(false)),
            ScriptedCheck::ProviderError => Err(ScriptedError),
            other => panic!("vector {} scripts no verdict for {other:?}", self.name),
        }
    }

    /// The one generation output of the next generation call of the
    /// run.
    fn generation_output(&self) -> Vec<u8> {
        self.generation
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| panic!("vector {} underflows its generation queue", self.name))
    }
}

impl CryptoProvider for ScriptedProvider {
    type Check = ScriptedVerdict;
    type Error = ScriptedError;

    fn hash(&self, _data: &[u8], _codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
        panic!("vector {} reaches no hash call", self.name)
    }

    fn sign(
        &self,
        _context: &[u8],
        _challenge: &[u8],
        _key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Ok(self.generation_output())
    }

    fn encapsulate(&self, _plaintext: &[u8], _public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
        panic!("vector {} reaches no encapsulate call", self.name)
    }

    fn check_decapsulate(
        &self,
        _sealed: &[u8],
        _expected: &[u8],
        _key_handle: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        panic!("vector {} reaches no decapsulate check", self.name)
    }

    fn check_combined_signature(
        &self,
        _signature: &[u8],
        _expected_msg: &[u8],
        _public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        panic!("vector {} reaches no combined check", self.name)
    }

    fn check_detached_signature(
        &self,
        _context: &[u8],
        _signature: &[u8],
        _msg: &[u8],
        _public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.verdict()
    }

    fn check_preimage(&self, _preimage: &[u8], _digest: &[u8]) -> Result<Self::Check, Self::Error> {
        self.verdict()
    }

    fn check_mpcith(
        &self,
        _inputs: &multi_proof::MpcithInputs,
    ) -> Result<Self::Check, Self::Error> {
        panic!("vector {} reaches no MPC-in-the-head check", self.name)
    }

    fn prove_possession(
        &self,
        _context: &[u8],
        _challenge: &[u8],
        _key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Ok(self.generation_output())
    }

    fn check_possession(
        &self,
        _context: &[u8],
        _proof: &[u8],
        _message: &[u8],
        _public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.possession()
    }
}

/// The interpreter error kind of one run against the expectation of
/// the vector.
fn outcome_kind(vector: &Vector, why: &EvalError) -> ErrorKind {
    match why {
        EvalError::VerifyFailed { .. } => ErrorKind::VerifyFailed,
        EvalError::UnresolvedReference { name } => {
            assert_eq!(
                name, "/conformance/absent",
                "vector {} resolves no other absent name",
                vector.name,
            );
            ErrorKind::UnresolvedReference
        }
        EvalError::Provider { .. } => ErrorKind::Provider,
        EvalError::OperandNotChallenge { .. } => ErrorKind::OperandNotChallenge,
        EvalError::DuplicateKey => ErrorKind::DuplicateKey,
        EvalError::InvalidOperand { .. } => ErrorKind::InvalidOperand,
        other => panic!(
            "vector {} stops with an error outside the mapping: {other:?}",
            vector.name,
        ),
    }
}

/// The outcome of one verifier run against the expectation of the
/// vector.
fn assert_verifier_outcome(vector: &Vector, outcome: Result<Option<Pass>, EvalError>) {
    match &vector.expected {
        ExpectedOutcome::Pass { count } => {
            let passed = outcome.unwrap_or_else(|why| {
                panic!("vector {} must pass instead of {why:?}", vector.name)
            });
            assert_eq!(
                passed.map(|pass| pass.count.as_u32()),
                Some(*count),
                "vector {} carries the check count",
                vector.name,
            );
        }
        ExpectedOutcome::NoPass => {
            let passed = outcome.unwrap_or_else(|why| {
                panic!(
                    "vector {} must reach its end instead of {why:?}",
                    vector.name
                )
            });
            assert!(passed.is_none(), "vector {} passes nothing", vector.name);
        }
        ExpectedOutcome::Error { kind } => {
            let Err(why) = outcome else {
                panic!("vector {} must stop with its error kind", vector.name);
            };
            assert_eq!(outcome_kind(vector, &why), *kind, "vector {}", vector.name);
        }
        other => panic!(
            "vector {} carries no verifier outcome {other:?}",
            vector.name
        ),
    }
}

/// The outcome of one prover run against the expectation of the
/// vector.
fn assert_prover_outcome(vector: &Vector, outcome: Result<Vec<u8>, EvalError>) {
    match &vector.expected {
        ExpectedOutcome::Proof(proof) => {
            let produced = outcome.unwrap_or_else(|why| {
                panic!("vector {} must prove instead of {why:?}", vector.name)
            });
            assert_eq!(
                produced, *proof,
                "vector {} carries its proof data",
                vector.name
            );
        }
        ExpectedOutcome::Error { kind } => {
            let Err(why) = outcome else {
                panic!("vector {} must stop with its error kind", vector.name);
            };
            assert_eq!(outcome_kind(vector, &why), *kind, "vector {}", vector.name);
        }
        other => panic!("vector {} carries no prover outcome {other:?}", vector.name),
    }
}

/// The lock container of one in-set vector: the translated values and
/// the translated instructions of the run, with the filler verifier
/// transcript behind prover vectors.
fn vector_lock(vector: &Vector) -> Multiproof {
    let builder = Builder::<Purpose, Family, PlogEngine>::engine(
        Purpose::EventAuthorization,
        Family::Signature,
    )
    .public_values([translated_values(vector), filler_values(vector)].concat());
    let builder = match vector.role {
        TranscriptRole::Verifier => {
            builder.verifier(lock_instructions(&translated_instructions(vector)))
        }
        TranscriptRole::Prover => builder
            .verifier(lock_instructions(&filler_instructions(vector)))
            .prover(lock_instructions(&translated_instructions(vector))),
    };
    builder
        .try_build()
        .unwrap_or_else(|why| panic!("vector {} builds its container: {why:?}", vector.name))
}

/// The verifier run of one lock over the entry context of the log: the
/// in-suite entry point the crate's verification pass drives, over the
/// provider the suite scripts
///
/// # Errors
///
/// Returns the errors of the run itself.
fn verify_run<C>(
    entry_lock: &Multiproof,
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
) -> Result<Option<Pass>, EvalError>
where
    C: CryptoProvider,
    C::Check: PassDetailled,
{
    let mut stack = Stack::new();
    let outcome = EntryContext::new(
        &mut stack,
        committed,
        proposed,
        entry,
        entry_lock,
        provider,
        TranscriptRole::Verifier,
        None,
    )?
    .evaluate()?;
    match outcome {
        EvalOutcome::Verified(count) => Ok(count),
        _other => Err(EvalError::ProofData),
    }
}

/// The prover run of one lock over the entry context of the log, with
/// the empty key handle the suite scripts
///
/// # Errors
///
/// Returns the errors of the run itself.
fn prove_run<C>(
    entry_lock: &Multiproof,
    committed: &Kvp,
    proposed: &Kvp,
    entry: &Entry,
    provider: &C,
) -> Result<Vec<u8>, EvalError>
where
    C: CryptoProvider,
    C::Check: PassDetailled,
{
    let mut stack = Stack::new();
    let outcome = EntryContext::new(
        &mut stack,
        committed,
        proposed,
        entry,
        entry_lock,
        provider,
        TranscriptRole::Prover,
        Some(Vec::new()),
    )?
    .evaluate()?;
    match outcome {
        EvalOutcome::Proof(bytes) => Ok(bytes),
        _other => Err(EvalError::ProofData),
    }
}

/// The run of one in-set vector over the interpreter of the log: the
/// committed state carries the reference bindings of the vector, the
/// verifier runs enter through `verify_run`, and the prover runs
/// enter through `prove_run`.
/// The transcript set holds the passed grant checks of the run to the
/// detail the verdict names, and the log interpreter holds the pass to
/// it too: the vector whose pass a detail-less grant check rides
/// rejects here. The refinement pins on the vector names, whose plain
/// grant check the scan names, so a vector the transcript set carries
/// rides the pass the log refines.
const GRANT_DETAIL_VECTORS: [&str; 1] = ["first-plain-check-passes"];

/// The tag of the first plain grant check of one vector's transcript
///
/// The plain grant checks of the transcript set are the combined and
/// the detached signature checks and the threshold check, whose pass
/// speaks for a key.
#[must_use]
fn grant_refinement_tag(vector: &Vector) -> Option<u64> {
    vector
        .instructions
        .iter()
        .find_map(|instruction| match instruction {
            Instruction::CheckCombinedSignature => Some(12),
            Instruction::CheckDetachedSignature => Some(14),
            Instruction::CheckThreshold(..) => Some(26),
            _ => None,
        })
}

/// Runs one vector whose pass a detail-less grant check rides, and
/// asserts the refinement rejection of the run.
fn proves_refined_grant(vector: &Vector, tag: u64, proposed: &Kvp, entry: &Entry) {
    let mut committed = Kvp::new();
    for binding in &vector.bindings {
        committed
            .apply_op(&Op::Update(
                Key::try_from(binding.name.as_str()).expect("the bound name parses"),
                Value::Data(binding.bytes.clone()),
            ))
            .expect("the bound reference of the vector applies");
    }
    let lock = vector_lock(vector);
    let provider = ScriptedProvider::new(vector);
    let outcome = verify_run(&lock, &committed, proposed, entry, &provider);
    let Err(why) = outcome else {
        panic!("vector {} rides the pass of the grant check", vector.name);
    };
    assert!(
        matches!(&why, EvalError::GrantDetailMissing { tag: what } if *what == tag),
        "vector {} stops with the grant detail: {why:?}",
        vector.name
    );
}

fn proves_run(vector: &Vector, proposed: &Kvp, entry: &Entry) {
    let mut committed = Kvp::new();
    for binding in &vector.bindings {
        committed
            .apply_op(&Op::Update(
                Key::try_from(binding.name.as_str()).expect("the bound name parses"),
                Value::Data(binding.bytes.clone()),
            ))
            .expect("the bound reference of the vector applies");
    }
    let lock = vector_lock(vector);
    let provider = ScriptedProvider::new(vector);
    match vector.role {
        TranscriptRole::Verifier => {
            let outcome = verify_run(&lock, &committed, proposed, entry, &provider);
            assert_verifier_outcome(vector, outcome);
        }
        TranscriptRole::Prover => {
            let outcome = prove_run(&lock, &committed, proposed, entry, &provider);
            assert_prover_outcome(vector, outcome);
        }
    }
}

/// The canonical wire of the container shape of one out-of-set vector:
/// the hand-assembled form that the decode contract rejects.
fn container_wire(vector: &Vector) -> Vec<u8> {
    let values = wire_values(vector);
    let (verifier_wire, prover_wire) = match vector.role {
        TranscriptRole::Verifier => (
            Transcript::<Instruction>::new(vector.role, translated_instructions(vector))
                .expect("the vector transcript constructs")
                .encode(),
            Vec::new(),
        ),
        TranscriptRole::Prover => (
            Transcript::<Instruction>::new(TranscriptRole::Verifier, filler_instructions(vector))
                .expect("the filler transcript constructs")
                .encode(),
            Transcript::<Instruction>::new(vector.role, translated_instructions(vector))
                .expect("the vector transcript constructs")
                .encode(),
        ),
    };

    let mut wire = Vec::new();
    wire.extend(Vec::<u8>::from(SIGIL));
    wire.extend(CONTAINER_VERSION.encode_into());
    wire.extend(Purpose::EventAuthorization.encode_into());
    wire.extend(Family::Signature.encode_into());
    wire.extend((values.len() as u64).encode_into());
    for (tag, bytes) in &values {
        wire.extend((*tag).encode_into());
        wire.extend((bytes.len() as u64).encode_into());
        wire.extend_from_slice(bytes);
    }
    wire.extend_from_slice(&verifier_wire);
    if prover_wire.is_empty() {
        wire.extend(0_u64.encode_into());
    } else {
        wire.extend_from_slice(&prover_wire);
    }
    wire
}

/// The set rejection with the exact tag: the decode of the wire must
/// reject through `InstructionNotInSet`.
fn assert_not_in_set(vector: &Vector, error: &Error, tag: u64) {
    let Error::Transcript(reject) = &error else {
        panic!(
            "vector {} rejects with {error:?}, not its set rejection",
            vector.name
        );
    };
    match reject {
        multi_transcript::Error::InstructionNotInSet { tag: rejected } => {
            assert_eq!(*rejected, tag, "vector {} rejects its set tag", vector.name);
        }
        other => panic!(
            "vector {} rejects with {other:?}, not InstructionNotInSet",
            vector.name,
        ),
    }
}

/// The rejection of one out-of-set vector: the instruction list of the
/// log engine is the set type, so the set conversion runs in this suite
/// and rejects at the first out-of-set instruction, and the decode of
/// the hand-assembled wire rejects with the same tag before any run.
fn proves_out_of_set(vector: &Vector, tag: u64) {
    let mut rejected = None;
    for instruction in translated_instructions(vector) {
        if LockInstruction::from_instruction(instruction).is_none() {
            rejected = Some(instruction.tag());
            break;
        }
    }
    assert_eq!(
        rejected,
        Some(tag),
        "vector {} rejects the set conversion at its tag",
        vector.name,
    );

    let wire = container_wire(vector);
    let error =
        Multiproof::try_from(wire.as_slice()).expect_err("the wire of the vector stays rejected");
    assert_not_in_set(vector, &error, tag);
}

#[test]
fn the_conformance_vectors_run_over_the_log_interpreter() {
    let site = Site::new();
    let entry = site.log.entries[&site.log.foot].clone();
    let proposed = Kvp::new();

    let mut ran = 0_usize;
    let mut rejects = 0_usize;
    let mut set_rejects = 0_usize;
    let mut grant_details = 0_usize;
    for vector in vectors() {
        if let ExpectedOutcome::Reject { kind } = &vector.expected {
            let error = Transcript::<Instruction>::new(vector.role, vector.instructions.clone())
                .unwrap_err();
            assert_eq!(error.kind(), *kind, "vector {}", vector.name);
            rejects += 1;
            continue;
        }
        if let Some(tag) = out_of_set_tag(&vector) {
            proves_out_of_set(&vector, tag);
            set_rejects += 1;
            continue;
        }
        if GRANT_DETAIL_VECTORS.contains(&vector.name)
            && let Some(tag) = grant_refinement_tag(&vector)
        {
            proves_refined_grant(&vector, tag, &proposed, &entry);
            grant_details += 1;
            continue;
        }
        proves_run(&vector, &proposed, &entry);
        ran += 1;
    }

    assert_eq!(ran, 24, "the set runs twenty-four run vectors");
    assert_eq!(rejects, 2, "the set rejects two transcripts");
    assert_eq!(
        grant_details, 1,
        "the set refines one pass the log holds to its grant detail"
    );
    assert_eq!(
        set_rejects, 29,
        "the set rejects twenty-nine tags at decode"
    );
}
