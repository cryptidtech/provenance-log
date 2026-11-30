// SPDX-License-Identifier: Apache-2.0

//! The multiproof container carriers of the entry's lock and unlock fields
//!
//! Locks hold verifier multiproof containers and the unlock holds an
//! explicit prover multiproof container. Both are [`Multiproof`] values of
//! the `multi-proof` statement protocol, and the executor of
//! [`log`](crate::log) runs every entry's authorization through the
//! protocol's two-stage pairing:
//!
//! 1. the lock container's family payload frames the verifier program the
//!    executor runs: the program's canonical wire bytes, and a verifier
//!    program's public-input block when the program carries one
//!    ([`encode_verifier_payload`] and [`decode_verifier_payload`]). The
//!    [`state_key_program`] is the canonical lock program: it opens the
//!    pairing's namespace, binds the unlock container to the pending
//!    entry's position through the freshness, path, and key checks, absorbs
//!    the canonical statement steps, squeezes the `sign-message`
//!    challenge, pushes the `/proofs/entry/` authorization material, and
//!    checks it against the signature key the log state publishes at
//!    [`CANONICAL_STATE_KEY`]. A log that serves other states' keys frames
//!    its own program through this constructor. A log that anchors the
//!    root authorization keys pins its key operands in a public-input
//!    block instead: [`standing_root_program`] frames the canonical root
//!    program, and [`canonical_genesis_program`] frames the genesis
//!    program the VLAD commit checks.
//! 2. the unlock container's family payload frames the push-only prover
//!    program of the pairing ([`encode_prover_payload`] and
//!    [`decode_prover_payload`]). The canonical carrier program is
//!    [`unlock_prover_program`], whose one step pushes the `/proofs/entry/`
//!    authorization material into the deposit table. The prover run
//!    resolves the program's ids over the run context the composing host
//!    serves, and the deposit table is the only state the paired verifier
//!    run consumes from it.
//! 3. the verifier run opens the deposit table as its first step,
//!    re-traces the program's own absorb list over the run state, squeezes
//!    the challenges the program names, and executes the program's checks.
//!    The executing lock container's canonical verifier-container bytes
//!    ride the run, so the container-internal identity checks
//!    (`check-combined-signature`) compare their material against the
//!    container the pairing runs.
//! 4. the lock container binds the log itself: its subject attribute
//!    carries the log's VLAD canonical bytes ([`seal_lock`] stamps it),
//!    and the pairing rejects a run whose record subject the lock does
//!    not speak for. A lock that names a key path through its context
//!    attribute binds the pending record's published path.
//! 5. the checks read their keys fail-closed: a state-path check resolves
//!    its key over the run state, and a block-pinned check resolves its
//!    key over the program's public-input block alone. A resolved key
//!    must equal the evidence's own public-key attribute, and a key a
//!    block carries must equal one of the block values, so the material a
//!    prover deposit serves can never name the key a check verifies
//!    under.
//!
//! The genesis pairing pairs the genesis entry's unlock with the container
//! the VLAD signs: `Log.first_lock` seeds from `vlad.message()`
//! ([`first_lock`]), and the genesis program's identity checks verify the
//! VLAD's own commit over that container, so the container the pairing
//! runs is the container the VLAD signed, byte for byte.
//!
//! A lock of another role, an unlock of another role or of a program the
//! push-only form rejects, a container that breaks the statement rules, a
//! family payload that frames no program, and a run the executor rejects
//! closed.

use crate::entry::ENTRY_FIELDS;
use crate::{error::LogError, Error};
use multi_proof::transcript::statement_transcript;
use multi_proof::transcript::{DOMAIN as GENESIS_DOMAIN, PROTOCOL_VERSION};
use multi_proof::{
    default_program, sign_message_challenge, AttrId, Builder, CreatedPop, Family, Multiproof,
    PositionContext, ProverMultiproof, Purpose, Role, ScriptContext, SignStateGuard,
    SuppliedValues, UpdateContext, SIGN_MESSAGE_LABEL, SIGN_MESSAGE_LEN,
};
use multi_sponge::SpongeMode;
use multi_transcript::{public_input_id, Instruction, Program, ProgramRole};
use multi_util::CodecInfo as _;
use multi_util::Varuint;
use multi_vlad::Vlad;

/// the namespace name the two-stage pairing binds
///
/// The prover run deposits its pushed values under this name and the
/// verifier program's open instruction loads the deposit table the same
/// name records. The pairing binds one namespace: a verifier program whose
/// open instruction names another id rejects against the seal the
/// executor holds.
pub const RUN_NAMESPACE: &str = "provenance-log/unlock";

/// the namespace label the canonical genesis program squeezes under
///
/// The genesis challenge step records the squeeze under this label: the
/// traced message the genesis authorization signs, and the message the
/// verifier run's own challenge step re-derives from its absorb history.
pub const GENESIS_LABEL: &[u8] = b"genesis";

/// the id the canonical authorization material names
///
/// The entry's proofs map carries the entry's own authorization material
/// at this name, the prover program pushes it from here, and the verifier
/// program's `push-proof` step resolves it here.
pub const ENTRY_PROOF_NAME: &[u8] = b"/proofs/entry/";

/// the expected type the authorization material carries
///
/// The canonical `push-proof` steps bind the material to this type: the
/// whole payload decodes as one detached `Multisig` the checks verify.
pub const MULTISIG_TYPE: &[u8] = b"multisig";

/// the vlad position field id the canonical standing root program absorbs
///
/// The id resolves over the update record's position fields: its value is
/// the log's VLAD canonical bytes both run sides compose.
pub const LOG_VLAD_ID: &[u8] = b"log-vlad";

/// the id the canonical standing root program absorbs `/entry/ops` under
pub const ENTRY_OPS_ID: &[u8] = b"/entry/ops";

/// the id the canonical standing root program absorbs `/keys/recovery` under
pub const RECOVERY_KEY_ID: &[u8] = b"/keys/recovery";

/// the id the canonical standing root program absorbs `/keys/primary` under
pub const PRIMARY_KEY_ID: &[u8] = b"/keys/primary";

/// the framed verifier program payload of a lock container
///
/// The family payload carries the program's canonical wire bytes alone,
/// and the framed bytes carry the program's public-input block when the
/// program carries one.
///
/// # Examples
///
/// ```
/// use provenance_log::container::{canonical_verifier_program, decode_verifier_payload, encode_verifier_payload};
///
/// let framed = encode_verifier_payload(&canonical_verifier_program());
/// assert_eq!(decode_verifier_payload(&framed).unwrap(), canonical_verifier_program());
/// ```
#[must_use]
pub fn encode_verifier_payload(program: &Program) -> Vec<u8> {
    program.encode()
}

/// parse the framed verifier program payload of a lock container
///
/// The parse consumes the whole payload: the bytes decode to exactly one
/// verifier program in its canonical wire form, and the program decode
/// carries its own completeness rule. A payload whose bytes decode to no
/// program, or whose program carries another role, rejects closed.
///
/// # Errors
///
/// Returns [`LogError::InvalidVerifierProgram`] for every decode and
/// role failure above.
pub fn decode_verifier_payload(bytes: &[u8]) -> Result<Program, Error> {
    let program = Program::decode(bytes).map_err(|_| LogError::InvalidVerifierProgram)?;
    if program.role() != ProgramRole::Verifier {
        return Err(LogError::InvalidVerifierProgram.into());
    }
    Ok(program)
}

/// frame the push-only prover program payload of an unlock container
///
/// The family payload carries the program's canonical wire bytes alone. A
/// prover program carries no public-input block, so the bytes name the
/// program's push steps alone.
///
/// # Examples
///
/// ```
/// use provenance_log::container::{decode_prover_payload, encode_prover_payload, unlock_prover_program};
///
/// let framed = encode_prover_payload(&unlock_prover_program());
/// assert_eq!(decode_prover_payload(&framed).unwrap(), unlock_prover_program());
/// ```
#[must_use]
pub fn encode_prover_payload(program: &Program) -> Vec<u8> {
    program.encode()
}

/// parse the framed push-only prover program payload of an unlock
/// container
///
/// The parse consumes the whole payload: the bytes decode to exactly one
/// prover program whose steps carry the `push` form alone, and the program
/// decode carries its own completeness rule. A payload whose bytes decode
/// to no program, a program whose role names the verifier, and a program
/// whose steps carry an instruction outside the push steps all reject
/// closed.
///
/// # Errors
///
/// Returns [`LogError::InvalidProverProgram`] for every decode, role,
/// and shape failure above.
pub fn decode_prover_payload(bytes: &[u8]) -> Result<Program, Error> {
    let program = Program::decode(bytes).map_err(|_| LogError::InvalidProverProgram)?;
    if program.role() != ProgramRole::Prover {
        return Err(LogError::InvalidProverProgram.into());
    }
    if program
        .instructions()
        .iter()
        .any(|instruction| !matches!(instruction, Instruction::Push { .. }))
    {
        return Err(LogError::InvalidProverProgram.into());
    }
    Ok(program)
}

/// the canonical push-only prover program of an unlock container
///
/// The unlock container's family payload frames this program. Its one step
/// pushes the entry's own authorization material: the prover run reads the
/// material the entry's proofs map carries at [`ENTRY_PROOF_NAME`] and
/// deposits it, and the paired verifier program's `push-proof` step
/// resolves the same id, through the deposit table the run recorded or
/// through the run state pairs the resolver serves directly.
///
/// # Examples
///
/// ```
/// use multi_transcript::{Instruction, ProgramRole};
/// use provenance_log::container::{ENTRY_PROOF_NAME, unlock_prover_program};
///
/// let program = unlock_prover_program();
/// assert_eq!(program.role(), ProgramRole::Prover);
/// match program.instructions().first() {
///     Some(Instruction::Push { data_id }) => {
///         assert_eq!(data_id, ENTRY_PROOF_NAME);
///     }
///     _ => panic!("the canonical unlock program pushes the entry material"),
/// }
/// ```
#[must_use]
pub fn unlock_prover_program() -> Program {
    Program::new(
        ProgramRole::Prover,
        vec![Instruction::Push {
            data_id: Vec::from(ENTRY_PROOF_NAME),
        }],
    )
    .expect("the canonical push-only program satisfies every cap and side rule")
}

/// the canonical lock program of the crate
///
/// The verifier program the crate installs for a log's locks: the run
/// opens the pairing's namespace ([`RUN_NAMESPACE`]), binds the unlock
/// container to the pending entry's position through the freshness, path,
/// and key checks, absorbs the canonical statement steps, squeezes the
/// `sign-message` challenge, pushes the `/proofs/entry/` authorization
/// material, and checks it against the signature key the log state
/// publishes at [`CANONICAL_STATE_KEY`]. The pairing resolves its state
/// ids against the log's root branch: the key path the program resolves is
/// the id every run context serves the same way, so one carried lock
/// governs the whole log and the entries that rotate the authorization key
/// publish at the same path.
///
/// # Examples
///
/// ```
/// use multi_transcript::Instruction;
/// use provenance_log::container::{ENTRY_PROOF_NAME, RUN_NAMESPACE, canonical_verifier_program};
///
/// let program = canonical_verifier_program();
/// match program.instructions().first() {
///     Some(Instruction::Open) => {
///         assert_eq!(program.role().id(), 0);
///     }
///     Some(_) | None => panic!("the canonical program opens the run namespace"),
/// }
/// let last = program.instructions().len().saturating_sub(2);
/// match program.instructions().get(last) {
///     Some(Instruction::PushProof { path, expected_type }) => {
///         assert_eq!(path, ENTRY_PROOF_NAME);
///         assert_eq!(expected_type, b"multisig");
///     }
///     _ => panic!("the canonical program pushes the entry material"),
/// }
/// ```
#[must_use]
pub fn canonical_verifier_program() -> Program {
    state_key_program(
        &crate::Key::try_from(CANONICAL_STATE_KEY).expect("the canonical state key path builds"),
    )
}

/// the state key path the canonical lock program anchors
///
/// The canonical program checks the unlock's proof against the signature
/// key the log's key-value state publishes at this path, and the key
/// rotations the entries publish flow through the same path: the state's
/// current value at the path is the authorized signer set the pairing
/// accepts, with the pending entry's own publishes resolving through the
/// proposed side of the run state.
pub const CANONICAL_STATE_KEY: &str = "/keys/primary";

/// the lock program that serves one state key path
///
/// The verifier program framing of [`canonical_verifier_program`] over a
/// named state key: the run opens the pairing's namespace, binds the
/// unlock container to the pending entry's position through the
/// freshness, path, and key checks, absorbs the canonical statement steps,
/// squeezes the `sign-message` challenge, pushes the `/proofs/entry/`
/// authorization material, and checks it against the signature key the run
/// state resolves under `key`'s path. The pairing run resolves its ids
/// against the log's root branch, so the id the program resolves is the
/// key path without its root separator and the resolution consults the
/// same absolute path in every branch a delegated entry carries. A
/// delegated branch locks its own key through this constructor over the
/// branch's absolute path, and the lock's statement names the branch it
/// governs through its context attribute ([`seal_lock`]).
///
/// # Examples
///
/// ```
/// use provenance_log::{Key, container::state_key_program};
///
/// let key: Key = "/keys/primary".try_into().unwrap();
/// let program = state_key_program(&key);
/// match program.instructions().last() {
///     Some(multi_transcript::Instruction::CheckSignature { key_id, label }) => {
///         assert_eq!(key_id, b"keys/primary");
///         assert_eq!(label, multi_proof::SIGN_MESSAGE_LABEL);
///     }
///     _ => panic!("the program closes with the state key's signature check"),
/// }
/// ```
#[must_use]
pub fn state_key_program(key: &crate::Key) -> Program {
    let state_key = key
        .as_str()
        .strip_prefix('/')
        .map_or_else(|| key.as_str().as_bytes(), str::as_bytes);
    let mut instructions = vec![
        Instruction::Open,
        Instruction::CheckFreshness,
        Instruction::CheckPath,
        Instruction::CheckKey,
    ];
    instructions.extend(default_program().into_instructions());
    instructions.push(Instruction::PushProof {
        path: Vec::from(ENTRY_PROOF_NAME),
        expected_type: Vec::from(MULTISIG_TYPE),
    });
    instructions.push(Instruction::CheckSignature {
        key_id: Vec::from(state_key),
        label: Vec::from(SIGN_MESSAGE_LABEL),
    });
    Program::new(ProgramRole::Verifier, instructions).expect(
        "the canonical program satisfies every cap and side rule of the \
        transcript crate",
    )
}

/// the canonical genesis verifier program
///
/// The verifier program the canonical genesis construction frames in the
/// container the VLAD signs. Its public-input block carries the values the
/// program's own checks read in index order: `public:<0>` the protocol
/// label, `public:<1>` the protocol version, `public:<2>` the sponge mode
/// of the active build, and `public:<3>` the ephemeral genesis public key
/// in its canonical `Multikey` encoding.
///
/// The absorb list runs in canonical order: the four block values, the
/// `/entry/` field ids in the entry's canonical field order with the
/// `/entry/vlad` id among them, the `/proofs/<name>` ids in canonical name
/// order except the entry's own authorization material, and the
/// `/locks/<n>` ids in index order. The traced list binds the genesis
/// authorization to the whole genesis entry before its challenge derives.
///
/// The program runs its steps in order:
///
/// 1. `open` — the deposit table the paired prover run deposited;
/// 2. the absorb list above;
/// 3. `challenge` — the `genesis` squeeze of 32 octets, the message the
///    genesis authorization signs;
/// 4. `push-vlad-signature` — the VLAD's own combined signature;
/// 5. `push-proof` — the `/proofs/entry/` genesis authorization, bound to
///    the `multisig` type;
/// 6. `check-combined-signature` under `public:<3>` — the identity commit
///    whose embedded message must equal the executing container's
///    canonical verifier-container bytes byte for byte;
/// 7. `check-detached-signature` under `public:<3>` — the genesis
///    authorization over the recorded `genesis` squeeze;
/// 8. the `and` verdict over the positions of the two checks.
///
/// # Arguments
///
/// * `ephemeral_public_key` - the ephemeral genesis public key the
///   ceremony pins, in its canonical `Multikey` encoding
/// * `publication_proof_names` - the names of the genesis entry's
///   key-publication evidence, which the program's absorb list enumerates
///   in canonical name order
/// * `lock_count` - the number of lock containers the genesis entry
///   carries, whose values the program's absorb list enumerates in index
///   order
///
/// # Examples
///
/// ```
/// use multi_transcript::Instruction;
/// use provenance_log::container::canonical_genesis_program;
///
/// # use multi_codec::Codec;
/// # use multi_key::Builder as MultikeyBuilder;
/// # let ephemeral: multi_key::Multikey = MultikeyBuilder::new(Codec::MlDsa65Priv)
/// #     .with_key_bytes(&[0x2a; 32])
/// #     .try_build()
/// #     .unwrap();
/// let program = canonical_genesis_program(&ephemeral, &[], 0);
/// let first = program.instructions().first().unwrap();
/// match first {
///     multi_transcript::Instruction::Open => {}
///     _ => panic!("the genesis program opens the deposit table"),
/// }
/// assert_eq!(program.public_inputs().len(), 4);
/// ```
#[must_use]
pub fn canonical_genesis_program(
    ephemeral_public_key: &multi_key::Multikey,
    publication_proof_names: &[String],
    lock_count: usize,
) -> Program {
    let block: Vec<Vec<u8>> = vec![
        Vec::from(GENESIS_DOMAIN),
        Vec::from(Varuint(PROTOCOL_VERSION)),
        Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
        Vec::from(ephemeral_public_key.clone()),
    ];
    let mut instructions = vec![Instruction::Open];
    for position in 0..4usize {
        instructions.push(Instruction::Absorb {
            data_id: public_input_id(position),
        });
    }
    for field in ENTRY_FIELDS {
        instructions.push(Instruction::Absorb {
            data_id: Vec::from(*field),
        });
    }
    let mut names: Vec<&str> = publication_proof_names.iter().map(String::as_str).collect();
    names.sort_unstable();
    for name in names {
        let path = format!("/proofs/{name}");
        // the authorization's own proof name stays out of the absorb
        // list: the program pushes that proof and checks it, so absorbing
        // it would fold the evidence into its own verification
        if path.as_bytes() == ENTRY_PROOF_NAME {
            continue;
        }
        instructions.push(Instruction::Absorb {
            data_id: path.into_bytes(),
        });
    }
    for index in 0..lock_count {
        let path = format!("/locks/{index}");
        instructions.push(Instruction::Absorb {
            data_id: path.into_bytes(),
        });
    }
    instructions.push(Instruction::Challenge {
        label: Vec::from(GENESIS_LABEL),
        out_len: 32,
    });
    instructions.push(Instruction::PushVladSignature);
    instructions.push(Instruction::PushProof {
        path: Vec::from(ENTRY_PROOF_NAME),
        expected_type: Vec::from(MULTISIG_TYPE),
    });
    instructions.push(Instruction::CheckCombinedSignature {
        key_id: public_input_id(3),
    });
    instructions.push(Instruction::CheckDetachedSignature {
        key_id: public_input_id(3),
    });
    let first = instructions.len() - 2;
    let second = instructions.len() - 1;
    instructions.push(Instruction::And { first, second });
    Program::new_with_public_inputs(ProgramRole::Verifier, instructions, block).expect(
        "the canonical genesis program satisfies every cap and side rule of \
        the transcript crate",
    )
}

/// the authorized entry's position set the standing root program binds
///
/// The block carries the entry's seqno and its three links in the
/// encodings the entry view publishes: the previous-entry link, the
/// lipmaa link, and the genesis-or-foot link.
#[derive(Clone, Copy, Debug)]
pub struct StandingRootPosition<'a> {
    /// the seqno of the entry the program authorizes
    pub seqno: u64,
    /// the entry's previous-entry link, in its canonical multihash encoding
    pub prev_link: &'a [u8],
    /// the entry's lipmaa link, in its canonical multihash encoding
    pub lipmaa_link: &'a [u8],
    /// the log's genesis or foot link, in its canonical multihash encoding;
    /// the genesis entry's own foot value is the empty value, because the
    /// foot of the genesis entry is the entry's own hash
    pub foot_link: &'a [u8],
}

/// the canonical standing root authorization program
///
/// The verifier program the root key path carries: the canonical program
/// the standing root locks frame, re-sealed per authorized entry over its
/// public-input block. The block opens with the canonical context prefix
/// the statement protocol's trace rule pins, and then carries the
/// authorized entry's position set and its two root keys. The nine block
/// values in index order: `public:<0>` the protocol label of the statement
/// domain, `public:<1>` the protocol version, and `public:<2>` the sponge
/// mode of the active build, as the canonical context prefix; `public:<3>`
/// the authorized entry's seqno in its canonical varuint encoding;
/// `public:<4>` through `public:<6>` the entry's previous, lipmaa, and
/// genesis-or-foot links in their canonical multihash encodings, where the
/// genesis entry's own foot value is the empty value; `public:<7>` the
/// threshold recovery public key; and `public:<8>` the single-signer
/// public key, both in their canonical `Multikey` encodings as the run
/// state publishes them.
///
/// The absorb list runs in canonical order: the nine block values, the
/// vlad, the published `/keys/recovery` value, the published
/// `/keys/primary` value, `/entry/ops`, the `/locks/<n>` values of the
/// entry in index order, and the `/proofs/<name>` values in canonical name
/// order except `/proofs/entry/`. The absorbed values bind the
/// authorization to the whole lock set: every prover proof of the pairing
/// commits to the locks of the current entry, along with the other
/// absorbed data, before the challenge that generates the proof data
/// derives.
///
/// The program runs its steps in order: `open`; the absorb list above; the
/// `sign-message` squeeze of 32 octets; the `push-proof` step that pushes
/// the `/proofs/entry/` authorization material bound to the `multisig`
/// type; the threshold check under `public:<7>`; the single-signer check
/// under `public:<8>`; and the `or` verdict over the positions of the two
/// checks. A threshold-material entry succeeds at count 0: the threshold
/// check succeeds and the single-signer check fails and returns the
/// material. A single-signer entry succeeds at count 1: the threshold
/// check fails, returns the material, and the single-signer check
/// succeeds. An entry whose material satisfies neither check rejects
/// closed.
///
/// # Arguments
///
/// * `position` - the authorized entry's position set
///   ([`StandingRootPosition`]), whose seqno and three links the block
///   carries
/// * `recovery_public_key` - the published `/keys/recovery` value, in its
///   canonical `Multikey` encoding
/// * `primary_public_key` - the published `/keys/primary` value, in its
///   canonical `Multikey` encoding
/// * `publication_proof_names` - the names of the entry's key-publication
///   evidence, which the program's absorb list enumerates in canonical
///   name order
/// * `lock_count` - the number of lock containers the entry carries, whose
///   values the program's absorb list enumerates in index order
///
/// # Examples
///
/// ```
/// use multi_transcript::Instruction;
/// use provenance_log::container::{standing_root_program, StandingRootPosition};
///
/// let program = standing_root_program(
///     &StandingRootPosition {
///         seqno: 1,
///         prev_link: b"",
///         lipmaa_link: b"",
///         foot_link: b"",
///     },
///     b"",
///     b"",
///     &[],
///     0,
/// );
/// assert_eq!(program.public_inputs().len(), 9);
/// let verdict = program.instructions().last().unwrap();
/// match verdict {
///     Instruction::Or { first, second } => {
///         assert_eq!(*first + 1, *second);
///     }
///     _ => panic!("the root program closes with the two-check or verdict"),
/// }
/// ```
#[must_use]
pub fn standing_root_program(
    position: &StandingRootPosition<'_>,
    recovery_public_key: &[u8],
    primary_public_key: &[u8],
    publication_proof_names: &[String],
    lock_count: usize,
) -> Program {
    // the context prefix the trace rule pins: a traced program whose
    // block carries values opens with the canonical context prefix, in
    // the protocol label, version, and active sponge mode order the
    // statement protocol names
    let block: Vec<Vec<u8>> = vec![
        Vec::from(GENESIS_DOMAIN),
        Vec::from(Varuint(PROTOCOL_VERSION)),
        Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
        Vec::from(Varuint(position.seqno)),
        Vec::from(position.prev_link),
        Vec::from(position.lipmaa_link),
        Vec::from(position.foot_link),
        Vec::from(recovery_public_key),
        Vec::from(primary_public_key),
    ];
    let mut instructions = vec![Instruction::Open];
    for position in 0..9usize {
        instructions.push(Instruction::Absorb {
            data_id: public_input_id(position),
        });
    }
    instructions.push(Instruction::Absorb {
        data_id: Vec::from(LOG_VLAD_ID),
    });
    instructions.push(Instruction::Absorb {
        data_id: Vec::from(RECOVERY_KEY_ID),
    });
    instructions.push(Instruction::Absorb {
        data_id: Vec::from(PRIMARY_KEY_ID),
    });
    instructions.push(Instruction::Absorb {
        data_id: Vec::from(ENTRY_OPS_ID),
    });
    for index in 0..lock_count {
        let path = format!("/locks/{index}");
        instructions.push(Instruction::Absorb {
            data_id: path.into_bytes(),
        });
    }
    let mut names: Vec<&str> = publication_proof_names.iter().map(String::as_str).collect();
    names.sort_unstable();
    for name in names {
        let path = format!("/proofs/{name}");
        // the authorization's own proof name stays out of the absorb
        // list: the program pushes that proof, and the mint pairs the
        // program's proof at that name, so absorbing it would fold the
        // evidence into its own verification
        if path.as_bytes() == ENTRY_PROOF_NAME {
            continue;
        }
        instructions.push(Instruction::Absorb {
            data_id: path.into_bytes(),
        });
    }
    instructions.push(Instruction::Challenge {
        label: Vec::from(SIGN_MESSAGE_LABEL),
        out_len: SIGN_MESSAGE_LEN,
    });
    instructions.push(Instruction::PushProof {
        path: Vec::from(ENTRY_PROOF_NAME),
        expected_type: Vec::from(MULTISIG_TYPE),
    });
    instructions.push(Instruction::CheckDetachedSignature {
        key_id: public_input_id(7),
    });
    instructions.push(Instruction::CheckDetachedSignature {
        key_id: public_input_id(8),
    });
    let first = instructions.len() - 2;
    let second = instructions.len() - 1;
    instructions.push(Instruction::Or { first, second });
    Program::new_with_public_inputs(ProgramRole::Verifier, instructions, block).expect(
        "the standing root program satisfies every cap and side rule of the \
        transcript crate",
    )
}

/// seal one lock container of the entry
///
/// The lock carries the verifier role, the signed-challenge family, and
/// the log-event-authorization purpose whose framing the entry's
/// authorization runs consume. The framed verifier program payload and the
/// suite name the statement rules require. The subject attribute carries
/// the pending position's subject, the log's VLAD canonical bytes the
/// pairing's binding check compares, so a lock speaks for one log. The
/// freshness of the pending position rides the statement as the seal-time
/// derivation the position context produces: the pairing's program runs
/// bind the unlock container, not the lock's freshness, so a carried lock
/// serves every entry of one log. A context binds the lock to the pending
/// record's published path. The statement rules run at build, so the
/// returned container is valid by construction.
///
/// # Arguments
///
/// * `program` - the verifier program the lock payload frames
/// * `suite` - the scheme suite the lock statement carries
/// * `position` - the pending entry's position context
/// * `context` - an optional key path the lock statement names; the
///   pending record's published path must equal it when present
/// * `comment` - an optional comment the lock statement carries
///
/// # Errors
///
/// Returns the statement-rule errors of the build, which include the
/// registry's fail-closed errors for an unknown or gate-pending suite and
/// a suite whose purpose table does not serve the lock's purpose.
pub fn seal_lock(
    program: &Program,
    suite: &str,
    position: &PositionContext,
    context: Option<&str>,
    comment: Option<&str>,
) -> Result<Multiproof, Error> {
    let freshness = position.derive_freshness()?;
    let mut lock = Builder::new(
        Role::Verifier,
        Family::SignedChallenge,
        Purpose::LogEventAuthorization,
    )
    .with_payload(encode_verifier_payload(program))
    .with_subject(&position.subject)
    .with_scheme_suite(suite)
    .with_freshness(&freshness)
    .with_sponge_mode(SpongeMode::ACTIVE);
    if let Some(context) = context {
        lock = lock.with_context(context);
    }
    if let Some(comment) = comment {
        lock = lock.with_comment(comment);
    }
    Ok(lock.try_build()?)
}

/// seal the first lock of a fresh log
///
/// The first lock is the verifier container the VLAD signs: the log's
/// identity commit embeds the container bytes as its message, so the
/// container the pairing runs for the log's first entry is the container
/// the VLAD signed, byte for byte. The canonical construction of the log
/// mints the container first, signs it into the VLAD, and hands the VLAD
/// to the log builder, whose seeding reads the message back.
///
/// # Arguments
///
/// * `vlad` - the log's VLAD identifier, whose message names the container
///
/// # Errors
///
/// Returns [`LogError::InvalidVerifierProgram`] when the VLAD's message
/// decodes to no verifier container.
///
/// # Examples
///
/// ```
/// use multi_codec::Codec;
/// use multi_hash::Multihash;
/// use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
/// use multi_proof::Multiproof;
/// use multi_trait::Null as _;
/// use multi_vlad::{vlad, Vlad};
/// use provenance_log::container::{
///     first_lock, seal_lock, standing_root_program, StandingRootPosition,
/// };
/// use provenance_log::types::SeqNo;
/// use provenance_log::{entry, proposal_position};
/// use std::collections::BTreeMap;
///
/// let secret = KeyBuilder::new(Codec::MlDsa65Priv)
///     .with_key_bytes(&[0x3c; 32])
///     .try_build()
///     .unwrap();
///
/// // the throwaway seqno-0 position the seed container seals over
/// let staged = entry::Builder::default()
///     .with_vlad(&Vlad::null())
///     .with_seqno(SeqNo::FIRST)
///     .with_ops(&[])
///     .with_unlock(&Multiproof::null())
///     .try_build(|_| Ok(BTreeMap::new()))
///     .unwrap();
/// let throwaway = proposal_position(&staged, &Vlad::null(), &Multihash::default()).unwrap();
/// let null_link = Vec::from(Multihash::default());
/// let public: Multikey = ViewBuilder::new(&secret)
///     .conv()
///     .build()
///     .unwrap()
///     .to_public_key()
///     .unwrap();
/// let public = Vec::from(public);
///
/// let lock = seal_lock(
///     &standing_root_program(
///         &StandingRootPosition {
///             seqno: 0,
///             prev_link: &null_link,
///             lipmaa_link: &null_link,
///             foot_link: &[],
///         },
///         &public,
///         &public,
///         &[],
///         1,
///     ),
///     "ml-dsa-65-v1",
///     &throwaway.position(),
///     None,
///     None,
/// )
/// .unwrap();
/// let vlad = vlad::Builder::default()
///     .with_signing_key(&secret)
///     .with_message(&Vec::from(lock.clone()))
///     .try_build()
///     .unwrap();
/// let first = first_lock(&vlad).unwrap();
/// assert_eq!(Vec::from(first.clone()), Vec::from(lock.clone()));
/// ```
pub fn first_lock(vlad: &Vlad) -> Result<Multiproof, Error> {
    Multiproof::try_from(vlad.message()).map_err(|_| LogError::InvalidVerifierProgram.into())
}

/// the minted unlock carrier of one pairing, its authorization material,
/// and the advanced key of a stateful signing codec
///
/// The `unlock` is the prover container the entry's unlock field carries:
/// its statement binds the author the secret key derives, and its family
/// payload frames the canonical push-only prover program. The `material`
/// is the detached `Multisig` the mint signed over the challenge the
/// governing lock's program squeezes: the entry's proofs map carries it at
/// the `/proofs/entry/` name. The `advanced_key` carries the successor
/// state of a stateful signing key, or `None` for the stateless codecs:
/// the caller must persist it before the next signature of the same key.
#[derive(Debug, Clone)]
pub struct CreatedUnlock {
    /// the prover container the entry's unlock field carries
    pub unlock: Multiproof,
    /// the detached authorization material the entry's proofs map carries
    /// at the `/proofs/entry/` name
    pub material: Vec<u8>,
    /// the advanced secret key of a stateful signature, or `None` for the
    /// stateless codecs
    pub advanced_key: Option<multi_key::Multikey>,
}

/// compose the unlock carrier of one signed-challenge pairing
///
/// The prover container the entry's unlock field carries: the minted
/// statement's attribute set with the framed push-only program
/// ([`unlock_prover_program`]) as the family payload. The container carries
/// the governing lock's own purpose, scheme suite, and context binding over
/// the author the caller's public key names, and the pending entry's
/// position freshness. The container is proof free: the mint signs the
/// challenge and the material rides the entry's proofs map at the
/// `/proofs/entry/` name.
///
/// A caller that needs the carrier bytes before
/// [`build_unlock`](self::build_unlock) runs the mint — a genesis mint
/// whose producing mirror mirrors the `/entry/` self-link the carrier's
/// own bytes compose — composes the carrier first and mirrors it, and the
/// recomposition inside the mint composes the same bytes.
///
/// # Arguments
///
/// * `lock` - the governing lock container, whose purpose, suite, and
///   context binding the carrier carries
/// * `update` - the pending entry's position record, whose derived
///   freshness the carrier binds
/// * `public_key` - the author's public key the carrier names
///
/// # Errors
///
/// Returns [`LogError::ProgramRejected`] for a governing lock that names
/// no scheme suite or a suite that does not decode as UTF-8, and the
/// statement-rule errors of the carrier build.
pub fn compose_unlock_carrier(
    lock: &Multiproof,
    update: &UpdateContext,
    public_key: &multi_key::Multikey,
) -> Result<Multiproof, Error> {
    // the suite the governing lock's own attribute set carries
    let suite_bytes =
        lock.attributes
            .get(&AttrId::SchemeSuite)
            .ok_or(LogError::ProgramRejected {
                msg: "the governing lock statement carries no scheme suite".to_string(),
            })?;
    let suite =
        String::from_utf8(suite_bytes.clone()).map_err(|error| LogError::ProgramRejected {
            msg: format!("the scheme suite does not decode as UTF-8: {error}"),
        })?;
    let freshness = update.derived_freshness()?;
    // the unlock carrier: the minted statement's attribute set, with the
    // framed push-only program as the family payload
    let program = unlock_prover_program();
    let mut carrier = Builder::new(Role::Prover, Family::SignedChallenge, lock.purpose())
        .with_payload(encode_prover_payload(&program))
        .with_key_algorithm(public_key.codec())
        .with_public_key(&Vec::from(public_key.clone()))
        .with_subject(&update.subject)
        .with_freshness(&freshness)
        .with_scheme_suite(&suite)
        .with_sponge_mode(SpongeMode::ACTIVE);
    carrier = match lock.attributes.get(&AttrId::Context) {
        Some(context) => carrier.with_context(context),
        None => carrier.with_key_purpose(0),
    };
    Ok(carrier.try_build()?)
}

/// mint the unlock container and the authorization material of one entry
///
/// The mint runs the producer builder of the statement protocol over the
/// governing lock container: it traces the lock's framed verifier program
/// absorb list against the producing context the caller serves, squeezes
/// the challenge the program's own `challenge` step names, and signs the
/// challenge detached through the author's secret key. The minted
/// statement's detached signature is the authorization material, and the
/// mint's producing classes resolve the ids the program's absorb list
/// names from the verifier-run state the caller mirrors: the key-value
/// paths the verifier run resolves over its own run state have no producing
/// side, so the caller supplies their producing values verbatim. The
/// unlock carrier's own bytes mirror under the `/entry/unlock` id without
/// a caller value, because the carrier composes before the mint signs.
///
/// A stateful signing codec consumes one leaf through the signature, and
/// the advanced key the flow returns is the caller's to persist before the
/// next signature of the same key.
///
/// # Arguments
///
/// * `secret_key` - the author's secret key the material proves
/// * `lock` - the governing lock container the pairing runs
/// * `update` - the pending entry's position record
/// * `supplied` - the producing mirror of the ids the lock's program
///   resolves over the verifier run's state, over the resolver's id forms
///
/// # Errors
///
/// Returns [`LogError::ProgramRejected`] for a lock that breaks the
/// mint's fail-closed set — a lock of another role or family, a payload
/// that frames no verifier program, a mode the build does not run, an
/// unresolvable or oversized absorb id, and the statement-rule,
/// registry, and allowlist errors the mint reports — and the errors of
/// the container builds.
pub fn build_unlock(
    secret_key: &multi_key::Multikey,
    lock: &Multiproof,
    update: &UpdateContext,
    supplied: &SuppliedValues,
) -> Result<CreatedUnlock, Error> {
    let public_key = multi_key::ViewBuilder::new(secret_key)
        .conv()
        .build()
        .map_err(|error| LogError::ProgramRejected {
            msg: error.to_string(),
        })?
        .to_public_key()
        .map_err(|error| LogError::ProgramRejected {
            msg: error.to_string(),
        })?;

    // the unlock carrier: the minted statement's attribute set, with the
    // framed push-only program as the family payload
    let unlock = compose_unlock_carrier(lock, update, &public_key)?;

    // the mint: the unlock carrier's own bytes ride the producing mirror
    // under the /entry/unlock id the genesis program absorbs
    let program = unlock_prover_program();
    let mut supplied = supplied.clone();
    supplied.insert(Vec::from(b"/entry/unlock"), Vec::from(unlock.clone()));
    let created = ProverMultiproof::builder(lock)
        .with_prover_program(&program)
        .with_context(update)
        .with_supplied(supplied)
        .with_signing_key(secret_key)
        .build()
        .map_err(|error| LogError::ProgramRejected {
            msg: error.to_string(),
        })?;
    Ok(CreatedUnlock {
        unlock,
        material: Vec::from(created.proof.payload()),
        advanced_key: created.advanced_key,
    })
}

/// seal the path-attributed authorization evidence of one affected key path
///
/// The site's authorization duty for one pending entry names one key path
/// and demands one proven authorization container per affected path. The
/// evidence is the prover statement of the log-event-authorization
/// purpose whose context attribute carries the key path it speaks for:
/// the uniform pipeline routes it against that path's record and binds it
/// through the freshness, path, and key checks. The `purpose`-shaped
/// framing of the crate's own prover entry point [`build_unlock`] does not
/// carry a context attribute unless the governing lock carries one — the
/// purpose and the context argument couple in the protocol's prover
/// surface — so this companion composes the same statement shape with one.
///
/// A stateful signing codec consumes one leaf through the signature, and
/// the advanced key the flow returns is the caller's to persist before
/// the next signature of the same key.
///
/// # Arguments
///
/// * `secret_key` - the author's secret key the evidence proves
/// * `suite` - the scheme suite the statement carries
/// * `position` - the pending entry's position context
/// * `context` - the key path the evidence speaks for
///
/// # Errors
///
/// Returns the registry's fail-closed errors for an unknown or gate-pending
/// suite and a suite whose proof codec the build does not authorize for the
/// authorization purpose, and the multi-proof statement, multi-key, and
/// transcript errors of the signing flow.
pub fn path_authorization_pop(
    secret_key: &multi_key::Multikey,
    suite: &str,
    position: &PositionContext,
    context: &str,
) -> Result<CreatedPop, Error> {
    use multi_proof::registry;

    // the registry's fail-closed resolution: an unknown or gate-pending
    // suite rejects before any signature work, and the statement purpose
    // consults its codec allowlist
    let row = registry::suite_for_name(suite).ok_or_else(|| LogError::ProgramRejected {
        msg: format!("the suite {suite} does not serve this build's registry"),
    })?;
    if matches!(row.status, registry::SuiteStatus::GatePending) {
        return Err(LogError::ProgramRejected {
            msg: format!("the suite {suite} is gate-pending"),
        }
        .into());
    }
    let proof_codec = row.proof_codec.ok_or_else(|| LogError::ProgramRejected {
        msg: format!("the suite {suite} carries no proof codec"),
    })?;
    multi_proof::allowlist::authorize_log_event(proof_codec)?;

    // the statement speaks for the public key the secret key derives
    let public_key = multi_key::ViewBuilder::new(secret_key)
        .conv()
        .build()
        .map_err(|error| LogError::ProgramRejected {
            msg: error.to_string(),
        })?
        .to_public_key()
        .map_err(|error| LogError::ProgramRejected {
            msg: error.to_string(),
        })?;
    let freshness = position.derive_freshness()?;

    // the statement shape of the evidence: the log-event-authorization
    // purpose with the context attribute of the key path it speaks for
    let statement = |proof_data: &[u8]| -> Result<Multiproof, Error> {
        Ok(Builder::new(
            Role::Prover,
            Family::SignedChallenge,
            Purpose::LogEventAuthorization,
        )
        .with_payload(proof_data.to_vec())
        .with_key_algorithm(public_key.codec())
        .with_public_key(&Vec::from(public_key.clone()))
        .with_subject(&position.subject)
        .with_freshness(&freshness)
        .with_scheme_suite(suite)
        .with_sponge_mode(SpongeMode::ACTIVE)
        .with_context(context)
        .try_build()?)
    };

    // the placeholder and the final statement derive one identical
    // challenge: the transcript binds the proof-free statement, so the
    // proof material proves over the final statement's own challenge
    let placeholder = statement(&[0u8; 1])?;
    let mut ts = statement_transcript(&placeholder)?;
    let challenge = sign_message_challenge(&placeholder, &mut ts)?;

    // a stateful signing key consumes one leaf; the advanced state returns
    // to the caller, who must persist it before the next signature
    let key_error = |error: multi_key::Error| {
        Error::from(LogError::ProgramRejected {
            msg: error.to_string(),
        })
    };
    let signing_key = multi_key::ViewBuilder::new(secret_key)
        .sign()
        .build()
        .map_err(key_error)?;
    let (payload, advanced_key) = if row.one_time == registry::OneTimeProperty::OneTime {
        let (signed, advanced) = signing_key
            .sign_advance(&challenge, false, None)
            .map_err(key_error)?;
        (Vec::from(signed), Some(advanced))
    } else {
        (
            Vec::from(
                signing_key
                    .sign(&challenge, false, None)
                    .map_err(key_error)?,
            ),
            None,
        )
    };
    let proof = statement(&payload)?;
    Ok(CreatedPop {
        proof,
        advanced_key,
    })
}

/// the outcome of one winning two-stage run
///
/// The run's own guard carries the one-time-state consumption the winning
/// pair's verification performed. The export of that guard is the
/// consumption record the entry reports, and only the winning run's
/// record merges into the entry's report. A guardless run of a stateless
/// codec reports an empty record.
#[derive(Debug)]
pub struct RunOutcome {
    /// the guard export of the winning run's one-time-state consumption
    pub consumed: Vec<u8>,
}

/// run one lock container's two-stage pairing over one unlock container
///
/// The pairing runs in protocol order:
///
/// 1. the container rules: the lock carries the verifier role, the unlock
///    the prover role, both carry the signed-challenge family, and both
///    statements satisfy the statement rules;
/// 2. the framed programs: the lock's family payload frames the verifier
///    program the run executes, and the unlock's family payload frames the
///    push-only prover program the run deposits;
/// 3. the prover run: the push-only program resolves the ids its push
///    steps name over the run state and records the deposit table under
///    [`RUN_NAMESPACE`];
/// 4. the verifier run: the program opens the deposit table as its first
///    step, re-traces its own absorb list over the run state, executes its
///    checks, and reads its keys from the public-input block and the run
///    state it names; the executing lock container's canonical
///    verifier-container bytes ride the run for the container-internal
///    identity checks.
///
/// The run context is the caller's: a caller that runs several
/// lock-unlock pairs of one entry composes one fresh [`ScriptContext`]
/// per pair, seeded from the same log state, so every pair's namespace
/// binding starts empty. A caller that serves the pairing's
/// `push-vlad-signature` step installs the VLAD's own combined signature
/// on the host before the run. A caller that supplies a guard owns the
/// one-time-state consumption of stateful signature codecs through it. A
/// guardless run of a stateful codec rejects through the check that
/// consumes a position's own unguarded rule.
///
/// # Errors
///
/// Returns [`LogError::ProgramRejected`] with the executor's reason for a
/// rejected run, [`LogError::InvalidVerifierProgram`] for a family
/// payload that frames no verifier program,
/// [`LogError::InvalidProverProgram`] for a payload that frames no
/// push-only program, and the container-role errors of the carrier rules.
pub fn run_two_stage(
    unlock: &Multiproof,
    lock: &Multiproof,
    update: &UpdateContext,
    host: &mut ScriptContext,
    mut guard: Option<&mut SignStateGuard>,
) -> Result<RunOutcome, Error> {
    if lock.role() != Role::Verifier {
        return Err(LogError::NotVerifierContainer.into());
    }
    if unlock.role() != Role::Prover {
        return Err(LogError::NotProverContainer.into());
    }
    if lock.family() != Family::SignedChallenge || unlock.family() != Family::SignedChallenge {
        return Err(LogError::ProgramRejected {
            msg: "the entry carries a family the signed-challenge pairing does \
                not serve"
                .to_string(),
        }
        .into());
    }
    lock.validate_statement()?;
    unlock.validate_statement()?;

    let program = decode_verifier_payload(lock.payload())?;
    let prover_program = decode_prover_payload(unlock.payload())?;

    let supplied = SuppliedValues::new();
    host.run_prover_program(
        RUN_NAMESPACE,
        &prover_program,
        Some(unlock),
        Some(update),
        &supplied,
    )
    .map_err(|error| LogError::ProgramRejected { msg: error })?;

    let container_bytes: Vec<u8> = Vec::from(lock.clone());
    host.run_verifier_program(
        RUN_NAMESPACE,
        &program,
        Some(unlock),
        update,
        &supplied,
        Some(&container_bytes),
        guard.as_deref_mut(),
    )
    .map_err(|error| LogError::ProgramRejected { msg: error })?;

    Ok(RunOutcome {
        consumed: guard.map_or_default(|guard| guard.export()),
    })
}

/// a minimal site-local container of the lib tests
///
/// The structurally valid container the lib-test builders seed their
/// entries' lock and unlock fields with: a site-local prover container
/// whose family and purpose sit in the open site-local range, so no
/// registry consult runs at build. Nothing in the log runtime verifies
/// these containers; the fixtures exist for the structural tests only,
/// and each of them carries the comment that distinguishes it.
#[cfg(test)]
pub(crate) fn test_container(comment: &str) -> Multiproof {
    use multi_proof::{Builder, SITE_LOCAL_BASE};

    Builder::new(
        Role::Prover,
        Family::SiteLocal(SITE_LOCAL_BASE),
        Purpose::SiteLocal(SITE_LOCAL_BASE),
    )
    .with_comment(comment)
    .with_role_name("example-site")
    .with_algorithm_name("example-proof-v1")
    .with_sponge_mode(SpongeMode::ACTIVE)
    .with_payload(vec![0x00])
    .try_build()
    .expect("the minimal site-local container satisfies the statement rules")
}
