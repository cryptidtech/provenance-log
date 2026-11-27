// SPDX-License-Identifier: Apache-2.0

//! The multiproof container carriers of the entry's lock and unlock fields
//!
//! Locks hold verifier multiproof containers and the unlock holds an
//! explicit prover multiproof container. Both are [`Multiproof`] values of
//! the `multi-proof` statement protocol, and the executor of
//! [`log`](crate::log) runs every entry's authorization through the
//! protocol's two-stage pairing:
//!
//! 1. the lock container's family payload carries the verifier program
//!    the executor runs, framed the way the mpcith family frames its
//!    verifier payload: one `Varbytes` field over the program's canonical
//!    wire bytes ([`encode_verifier_payload`] and
//!    [`decode_verifier_payload`]). The canonical lock program of the
//!    crate ([`canonical_verifier_program`]) opens the pairing's
//!    namespace, binds the unlock container to the pending entry's
//!    position through the freshness, path, and key checks, and checks the
//!    unlock's proof against the signature key the log state publishes at
//!    [`CANONICAL_STATE_KEY`]. A log that serves other states' keys frames
//!    its own program through [`state_key_program`].
//! 2. the lock container binds the log itself: its subject attribute
//!    carries the log's VLAD canonical bytes ([`seal_lock`] stamps it),
//!    and the pairing rejects a run whose record subject the lock does
//!    not speak for. A lock that names a key path through its context
//!    attribute binds the pending record's published path.
//! 3. the unlock container is the evidence every program run resolves:
//!    its statement binds the author's public key, the position-derived
//!    freshness, and the key path it speaks for, and its family payload
//!    carries the proof material. The position the unlock binds is the
//!    pending entry's own: the proposal content bytes ([`crate::log`]'s
//!    update content) cover the entry's operation region alone, so the
//!    unlock's identity survives the container swap the builder performs.
//! 4. the derived prover program ([`derive_prover_program`]) is the only
//!    source of the prover side of the pairing: the executor derives it
//!    over the framed verifier program and runs it first. The prover run
//!    seals its run state under the namespace name [`RUN_NAMESPACE`], and
//!    the verifier run opens that state before re-deriving the run's
//!    absorb history. Both runs resolve over the unlock container, so the
//!    re-derived history pairs the sealed state. A seal that does not
//!    pair rejects the run: an open instruction of another id, a
//!    checkpoint the verifier run's history does not reproduce, and a
//!    prover run that sealed nothing are the pairing failures the
//!    executor rejects closed.
//! 5. the family verification closes the pairing: the `sign-message`
//!    squeeze the run records is the challenge, and the unlock container's
//!    family payload verifies for it. A program whose own family check
//!    instruction (`check-signature`, `check-evidence`, or
//!    `verify-family`) verifies the proof carries the family verification
//!    inside the run, and the carrier runs no second verification over
//!    such a program.
//!
//! A lock of another role, an unlock of another role, a container that
//! breaks the statement rules, a family payload that frames no program,
//! and a run the executor rejects closed.

use crate::{error::LogError, Error};
use multi_proof::prover::CreatedPop;
use multi_proof::{
    create_authorization_pop, default_program, derive_prover_program, verify_proof, Builder,
    Family, Multiproof, PositionContext, Purpose, Role, ScriptContext, SignStateGuard,
    SuppliedValues, UpdateContext, SIGN_MESSAGE_LABEL, SIGN_MESSAGE_LEN,
};
use multi_trait::{EncodeInto as _, TryDecodeFrom as _};
use multi_transcript::{Instruction, Program, ProgramRole};
use multi_util::CodecInfo as _;
use multi_util::Varbytes;

/// the namespace name the two-stage pairing binds
///
/// The derived prover run seals its run state under this name and the
/// verifier program's open instruction names the same id. The pairing
/// binds one namespace: a verifier program whose open instruction names
/// another id rejects against the seal the executor holds.
pub const RUN_NAMESPACE: &str = "provenance-log/unlock";

/// the framed verifier program payload of a lock container
///
/// The family payload frames the program alone: one `Varbytes` field over
/// the program's canonical wire bytes. The framing mirrors the mpcith
/// family's verifier payload convention, whose first field frames the
/// program the same way; the signed-challenge family carries no additional
/// field, so trailing payload bytes reject closed.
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
    Varbytes::new(program.encode()).encode_into()
}

/// parse the framed verifier program payload of a lock container
///
/// The parse consumes the whole payload in framing order: the `Varbytes`
/// field carries the program's canonical wire bytes, and the program
/// decode carries its own completeness rule. A payload that carries no
/// varbytes field, a field whose bytes decode to no program, or trailing
/// payload bytes is a parse failure.
///
/// # Errors
///
/// Returns [`LogError::InvalidVerifierProgram`] for every framing and
/// decode failure above.
pub fn decode_verifier_payload(bytes: &[u8]) -> Result<Program, Error> {
    let (program_bytes, rest) =
        Varbytes::try_decode_from(bytes).map_err(|_| LogError::InvalidVerifierProgram)?;
    if !rest.is_empty() {
        return Err(LogError::InvalidVerifierProgram.into());
    }
    Program::decode(program_bytes.as_bytes()).map_err(|_| LogError::InvalidVerifierProgram.into())
}

/// the canonical lock program of the crate
///
/// The verifier program the crate installs for a log's locks: the run
/// opens the pairing's namespace ([`RUN_NAMESPACE`]), binds the unlock
/// container to the pending entry's position through the freshness, path,
/// and key checks, absorbs the canonical statement steps, squeezes the
/// `sign-message` challenge, and checks the unlock's proof against the
/// signature key the log state publishes at [`CANONICAL_STATE_KEY`]. The
/// pairing resolves its state ids against the log's root branch: the
/// key path the program resolves is the id every run context serves the
/// same way, so one carried lock governs the whole log and the entries
/// that rotate the authorization key publish at the same path.
///
/// # Examples
///
/// ```
/// use multi_transcript::Instruction;
/// use provenance_log::container::{canonical_verifier_program, RUN_NAMESPACE};
///
/// let program = canonical_verifier_program();
/// match program.instructions().first() {
///     Some(Instruction::Open { seal_id }) => {
///         assert_eq!(seal_id, RUN_NAMESPACE.as_bytes());
///     }
///     _ => panic!("the canonical program opens the run namespace"),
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
/// freshness, path, and key checks, absorbs the canonical statement
/// steps, squeezes the `sign-message` challenge, and checks the unlock's
/// proof against the signature key the run state resolves under `key`'s
/// path. The pairing run resolves its ids against the log's root branch,
/// so the id the program resolves is the key path without its root
/// separator and the resolution consults the same absolute path in every
/// branch a delegated entry carries. A delegated branch locks its own
/// key through this constructor over the branch's absolute path, and
/// the lock's statement names the branch it governs through its context
/// attribute ([`seal_lock`]).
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
        Instruction::Open {
            seal_id: Vec::from(RUN_NAMESPACE),
        },
        Instruction::CheckFreshness,
        Instruction::CheckPath,
        Instruction::CheckKey,
    ];
    instructions.extend(default_program().into_instructions());
    instructions.push(Instruction::CheckSignature {
        key_id: Vec::from(state_key),
        label: Vec::from(SIGN_MESSAGE_LABEL),
    });
    Program::new(ProgramRole::Verifier, instructions).expect(
        "the canonical program satisfies every cap and side rule of the \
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
/// freshness of the pending position rides the statement as the
/// seal-time derivation the position context produces: the pairing's
/// program runs bind the unlock container, not the lock's freshness, so a
/// carried lock serves every entry of one log. A context binds the lock
/// to the pending record's published path. The statement rules run at
/// build, so the returned container is valid by construction.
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
    .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE);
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
/// The first lock is the log's bootstrap lock: the canonical lock program
/// of the crate over the entry's genesis position, with the log's
/// identifier message as the lock comment when the message is not empty.
/// The message is the value the log's identity carries; a caller that
/// builds its genesis entry from the identity flow passes it here instead
/// of composing its own comment.
///
/// # Arguments
///
/// * `suite` - the scheme suite the lock statement carries
/// * `position` - the genesis entry's position context
/// * `message` - the log identity's message, UTF-8 or empty
///
/// # Errors
///
/// Returns the same build errors as [`seal_lock`].
pub fn first_lock(
    suite: &str,
    position: &PositionContext,
    message: &str,
) -> Result<Multiproof, Error> {
    let comment = if message.is_empty() {
        None
    } else {
        Some(message)
    };
    seal_lock(
        &canonical_verifier_program(),
        suite,
        position,
        None,
        comment,
    )
}

/// seal the unlock container of the entry
///
/// The unlock is the prover statement of the log-event-authorization
/// purpose: the author signs the `sign-message` challenge the statement's
/// own sponge derives, and the returned statement is valid by
/// construction. A stateful signing codec consumes one leaf through the
/// signature, and the advanced key the flow returns is the caller's to
/// persist before the next signature of the same key.
///
/// # Errors
///
/// Returns the registry's fail-closed errors for an unknown or
/// gate-pending suite and for a codec the build does not authorize for the
/// authorization purpose, and the multi-key and statement errors of the
/// signing flow.
pub fn build_unlock(
    secret_key: &multi_key::Multikey,
    suite: &str,
    position: &PositionContext,
) -> Result<CreatedPop, Error> {
    Ok(create_authorization_pop(secret_key, suite, position)?)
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
/// carry a context attribute — the purpose and the context argument couple
/// in the protocol's prover surface — so this companion composes the same
/// statement shape with one.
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
        .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
        .with_context(context)
        .try_build()?)
    };

    // the placeholder and the final statement derive one identical
    // challenge: the transcript binds the proof-free statement, so the
    // proof material proves over the final statement's own challenge
    let placeholder = statement(&[0u8; 1])?;
    let mut ts = multi_proof::transcript::statement_transcript(&placeholder)?;
    let challenge = multi_proof::sign_message_challenge(&placeholder, &mut ts)?;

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
/// pair's family verification performed. The export of that guard is the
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
/// 2. the framed verifier program of the lock's family payload, whose
///    derivation produces the prover side of the pairing;
/// 3. the prover run over the derived program, which absorbs, squeezes
///    the challenge specification it derived, and seals the run state
///    under [`RUN_NAMESPACE`];
/// 4. the verifier run over the framed program, which opens the sealed
///    state, re-derives the absorb history the checkpoint pairing pins,
///    and executes the program's checks;
/// 5. the family verification: a program that carries no family check
///    instruction of its own delegates to the recorded `sign-message`
///    squeeze, and the proof material of the unlock container verifies
///    for that challenge; a program that carries a family check
///    instruction had its family verification run inside the program, and
///    the run ends there.
///
/// The run context is the caller's: a caller that runs several
/// lock-unlock pairs of one entry composes one fresh [`ScriptContext`]
/// per pair, seeded from the same log state, so every pair's namespace
/// binding starts empty. A caller that supplies a guard owns the
/// one-time-state consumption of stateful signature codecs through it. A
/// guardless run of a stateful codec rejects through the family
/// verification's own unguarded rule.
///
/// # Errors
///
/// Returns [`LogError::ProgramRejected`] with the executor's reason for a
/// rejected run, [`LogError::InvalidVerifierProgram`] for a family
/// payload that frames no program, and the container-role errors of the
/// carrier rules.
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
    let derived = derive_prover_program(&program)?;

    let supplied = SuppliedValues::new();
    host.run_prover_program(
        RUN_NAMESPACE,
        &derived.program,
        Some(unlock),
        Some(update),
        &supplied,
        derived.challenge.as_ref(),
    )
    .map_err(|error| LogError::ProgramRejected { msg: error })?;

    let family_check_ran = program.instructions().iter().any(|instruction| {
        matches!(
            instruction,
            Instruction::CheckSignature { .. }
                | Instruction::CheckEvidence { .. }
                | Instruction::VerifyFamily { .. }
        )
    });
    host.run_verifier_program(
        RUN_NAMESPACE,
        &program,
        Some(unlock),
        update,
        &supplied,
        guard.as_deref_mut(),
    )
    .map_err(|error| LogError::ProgramRejected { msg: error })?;

    if !family_check_ran {
        let (label, bytes) = host.recorded_squeeze().ok_or(LogError::ProgramRejected {
            msg: "the program run records no sign-message squeeze".to_string(),
        })?;
        if label != SIGN_MESSAGE_LABEL || bytes.len() != SIGN_MESSAGE_LEN {
            return Err(LogError::ProgramRejected {
                msg: "the program run records another challenge".to_string(),
            }
            .into());
        }
        let mut challenge = [0u8; SIGN_MESSAGE_LEN];
        challenge.copy_from_slice(bytes);
        verify_proof(unlock, &challenge, guard.as_deref_mut()).map_err(|error| {
            LogError::ProgramRejected {
                msg: error.to_string(),
            }
        })?;
    }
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
    .with_sponge_mode(multi_sponge::SpongeMode::ACTIVE)
    .with_payload(vec![0x00])
    .try_build()
    .expect("the minimal site-local container satisfies the statement rules")
}
