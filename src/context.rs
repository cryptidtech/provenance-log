// SPDX-License-Identifier: Apache-2.0

//! The interpreter of the log and its three evaluation contexts
//!
//! One run evaluates the transcript of one container over one stack, one
//! sponge, and one check count. All three contexts of the log share one
//! interpreter:
//!
//! - [`GenesisContext`] runs the genesis lock of the VLAD.
//! - [`EntryContext`] runs the entry-authorization lock of an entry.
//! - [`KeyPublicationContext`] runs the leaf lock of one published key.
//!
//! The interpreter runs the commands in order. A command error or a stack
//! violation is an evaluation error. A failed plain check pushes
//! [`StackValue::Failed`], increments the check count, and continues. A
//! passed plain check pushes [`StackValue::Success`] with the count before
//! the pass and stops the run. A failed verify form is an evaluation error,
//! and a passed verify form pushes nothing. A check count above
//! [`CheckCount::MAX`] is an evaluation error.
//!
//! The reference name space a run serves depends on its validation kind.
//! A plain name-path of a user node resolves against the committed state,
//! so an entry cannot replace the key that authorizes it. The reserved
//! files and folders map the fields of the proposed entry. The `/ctx`
//! names are virtual names that one validation kind binds.

use crate::entry::{Entry, ENTRY_PROOF_NAME};
use crate::key::Key;
use crate::node::LockAddress;
use crate::pairs::Kvp;
use crate::proof::Multiproof;
use crate::types::{CheckCount, StackValue};
use crate::value::Value;
use multi_proof::{
    Context, CryptoProvider, MpcithInputs, PublicValue, Role, Stack, StackError, Verdict,
};
use multi_sponge::Multisponge;
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_transcript::{Command, MAX_SQUEEZE_LEN};

/// The sponge domain of every run of the log
///
/// The domain separates the transcripts of the log from the transcripts of
/// other protocols. The sponge uses the active sponge mode of the build.
pub const SPONGE_DOMAIN: &[u8] = b"provenance-log/multiproof-v1";

/// The context names of the genesis validation kind
const CTX_VLAD_MULTISIG: &str = "/ctx/vlad/multisig";
const CTX_CONTAINER: &str = "/ctx/container";

/// The context names of the key-publication validation kind
const CTX_ENTRY_BODY: &str = "/ctx/entry/body";
const CTX_PROPOSED: &str = "/ctx/proposed";

/// The outcome of one run of a transcript
///
/// A verifier run returns [`EvalOutcome::Verified`]: the check count of a
/// pass, or `None` when the run ends without one. A lock passes only when
/// the value is `Some`. A prover run returns [`EvalOutcome::Proof`], the
/// single final stack value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalOutcome {
    /// the check count of a verifier run, `None` when no check passed
    Verified(Option<CheckCount>),
    /// the proof data of a prover run
    Proof(Vec<u8>),
}

/// The errors of one run of the interpreter
///
/// The display strings carry reference names, command tags, and counts.
/// No secret enters an evaluation error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EvalError {
    /// a reference does not resolve in the validation kind of the run
    #[error("unresolved reference {name:?}")]
    UnresolvedReference {
        /// the name that did not resolve
        name: String,
    },
    /// a push overflowed or a pop underflowed the stack of the run
    #[error("stack violation {error}")]
    StackViolation {
        /// the stack error of the run
        error: StackError,
    },
    /// a command popped a check result where a byte string was required
    #[error("command {tag} requires a byte-string operand")]
    OperandNotBytes {
        /// the wire tag of the command
        tag: u64,
    },
    /// `sign` popped a value that no squeeze of the same run produced
    #[error("command {tag} requires a challenge operand")]
    OperandNotChallenge {
        /// the wire tag of the command
        tag: u64,
    },
    /// the `squeeze` length operand is not one canonical varuint
    #[error("the squeeze length operand is not a canonical varuint")]
    InvalidSqueezeLength,
    /// the `squeeze` length operand exceeds the cap of the transcript wire
    #[error("squeeze length {len} exceeds the cap {max}")]
    SqueezeTooLarge {
        /// the squeezed length on the stack
        len: u64,
        /// the largest length the cap allows
        max: u64,
    },
    /// the `hash` codec operand is not one canonical varuint
    #[error("the hash codec operand is not a canonical varuint")]
    InvalidCodec,
    /// a `push` names a public value outside the list of the container
    #[error("unknown public value index {index}")]
    PublicValueIndex {
        /// the index the push named
        index: u32,
    },
    /// the provider rejected a cryptographic operation
    #[error("provider error: {source}")]
    Provider {
        /// the provider error of the run
        source: Box<dyn std::error::Error>,
    },
    /// the sponge of the run rejected a challenge
    #[error("sponge error: {source}")]
    Sponge {
        /// the sponge error of the run
        source: Box<dyn std::error::Error>,
    },
    /// a container of one role ran through the context of the other role
    #[error("the container role does not match the run")]
    RoleMismatch,
    /// a verify form stopped the run with a failed check
    #[error("the verify form of command {tag} failed")]
    VerifyFailed {
        /// the wire tag of the command
        tag: u64,
    },
    /// a failed check pushed the count above the cap
    #[error("a check count above {max} is an error")]
    CheckCountCap {
        /// the highest count the cap allows
        max: u32,
    },
    /// a prover run stopped with a passed check instead of proof data
    #[error("a prover run must end with proof data")]
    ProofData,
    /// the final stack of a prover run did not hold exactly one value
    #[error("the final stack of a prover run holds {len} values")]
    ProofShape {
        /// the length of the final stack
        len: usize,
    },
    /// a command outside the command set reached the interpreter
    #[error("command tag {tag} is outside the command set")]
    UnknownCommand {
        /// the wire tag the interpreter did not know
        tag: u64,
    },
    /// the context of one run ran a second time
    #[error("the context ran a second time")]
    AlreadyRun,
}

/// The validation kind bindings of one run
///
/// The bindings carry the virtual name space the kind binds. A name the
/// kind does not bind does not resolve.
#[derive(Debug)]
enum Bindings<'a> {
    /// the genesis validation kind
    Genesis {
        /// the canonical bytes of the genesis lock container, the message
        /// the combined signature of the VLAD carries
        container: Vec<u8>,
        /// the canonical byte form of the inner Multisig of the VLAD
        vlad_multisig: Vec<u8>,
    },
    /// the entry-authorization validation kind
    Entry,
    /// the key-publication validation kind, with the name-path of the
    /// published key as the context path
    KeyPublication {
        /// the name-path of the published key, for example `/keys/primary`
        context_path: &'a str,
    },
}

/// The state of one run of the interpreter
struct RunCore<'a, C> {
    /// the stack of the run
    stack: Stack<StackValue>,
    /// the committed state of the log
    committed: &'a Kvp,
    /// the proposed state of the log
    proposed: &'a Kvp,
    /// the proposed entry of the run
    entry: &'a Entry,
    /// the container the transcript of the run comes from
    multiproof: &'a Multiproof,
    /// the sponge of the run, over the domain of the log
    sponge: Multisponge,
    /// the check count of the run
    count: CheckCount,
    /// the runtime cryptographic provider of the run
    provider: &'a C,
    /// the validation kind bindings of the run
    bindings: Bindings<'a>,
    /// whether the transcript ran
    ran: bool,
}

impl<C> RunCore<'_, C> {
    fn resolve_ctx(&self, name: &str) -> Option<Vec<u8>> {
        match &self.bindings {
            Bindings::Genesis {
                container,
                vlad_multisig,
            } => {
                if name == CTX_VLAD_MULTISIG {
                    return Some(vlad_multisig.clone());
                }
                if name == CTX_CONTAINER {
                    return Some(container.clone());
                }
                None
            }
            Bindings::Entry => None,
            Bindings::KeyPublication { .. } => {
                if name == CTX_ENTRY_BODY {
                    return Some(self.entry.encode_body());
                }
                let rest = Self::ctx_proposed_rest(name)?;
                state_value(self.proposed, rest)
            }
        }
    }

    /// the path behind the `/ctx/proposed` prefix, or `None` for another name
    fn ctx_proposed_rest(name: &str) -> Option<&str> {
        let rest = name.strip_prefix(CTX_PROPOSED)?;
        if rest.is_empty() || !rest.starts_with('/') {
            return None;
        }
        Some(rest)
    }

    /// the reserved folder and the proof names of the entry
    fn proof_names_ascending(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.entry.proof_names().collect();
        names.sort_unstable();
        names
    }

    /// the canonical byte string of one resolved name of the entry fields
    fn resolve_reserved(&self, name: &str) -> Option<Vec<u8>> {
        match name {
            "/entry" => {
                return Some(self.entry.encode_without_proof(Some(ENTRY_PROOF_NAME)));
            }
            "/version" => return Some(self.entry.version().as_u64().encode_into()),
            "/vlad" => return Some(self.entry.vlad_bytes()),
            "/prev" => return Some(self.entry.prev_bytes().to_vec()),
            "/lipmaa" => return Some(self.entry.lipmaa_bytes().to_vec()),
            "/seqno" => return Some(self.entry.seqno().as_u64().encode_into()),
            _ => {}
        }
        let ops_rest = Self::reserved_rest(name, "/ops");
        let locks_rest = Self::reserved_rest(name, "/locks");
        let proofs_rest = Self::reserved_rest(name, "/proofs");
        if let Some(rest) = ops_rest {
            self.resolve_ops(rest)
        } else if let Some(rest) = locks_rest {
            self.resolve_locks(rest)
        } else if let Some(rest) = proofs_rest {
            self.resolve_proofs(rest)
        } else {
            None
        }
    }

    /// the relative part of a reserved folder name, empty for the folder
    fn reserved_rest<'n>(name: &'n str, prefix: &str) -> Option<&'n str> {
        if name == prefix {
            return Some("");
        }
        let head = [prefix, "/"].concat();
        name.strip_prefix(&head)
    }

    /// the values of the reserved `/ops` folder, in entry order
    fn resolve_ops(&self, rest: &str) -> Option<Vec<u8>> {
        let ops = self.entry.ops();
        if rest.is_empty() {
            let children = (0..ops.len())
                .map(|index| format!("/ops/{index}").into_bytes())
                .collect();
            return Some(folder_read(children));
        }
        let index = rest.parse::<usize>().ok()?;
        let op = ops.get(index)?;
        Some(op.encode_into())
    }

    /// the values of the reserved `/locks` folder, by lock address
    fn resolve_locks(&self, rest: &str) -> Option<Vec<u8>> {
        if rest.is_empty() {
            let mut children: Vec<Vec<u8>> = self
                .entry
                .locks()
                .iter()
                .map(|lock| {
                    let address = LockAddress::digest(&lock.encode());
                    format!("/locks/{}", address.hex()).into_bytes()
                })
                .collect();
            children.sort_unstable();
            return Some(folder_read(children));
        }
        let found = self
            .entry
            .locks()
            .iter()
            .find(|lock| LockAddress::digest(&lock.encode()).hex() == rest)?;
        Some(found.encode())
    }

    /// the values of the reserved `/proofs` folder, by proof name
    fn resolve_proofs(&self, rest: &str) -> Option<Vec<u8>> {
        let names = self.proof_names_ascending();
        if rest.is_empty() {
            return Some(folder_read(proof_children(&names, "")));
        }
        for name in &names {
            if *name == rest {
                return Some(self.entry.proof(rest)?.to_vec());
            }
        }
        Some(folder_read(proof_children(&names, rest)))
    }
}

/// the direct child paths of one folder of the reserved `/proofs` tree
fn proof_children(names: &[&str], prefix: &str) -> Vec<Vec<u8>> {
    let mut children: Vec<&str> = Vec::new();
    for name in names {
        let segment = match prefix {
            "" => name.split('/').next(),
            _ => match name.strip_prefix(&[prefix, "/"].concat()) {
                Some(rest) => rest.split('/').next(),
                None => continue,
            },
        };
        if let Some(segment) = segment {
            children.push(segment);
        }
    }
    children.sort_unstable();
    children.dedup();
    let mut paths = Vec::new();
    for segment in children {
        let path = match prefix {
            "" => format!("/proofs/{segment}"),
            _ => format!("/proofs/{prefix}/{segment}"),
        };
        paths.push(path.into_bytes());
    }
    paths
}

/// drop a trailing separator from a name-path, keeping the root intact
fn normalize_path(path: &str) -> &str {
    if path.len() > 1 {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    }
}

/// the byte string one state node resolves to
///
/// A file resolves to the payload of its value, for example the canonical
/// byte form of a published key. A folder resolves to the canonical folder
/// read: the varuint count of the children, then each child name-path as
/// varbytes. The children sit in ascending byte order.
fn state_value(kvp: &Kvp, path: &str) -> Option<Vec<u8>> {
    let normalized = normalize_path(path);
    if normalized == "/" {
        let children = kvp.root().ok()?;
        let bytes = children
            .iter()
            .map(|child| child.as_str().as_bytes().to_vec())
            .collect();
        return Some(folder_read(bytes));
    }
    let key = Key::try_from(normalized).ok()?;
    let node = kvp.node(&key)?;
    if node.is_file() {
        let value = node.value()?;
        return Some(value_payload(value));
    }
    let children = kvp.get_children(&key)?;
    let bytes = children
        .iter()
        .map(|child| child.as_str().as_bytes().to_vec())
        .collect();
    Some(folder_read(bytes))
}

/// the payload bytes of one value of the log
fn value_payload(value: &Value) -> Vec<u8> {
    match value {
        Value::Nil => Vec::new(),
        Value::Str(text) => text.as_bytes().to_vec(),
        Value::Data(bytes) => bytes.clone(),
    }
}

/// the canonical read of one folder: the count, then each child path
fn folder_read(children: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = children.len().encode_into();
    for child in children {
        out.extend(child.len().encode_into());
        out.extend(child);
    }
    out
}

impl<C> RunCore<'_, C> {
    /// map one reference name of the run to its byte string
    fn resolve(&self, name: &str) -> Option<Vec<u8>> {
        if let Some(bytes) = self.resolve_ctx(name) {
            return Some(bytes);
        }
        if let Some(binding) = self.resolve_relative(name) {
            return Some(binding);
        }
        if let Some(bytes) = self.resolve_reserved(name) {
            return Some(bytes);
        }
        state_value(self.committed, name)
    }

    /// the relative names the key-publication kind binds
    fn resolve_relative(&self, name: &str) -> Option<Vec<u8>> {
        match &self.bindings {
            Bindings::KeyPublication { context_path } => match name {
                "key" => state_value(self.proposed, context_path),
                "proof" => {
                    let proof_name = context_path.strip_prefix('/')?;
                    self.entry.proof(proof_name).map(ToOwned::to_owned)
                }
                _ => None,
            },
            _ => None,
        }
    }
}

impl<'a, C> RunCore<'a, C> {
    /// a run state from the stack the caller prepared
    fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        multiproof: &'a Multiproof,
        provider: &'a C,
        bindings: Bindings<'a>,
    ) -> Self {
        Self {
            stack: std::mem::replace(stack, Stack::new()),
            committed,
            proposed,
            entry,
            multiproof,
            sponge: Multisponge::new(SPONGE_DOMAIN),
            count: CheckCount::default(),
            provider,
            bindings,
            ran: false,
        }
    }
}

impl<C: CryptoProvider> RunCore<'_, C> {
    /// pop one byte-string operand
    fn pop_bytes(&mut self, tag: u64) -> Result<Vec<u8>, EvalError> {
        match self
            .stack
            .pop()
            .map_err(|error| EvalError::StackViolation { error })?
        {
            StackValue::Bytes(bytes) | StackValue::Challenge(bytes) => Ok(bytes),
            StackValue::Failed | StackValue::Success(_) => Err(EvalError::OperandNotBytes { tag }),
        }
    }

    /// pop the challenge operand of `sign`
    fn pop_challenge(&mut self, tag: u64) -> Result<Vec<u8>, EvalError> {
        match self
            .stack
            .pop()
            .map_err(|error| EvalError::StackViolation { error })?
        {
            StackValue::Challenge(bytes) => Ok(bytes),
            _ => Err(EvalError::OperandNotChallenge { tag }),
        }
    }

    /// the effect of one plain check result on the run
    fn flow_check(&mut self, check: &C::Check) -> Result<Option<CheckCount>, EvalError> {
        if check.passed() {
            let count = self.count;
            self.stack
                .push(StackValue::Success(count))
                .map_err(|error| EvalError::StackViolation { error })?;
            return Ok(Some(count));
        }
        let next = self.count.increment().ok_or(EvalError::CheckCountCap {
            max: CheckCount::MAX.as_u32(),
        })?;
        self.count = next;
        self.stack
            .push(StackValue::Failed)
            .map_err(|error| EvalError::StackViolation { error })?;
        Ok(None)
    }

    /// the effect of one verify form result on the run
    fn flow_verify(check: &C::Check, tag: u64) -> Result<(), EvalError> {
        if check.passed() {
            Ok(())
        } else {
            Err(EvalError::VerifyFailed { tag })
        }
    }

    /// run the commands of the transcript in order and report the pass
    fn run_commands(&mut self) -> Result<Option<CheckCount>, EvalError> {
        let multiproof = self.multiproof;
        let commands = multiproof.transcript().commands();
        for command in commands.iter().copied() {
            let tag = command.tag();
            match command {
                Command::Push(index) => {
                    let values = multiproof.public_values();
                    let index_value = usize::try_from(index.get())
                        .map_err(|_| EvalError::PublicValueIndex { index: index.get() })?;
                    let value = values
                        .get(index_value)
                        .ok_or(EvalError::PublicValueIndex { index: index.get() })?;
                    let bytes = match value {
                        PublicValue::Bytes(bytes) => bytes.clone(),
                        PublicValue::Reference(reference) => self
                            .resolve(reference.as_str())
                            .ok_or_else(|| EvalError::UnresolvedReference {
                                name: reference.as_str().to_owned(),
                            })?,
                    };
                    self.stack
                        .push(StackValue::Bytes(bytes))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Pop => {
                    self.stack
                        .pop()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Dup => {
                    self.stack
                        .dup()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Over => {
                    self.stack
                        .over()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Swap => {
                    self.stack
                        .swap()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Absorb => {
                    let data = self.pop_bytes(tag)?;
                    let label = self.pop_bytes(tag)?;
                    self.sponge.append_label(&label, &data);
                }
                Command::Squeeze => {
                    let length = self.pop_bytes(tag)?;
                    let label = self.pop_bytes(tag)?;
                    let (squeezed, rest) = u64::try_decode_from(&length)
                        .map_err(|_| EvalError::InvalidSqueezeLength)?;
                    if !rest.is_empty() {
                        return Err(EvalError::InvalidSqueezeLength);
                    }
                    // the cap fits the wire integer on every target of
                    // this crate, so the fallback never runs
                    let max = u64::try_from(MAX_SQUEEZE_LEN).unwrap_or(u64::MAX);
                    if squeezed > max {
                        return Err(EvalError::SqueezeTooLarge { len: squeezed, max });
                    }
                    let len = usize::try_from(squeezed)
                        .map_err(|_| EvalError::SqueezeTooLarge { len: squeezed, max })?;
                    let mut out = vec![0u8; len];
                    self.sponge
                        .challenge_bytes(&label, &mut out)
                        .map_err(sponge_error)?;
                    self.stack
                        .push(StackValue::Challenge(out))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Hash => {
                    let codec_bytes = self.pop_bytes(tag)?;
                    let data = self.pop_bytes(tag)?;
                    let (_, rest) =
                        u64::try_decode_from(&codec_bytes).map_err(|_| EvalError::InvalidCodec)?;
                    if !rest.is_empty() {
                        return Err(EvalError::InvalidCodec);
                    }
                    let digest = self.provider.hash(&data, &codec_bytes).map_err(boxed)?;
                    self.stack
                        .push(StackValue::Bytes(digest))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Sign => {
                    let handle = self.pop_bytes(tag)?;
                    let challenge = self.pop_challenge(tag)?;
                    let signature = self.provider.sign(&challenge, &handle).map_err(boxed)?;
                    self.stack
                        .push(StackValue::Bytes(signature))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::Encapsulate => {
                    let public_key = self.pop_bytes(tag)?;
                    let plaintext = self.pop_bytes(tag)?;
                    let sealed = self
                        .provider
                        .encapsulate(&plaintext, &public_key)
                        .map_err(boxed)?;
                    self.stack
                        .push(StackValue::Bytes(sealed))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                Command::CheckDecapsulate => {
                    let handle = self.pop_bytes(tag)?;
                    let expected = self.pop_bytes(tag)?;
                    let sealed = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_decapsulate(&sealed, &expected, &handle)
                        .map_err(boxed)?;
                    if let Some(count) = self.flow_check(&check)? {
                        return Ok(Some(count));
                    }
                }
                Command::CheckDecapsulateVerify => {
                    let handle = self.pop_bytes(tag)?;
                    let expected = self.pop_bytes(tag)?;
                    let sealed = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_decapsulate(&sealed, &expected, &handle)
                        .map_err(boxed)?;
                    Self::flow_verify(&check, tag)?;
                }
                Command::CheckCombinedSignature => {
                    let public_key = self.pop_bytes(tag)?;
                    let expected_message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_combined_signature(&signature, &expected_message, &public_key)
                        .map_err(boxed)?;
                    if let Some(count) = self.flow_check(&check)? {
                        return Ok(Some(count));
                    }
                }
                Command::CheckCombinedSignatureVerify => {
                    let public_key = self.pop_bytes(tag)?;
                    let expected_message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_combined_signature(&signature, &expected_message, &public_key)
                        .map_err(boxed)?;
                    Self::flow_verify(&check, tag)?;
                }
                Command::CheckDetachedSignature => {
                    let public_key = self.pop_bytes(tag)?;
                    let message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_detached_signature(&signature, &message, &public_key)
                        .map_err(boxed)?;
                    if let Some(count) = self.flow_check(&check)? {
                        return Ok(Some(count));
                    }
                }
                Command::CheckDetachedSignatureVerify => {
                    let public_key = self.pop_bytes(tag)?;
                    let message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_detached_signature(&signature, &message, &public_key)
                        .map_err(boxed)?;
                    Self::flow_verify(&check, tag)?;
                }
                Command::CheckPreimage => {
                    let digest = self.pop_bytes(tag)?;
                    let preimage = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_preimage(&preimage, &digest)
                        .map_err(boxed)?;
                    if let Some(count) = self.flow_check(&check)? {
                        return Ok(Some(count));
                    }
                }
                Command::CheckPreimageVerify => {
                    let digest = self.pop_bytes(tag)?;
                    let preimage = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_preimage(&preimage, &digest)
                        .map_err(boxed)?;
                    Self::flow_verify(&check, tag)?;
                }
                Command::CheckMpcith => {
                    let circuit_steps = self.pop_bytes(tag)?;
                    let public_key = self.pop_bytes(tag)?;
                    let seed = self.pop_bytes(tag)?;
                    let proof = self.pop_bytes(tag)?;
                    let inputs = MpcithInputs {
                        proof: &proof,
                        seed: &seed,
                        public_key: &public_key,
                        circuit_steps: &circuit_steps,
                    };
                    let check = self.provider.check_mpcith(&inputs).map_err(boxed)?;
                    if let Some(count) = self.flow_check(&check)? {
                        return Ok(Some(count));
                    }
                }
                Command::CheckMpcithVerify => {
                    let circuit_steps = self.pop_bytes(tag)?;
                    let public_key = self.pop_bytes(tag)?;
                    let seed = self.pop_bytes(tag)?;
                    let proof = self.pop_bytes(tag)?;
                    let inputs = MpcithInputs {
                        proof: &proof,
                        seed: &seed,
                        public_key: &public_key,
                        circuit_steps: &circuit_steps,
                    };
                    let check = self.provider.check_mpcith(&inputs).map_err(boxed)?;
                    Self::flow_verify(&check, tag)?;
                }
                _ => return Err(EvalError::UnknownCommand { tag }),
            }
        }
        Ok(None)
    }

    /// run the transcript and report the outcome of the role
    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        if self.ran {
            return Err(EvalError::AlreadyRun);
        }
        self.ran = true;
        let multiproof = self.multiproof;
        let passed = self.run_commands()?;
        match multiproof.role() {
            Role::Verifier => Ok(EvalOutcome::Verified(passed)),
            Role::Prover => {
                if passed.is_some() {
                    return Err(EvalError::ProofData);
                }
                if self.stack.len() != 1 {
                    return Err(EvalError::ProofShape {
                        len: self.stack.len(),
                    });
                }
                match self
                    .stack
                    .pop()
                    .map_err(|error| EvalError::StackViolation { error })?
                {
                    StackValue::Bytes(bytes) => Ok(EvalOutcome::Proof(bytes)),
                    _ => Err(EvalError::ProofData),
                }
            }
        }
    }
}

/// box one fallible operation of the run
fn boxed<E>(error: E) -> EvalError
where
    E: std::error::Error + 'static,
{
    EvalError::Provider {
        source: Box::new(error),
    }
}

/// box one sponge error of the run
fn sponge_error<E>(error: E) -> EvalError
where
    E: std::error::Error + 'static,
{
    EvalError::Sponge {
        source: Box::new(error),
    }
}

/// The genesis validation context of the log
///
/// The context runs the genesis lock of the VLAD over a proposed genesis
/// entry. It binds the names `/ctx/vlad/multisig` and `/ctx/container`.
pub struct GenesisContext<'a, C> {
    core: RunCore<'a, C>,
}

impl<'a, C> GenesisContext<'a, C> {
    /// a genesis validation context over the stack the caller prepared
    ///
    /// The constructor drains the stack that the run starts from. The
    /// byte string of the inner Multisig of the VLAD binds
    /// `/ctx/vlad/multisig`, and the canonical bytes of the genesis lock
    /// container bind `/ctx/container`.
    #[must_use]
    pub fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        genesis: &'a Multiproof,
        vlad_multisig: Vec<u8>,
        provider: &'a C,
    ) -> Self {
        let container = genesis.encode();
        Self {
            core: RunCore::new(
                stack,
                committed,
                proposed,
                entry,
                genesis,
                provider,
                Bindings::Genesis {
                    container,
                    vlad_multisig,
                },
            ),
        }
    }
}

impl<C: CryptoProvider> Context<Multiproof, C> for GenesisContext<'_, C> {
    type Name = String;
    type Value = Vec<u8>;
    type Output = EvalOutcome;
    type Error = EvalError;

    fn resolve(&self, name: &String) -> Option<Vec<u8>> {
        self.core.resolve(name.as_str())
    }

    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        self.core.evaluate()
    }
}

/// The entry-authorization validation context of the log
///
/// The context runs the entry-authorization lock of one entry. It binds
/// no `/ctx` name.
pub struct EntryContext<'a, C> {
    core: RunCore<'a, C>,
}

impl<'a, C> EntryContext<'a, C> {
    /// an entry validation context over the stack the caller prepared
    ///
    /// The constructor drains the stack that the run starts from.
    #[must_use]
    pub fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        entry_lock: &'a Multiproof,
        provider: &'a C,
    ) -> Self {
        Self {
            core: RunCore::new(
                stack,
                committed,
                proposed,
                entry,
                entry_lock,
                provider,
                Bindings::Entry,
            ),
        }
    }
}

impl<C: CryptoProvider> Context<Multiproof, C> for EntryContext<'_, C> {
    type Name = String;
    type Value = Vec<u8>;
    type Output = EvalOutcome;
    type Error = EvalError;

    fn resolve(&self, name: &String) -> Option<Vec<u8>> {
        self.core.resolve(name.as_str())
    }

    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        self.core.evaluate()
    }
}

/// The key-publication validation context of the log
///
/// The context runs the leaf lock of one published key over the proposed
/// state. It binds the names `/ctx/proposed/<path>` and
/// `/ctx/entry/body`, and the relative names `key` and `proof` resolve
/// through the context path. No other `/ctx` name resolves.
pub struct KeyPublicationContext<'a, C> {
    core: RunCore<'a, C>,
}

impl<'a, C> KeyPublicationContext<'a, C> {
    /// a key-publication validation context over the stack the caller
    /// prepared
    ///
    /// The constructor drains the stack that the run starts from. The
    /// context path is the name-path of the published key.
    #[must_use]
    pub fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        leaf_lock: &'a Multiproof,
        context_path: &'a str,
        provider: &'a C,
    ) -> Self {
        Self {
            core: RunCore::new(
                stack,
                committed,
                proposed,
                entry,
                leaf_lock,
                provider,
                Bindings::KeyPublication { context_path },
            ),
        }
    }
}

impl<C: CryptoProvider> Context<Multiproof, C> for KeyPublicationContext<'_, C> {
    type Name = String;
    type Value = Vec<u8>;
    type Output = EvalOutcome;
    type Error = EvalError;

    fn resolve(&self, name: &String) -> Option<Vec<u8>> {
        self.core.resolve(name.as_str())
    }

    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        self.core.evaluate()
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_path, SPONGE_DOMAIN};
    use crate::entry::ENTRY_PROOF_NAME;
    use multi_transcript::MAX_SQUEEZE_LEN;

    /// the sponge domain of the log
    #[test]
    fn test_sponge_domain() {
        assert_eq!(SPONGE_DOMAIN, b"provenance-log/multiproof-v1");
    }

    /// the entry-authorization proof name is the proof of the `/entry`
    /// value that every transcript absorbs
    #[test]
    fn test_entry_proof_name() {
        assert_eq!(ENTRY_PROOF_NAME, "entry");
    }

    /// the transcript squeeze cap of one thousand and twenty-four octets
    #[test]
    fn test_squeeze_cap() {
        assert_eq!(MAX_SQUEEZE_LEN, 1024);
    }

    /// a trailing separator drops from a name-path, and the root stays
    #[test]
    fn test_normalize_path() {
        assert_eq!(normalize_path("/keys/primary/"), "/keys/primary");
        assert_eq!(normalize_path("/keys"), "/keys");
        assert_eq!(normalize_path("/"), "/");
    }
}
