// SPDX-License-Identifier: Apache-2.0

//! The interpreter of the log and its three evaluation contexts
//!
//! One run evaluates one transcript of one lock over one stack, one
//! transcript state, and one check count. All three contexts of the log
//! share one interpreter:
//!
//! - `GenesisContext` runs the genesis lock of the VLAD.
//! - `EntryContext` runs the binding at `/` of the governing list: the
//!   entry-authorization run of the entry, one run per entry, with the
//!   proof `entry`.
//! - `BindingContext` runs one other binding of the governing list over
//!   one target of the entry: an op, or a binding change.
//!
//! Each context selects the transcript of the run through its
//! `TranscriptRole`: a verifier run checks, and a prover run produces
//! the proof data. A prover run binds the relative name `signer` to the
//! key handle the caller selects.
//!
//! The interpreter runs the instructions of the `LockInstruction` set
//! in order, and one instruction error or one stack violation is an
//! evaluation error. A passed plain check pushes [`StackValue::Success`]
//! with the count before the pass and stops the run. A failed plain
//! check pushes [`StackValue::Failed`], increments the check count, and
//! continues. Any other verify form pushes nothing on a pass, and its
//! failure is an evaluation error. A check count above
//! [`CheckCount::MAX`] is an evaluation error.
//!
//! The transcript state of the run comes from public value 0 of the
//! lock: the canonical varuint of the sigil of one hash function, which
//! `AnyTranscript` constructs over the domain of the log. The `fips`
//! mode of the build accepts only the sigil of SHA2-512.
//!
//! The reference name space a run serves depends on its validation kind.
//! A plain name-path of a user node resolves against the committed state,
//! so an entry cannot replace the key that authorizes it. The reserved
//! names and folders map the fields of the proposed entry. The `/ctx`
//! names are virtual names that one validation kind binds: an entry run
//! binds none, and a binding run binds the entry body and the proposed
//! state. A `proof` reference on the prover side of a binding run
//! resolves to nothing, because the proof of the run exists only when
//! the verifier runs.

use crate::engine::{LockInstruction, PlogEngine};
use crate::entry::Entry;
use crate::key::{KEY_SEPARATOR, Key};
use crate::lock::ProofName;
use crate::op::Op;
use crate::pairs::Kvp;
use crate::proof::Multiproof;
use crate::provider::{POSSESSION_CONTEXT, PassDetail, PassDetailled};
use crate::types::{CheckCount, Pass, StackValue};
use crate::value::Value;
use multi_codec::Codec;
use multi_proof::{
    Context, CryptoProvider, Engine, MpcithInputs, PublicValue, Stack, StackError, Verdict,
};
use multi_sponge::{AnyTranscript, SHA2_512_SIGIL};
use multi_trait::{EncodeInto, TryDecodeFrom};
use multi_transcript::{ThresholdMinimum, ThresholdSigners, TranscriptRole};
use std::collections::BTreeSet;

/// The domain of every transcript state of the log
///
/// The domain separates the transcripts of the log from the transcripts
/// of other protocols. The state derives from the hash function that
/// public value 0 of each lock names.
pub const SPONGE_DOMAIN: &[u8] = b"provenance-log/multiproof-v1";

/// The context names of the binding validation kind
const CTX_ENTRY_BODY: &str = "/ctx/entry/body";
const CTX_PROPOSED: &str = "/ctx/proposed";

/// The outcome of one run of a transcript
///
/// A verifier run returns [`EvalOutcome::Verified`]: the pass of the
/// run at its first passing plain check, or `None` when the run ends
/// without one. A lock passes only when the value is `Some`. A prover
/// run returns [`EvalOutcome::Proof`], the single final stack value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvalOutcome {
    /// the pass of a verifier run, `None` when no check passed
    Verified(Option<Pass>),
    /// the proof data of a prover run
    Proof(Vec<u8>),
}

/// The errors of one run of the interpreter
///
/// The display strings carry reference names, instruction tags, and
/// counts. No secret enters an evaluation error.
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
    /// an instruction popped a check result where a byte string was
    /// required
    #[error("instruction {tag} requires a byte-string operand")]
    OperandNotBytes {
        /// the wire tag of the instruction
        tag: u64,
    },
    /// `sign` popped a value that no squeeze of the same run produced
    #[error("instruction {tag} requires a challenge operand")]
    OperandNotChallenge {
        /// the wire tag of the instruction
        tag: u64,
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
    /// a verify form stopped the run with a failed check
    #[error("the verify form of instruction {tag} failed")]
    VerifyFailed {
        /// the wire tag of the instruction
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
    /// the final stack of a prover run did not hold exactly one bytes
    /// value, or the one value it held was no bytes value
    #[error("the final stack of a prover run holds {len} values, not one bytes value")]
    ProofShape {
        /// the length of the final stack
        len: usize,
    },
    /// the run started from a caller stack that is not empty
    #[error("the run starts from a caller stack of {len} values, and one run owns an empty stack")]
    CallerStackNotEmpty {
        /// the number of values the caller stack carried
        len: usize,
    },
    /// public value 0 of the lock names no transcript hash of the build
    #[error("the transcript hash {code} of the lock is unsupported")]
    UnsupportedHash {
        /// the sigil public value 0 carried, 0 when it carried nothing
        code: u64,
    },
    /// two slots of one threshold check carry the same key
    #[error("two slots of one threshold check carry the same key")]
    DuplicateKey,
    /// the pass of one grant check names no detail
    ///
    /// The grant checks of the set are the two signature checks, the
    /// two threshold checks, and the possession check, whose pass names
    /// the key, the scheme class, and the one-time leaf the run spoke
    /// for. A passed grant check whose verdict carries no detail is a
    /// permission that speaks for nobody, so the run rejects it.
    #[error("check {tag} rides the pass of the run, and its verdict carries no detail")]
    GrantDetailMissing {
        /// the wire tag of the grant check
        tag: u64,
    },
    /// a prover run of a lock whose prover transcript is empty
    #[error("the lock carries no prover transcript to run")]
    MissingProver,
    /// the context of one run ran a second time
    #[error("the context ran a second time")]
    AlreadyRun,
    /// an operand the run reads in a canonical form is not in that
    /// form: the possession proof of the possession check opens with
    /// no canonical codec sigil
    #[error("instruction {tag} requires a canonical sigil operand")]
    InvalidOperand {
        /// the wire tag of the instruction
        tag: u64,
    },
}

/// The validation kind bindings of one run
///
/// The bindings carry the virtual name space the kind binds. A name the
/// kind does not bind does not resolve.
#[derive(Debug)]
enum Bindings<'a> {
    /// the entry-authorization validation kind: the run of the binding
    /// at `/` over the entry, which serves a genesis entry and its
    /// standing-lock successors alike
    Entry,
    /// the binding-run validation kind: the run of one binding of the
    /// governing list over one target of the entry
    Binding {
        /// the proof name of the run, for the relative `proof` binding
        run: ProofName,
        /// the op target of the run, and nothing on a binding-change run
        op: Option<&'a Op>,
        /// the changed or removed binding of a binding-change run, whose
        /// committed primary key the relative `key` name binds
        seat: Option<&'a Key>,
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
    /// the lock the transcript of the run comes from
    multiproof: &'a Multiproof,
    /// the transcript state of the run, over the domain of the log
    transcript: AnyTranscript,
    /// the check count of the run
    count: CheckCount,
    /// the runtime cryptographic provider of the run
    provider: &'a C,
    /// the validation kind bindings of the run
    bindings: Bindings<'a>,
    /// the transcript of the lock the run evaluates
    role: TranscriptRole,
    /// the key handle a prover run binds to the relative name `signer`
    signer: Option<Vec<u8>>,
    /// whether the transcript ran
    ran: bool,
}

impl<C> RunCore<'_, C> {
    fn resolve_ctx(&self, name: &str) -> Option<Vec<u8>> {
        match &self.bindings {
            Bindings::Entry => None,
            Bindings::Binding { .. } => {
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

    /// the proof names of the entry, in ascending order
    fn proof_names_ascending(&self) -> Vec<&ProofName> {
        let mut names: Vec<&ProofName> = self.entry.proof_names().collect();
        names.sort_unstable();
        names
    }

    /// the canonical byte string of one resolved name of the entry fields
    fn resolve_reserved(&self, name: &str) -> Option<Vec<u8>> {
        match name {
            "/entry" => {
                return Some(self.entry.encode_without_proof(Some(&ProofName::entry())));
            }
            "/version" => return Some(self.entry.version().as_u64().encode_into()),
            // the identity key: the entry carries the CID the rule form
            // mints over the log VLAD, whose bytes the runs resolve, and
            // an entry whose slot names no CID resolves no value
            "/vlad" => {
                return self.entry.vlad_cid().ok().map(|cid| cid.encode_into());
            }
            "/prev" => return Some(self.entry.prev().encode_into()),
            "/lipmaa" => return Some(self.entry.lipmaa().encode_into()),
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
        // the op bytes ride the multiformats op frame of the entry
        Some(EncodeInto::encode_into(op))
    }

    /// the values of the reserved `/locks` folder, by binding path
    fn resolve_locks(&self, rest: &str) -> Option<Vec<u8>> {
        let bindings = self.entry.locks();
        if rest.is_empty() {
            // the folder read lists the standing name of every binding,
            // in the canonical order of the binding list
            let mut children: Vec<Vec<u8>> = bindings
                .iter()
                .map(|binding| {
                    format!("/locks/{}", binding.path().as_str().trim_start_matches('/'))
                        .into_bytes()
                })
                .collect();
            children.sort_unstable();
            return Some(folder_read(children));
        }
        // the container of one binding, by the name path it governs: the
        // reference carries the path behind the folder prefix, so the
        // lookup canonicalizes the doubled root separator
        let path = Key::try_from(format!("/{rest}")).ok()?;
        bindings
            .iter()
            .find(|binding| binding.path() == &path)
            .map(|binding| {
                // the container of the binding rides the canonical
                // multiformats container frame the lock addresses hash
                crate::wire::container_wire(binding.lock())
            })
    }

    /// the values of the reserved `/proofs` folder, by proof name
    fn resolve_proofs(&self, rest: &str) -> Option<Vec<u8>> {
        let names = self.proof_names_ascending();
        if rest.is_empty() {
            return Some(folder_read(proof_children(&names, "")));
        }
        for name in &names {
            if name.as_str() == rest {
                return self.entry.proof(name).map(ToOwned::to_owned);
            }
        }
        Some(folder_read(proof_children(&names, rest)))
    }
}

/// the direct child paths of one folder of the reserved `/proofs` tree
fn proof_children(names: &[&ProofName], prefix: &str) -> Vec<Vec<u8>> {
    let mut segments: Vec<&str> = Vec::new();
    for name in names {
        let rest = match prefix {
            "" => Some(name.as_str()),
            _ => name.as_str().strip_prefix(&[prefix, "/"].concat()),
        };
        let Some(rest) = rest else { continue };
        let Some(segment) = rest.split('/').next() else {
            continue;
        };
        if segment.is_empty() {
            continue;
        }
        segments.push(segment);
    }
    segments.sort_unstable();
    segments.dedup();
    let mut paths = Vec::new();
    for segment in segments {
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

/// the byte string one state name resolves to
///
/// A file resolves to the payload of its value, for example the canonical
/// byte form of a published key. A folder resolves to the canonical folder
/// read: the varuint count of the children, then each child name-path as
/// varbytes. The children sit in ascending order.
fn state_value(kvp: &Kvp, path: &str) -> Option<Vec<u8>> {
    let normalized = normalize_path(path);
    let key = Key::try_from(normalized).ok()?;
    if key.is_leaf() {
        return kvp.get_value(&key).map(value_payload);
    }
    Some(folder_read(folder_children(kvp, key.as_str())))
}

/// the child name-paths of one folder of the store
///
/// The folder of the root read is the whole store, and the folder of one
/// branch name-path is the subtree under it. A child is one stored leaf,
/// or one folder prefix of the stored names one level under the folder,
/// which carries the trailing separator. The children sit in ascending
/// order.
fn folder_children(kvp: &Kvp, folder: &str) -> Vec<Vec<u8>> {
    let prefix = if folder == "/" { "" } else { folder };
    let base = if prefix.is_empty() { "/" } else { prefix };
    let mut children: BTreeSet<String> = BTreeSet::new();
    for (path, _) in kvp.iter() {
        let name = path.as_str();
        let tail = if prefix.is_empty() {
            &name[1..]
        } else {
            match name.strip_prefix(prefix) {
                Some(tail) => tail,
                None => continue,
            }
        };
        if tail.is_empty() {
            continue;
        }
        match tail.split_once('/') {
            // the deeper name contributes its first segment as a folder
            Some((segment, _)) => {
                if !segment.is_empty() {
                    children.insert(format!("{base}{segment}/"));
                }
            }
            // the direct child is the stored leaf itself
            None => {
                children.insert(format!("{base}{tail}"));
            }
        }
    }
    children.into_iter().map(String::into_bytes).collect()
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

    /// the relative names the run binds
    ///
    /// A prover run binds `signer` to the key handle the caller of the
    /// run selects. A binding run binds `proof` to the proof data of the
    /// run, `op-index` to the target index the run name carries, and
    /// `key` to the value the op target writes, on an op target, or to
    /// the committed primary key under the changed binding path, on a
    /// binding-change target, where the changer proves possession of the
    /// key the seat holds before the entry applies.
    fn resolve_relative(&self, name: &str) -> Option<Vec<u8>> {
        if name == "signer" {
            return self.signer.clone();
        }
        if name == "op-index" {
            return match &self.bindings {
                Bindings::Binding { run, .. } => {
                    let index = run
                        .op_index()
                        .or_else(|| run.bind_index())
                        .or_else(|| run.unbind_index())?;
                    u64::try_from(index).ok().map(|index| index.encode_into())
                }
                Bindings::Entry => None,
            };
        }
        match &self.bindings {
            Bindings::Binding { run, op, seat } => match name {
                "proof" => self.entry.proof(run).map(ToOwned::to_owned),
                "key" => match op {
                    Some(op) => op.value().map(value_payload),
                    None => seat.as_ref().and_then(|path| {
                        // the primary key of one seat: the canonical join
                        // of the seat path with the primary name, whose
                        // root and folder seats carry the trailing
                        // separator
                        let body = path.as_str().trim_end_matches(KEY_SEPARATOR);
                        let primary = format!("{}/primary", body);
                        state_value(self.committed, &primary)
                    }),
                },
                _ => None,
            },
            Bindings::Entry => None,
        }
    }
}

impl<'a, C> RunCore<'a, C> {
    /// a run state that starts from the empty stack the run owns
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::CallerStackNotEmpty`] when the caller stack
    /// carries a value, and [`EvalError::UnsupportedHash`] when public
    /// value 0 of the lock names no transcript hash of the build.
    fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        multiproof: &'a Multiproof,
        provider: &'a C,
        bindings: Bindings<'a>,
        role: TranscriptRole,
        signer: Option<Vec<u8>>,
    ) -> Result<Self, EvalError> {
        let stack_len = stack.len();
        if stack_len != 0 {
            return Err(EvalError::CallerStackNotEmpty { len: stack_len });
        }
        // public value 0 names the hash function of the transcript state
        let sigil_bytes = match multiproof.public_values().first() {
            Some(PublicValue::Bytes(bytes)) => bytes.clone(),
            _ => return Err(EvalError::UnsupportedHash { code: 0 }),
        };
        let (code, rest) = u64::try_decode_from(&sigil_bytes)
            .map_err(|_| EvalError::UnsupportedHash { code: 0 })?;
        if !rest.is_empty() {
            return Err(EvalError::UnsupportedHash { code: 0 });
        }
        let codec = Codec::try_from(code).map_err(|_| EvalError::UnsupportedHash { code: 0 })?;
        if cfg!(feature = "fips") && codec != SHA2_512_SIGIL {
            return Err(EvalError::UnsupportedHash {
                code: u64::from(codec),
            });
        }
        let transcript = AnyTranscript::from_codec(codec, SPONGE_DOMAIN).map_err(|_| {
            EvalError::UnsupportedHash {
                code: u64::from(codec),
            }
        })?;
        Ok(Self {
            stack: std::mem::replace(stack, Stack::new()),
            committed,
            proposed,
            entry,
            multiproof,
            transcript,
            count: CheckCount::default(),
            provider,
            bindings,
            role,
            signer,
            ran: false,
        })
    }
}

impl<C: CryptoProvider<Check: PassDetailled>> RunCore<'_, C> {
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
    ///
    /// A check that passes records the pass of the run with the detail
    /// of the check's verdict. The grant checks of the set — the tags
    /// 12, 13, 14, 15, 26, 27, and 30 the grant rule names — are the
    /// checks whose pass speaks for a key, and a passed grant check
    /// whose verdict names no detail speaks for nobody, so the run
    /// rejects it: the plain forms of the grant set that a transcript
    /// checks with are the tags 12 and 14, whose threshold sibling of
    /// the tag 26 builds its detail from the slot keys itself.
    fn flow_check(&mut self, check: &C::Check, tag: u64) -> Result<Option<Pass>, EvalError> {
        if check.passed() {
            let detail = check.pass_detail().cloned();
            if detail.is_none() && crate::lock::GRANT_TAGS.contains(&tag) {
                return Err(EvalError::GrantDetailMissing { tag });
            }
            return Ok(Some(self.record_pass(detail)?));
        }
        self.record_fail()?;
        Ok(None)
    }

    /// the effect of one passed plain check on the run
    ///
    /// The run records the pass with the check count the run carries at
    /// the check, and with the detail of the check that produced it.
    fn record_pass(&mut self, detail: Option<PassDetail>) -> Result<Pass, EvalError> {
        let count = self.count;
        self.stack
            .push(StackValue::Success(count))
            .map_err(|error| EvalError::StackViolation { error })?;
        Ok(Pass { count, detail })
    }

    /// the effect of one failed plain check on the run
    fn record_fail(&mut self) -> Result<(), EvalError> {
        let next = self.count.increment().ok_or(EvalError::CheckCountCap {
            max: CheckCount::MAX.as_u32(),
        })?;
        self.count = next;
        self.stack
            .push(StackValue::Failed)
            .map_err(|error| EvalError::StackViolation { error })?;
        Ok(())
    }

    /// the effect of one verify form result on the run
    fn flow_verify(passed: bool, tag: u64) -> Result<(), EvalError> {
        if passed {
            Ok(())
        } else {
            Err(EvalError::VerifyFailed { tag })
        }
    }

    /// the inline threshold check of the tags 26 and 27
    ///
    /// The run pops the message and the `n` slots of one signature and
    /// the key handle each. An empty signature is an absent slot, and no
    /// provider call runs for one. Two slots that carry the same key stop
    /// the run before any provider call. Each non-absent slot goes to the
    /// provider in slot order, and the check passes at the minimum.
    /// run the slot checks of one threshold form and report the detail
    /// of its pass
    ///
    /// The form passes when the slot checks of the non-empty signatures
    /// reach the minimum. The detail of the pass carries the threshold
    /// class, the lowest key that verified, and the one-time leaf of
    /// that key.
    fn threshold(
        &mut self,
        minimum: ThresholdMinimum,
        signers: ThresholdSigners,
        tag: u64,
    ) -> Result<Option<PassDetail>, EvalError> {
        let mut slots: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(signers.get() as usize);
        for _ in 0..signers.get() {
            let key = self.pop_bytes(tag)?;
            let signature = self.pop_bytes(tag)?;
            slots.push((signature, key));
        }
        slots.reverse();
        let message = self.pop_bytes(tag)?;
        for (at, (_, key)) in slots.iter().enumerate() {
            let duplicate = slots.iter().skip(at + 1).any(|(_, other)| other == key);
            if duplicate {
                return Err(EvalError::DuplicateKey);
            }
        }
        let mut passes = 0usize;
        let mut detail: Option<PassDetail> = None;
        for (signature, key) in &slots {
            if signature.is_empty() {
                continue;
            }
            let check = self
                .provider
                .check_detached_signature(&[], signature, &message, key)
                .map_err(boxed)?;
            if check.passed() {
                passes += 1;
                let leaf = check.pass_detail().and_then(|found| found.leaf);
                let found = PassDetail::threshold(key.clone(), leaf);
                detail = Some(match detail {
                    Some(current) if current.key <= found.key => current,
                    _ => found,
                });
            }
        }
        if passes >= usize::from(minimum.get()) {
            Ok(detail)
        } else {
            Ok(None)
        }
    }

    /// run the instructions of one transcript in order and report the pass
    fn run_instructions(
        &mut self,
        instructions: &[LockInstruction],
    ) -> Result<Option<Pass>, EvalError> {
        for instruction in instructions.iter().copied() {
            let tag = instruction.tag();
            match instruction {
                LockInstruction::Push(index) => {
                    let values = self.multiproof.public_values();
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
                LockInstruction::Pop => {
                    self.stack
                        .pop()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                LockInstruction::Dup => {
                    self.stack
                        .dup()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                LockInstruction::Over => {
                    self.stack
                        .over()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                LockInstruction::Swap => {
                    self.stack
                        .swap()
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                LockInstruction::Absorb => {
                    let data = self.pop_bytes(tag)?;
                    let label = self.pop_bytes(tag)?;
                    self.transcript.absorb(&label, &data);
                }
                LockInstruction::Squeeze => {
                    // the challenge is 64 octets, one squeeze of the state
                    let label = self.pop_bytes(tag)?;
                    let challenge = self.transcript.squeeze(&label);
                    self.stack
                        .push(StackValue::Challenge(challenge.to_vec()))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                LockInstruction::Hash => {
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
                LockInstruction::Sign => {
                    let handle = self.pop_bytes(tag)?;
                    let challenge = self.pop_challenge(tag)?;
                    let signature = self
                        .provider
                        .sign(&[], &challenge, &handle)
                        .map_err(boxed)?;
                    self.stack
                        .push(StackValue::Bytes(signature))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                LockInstruction::Encapsulate => {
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
                LockInstruction::CheckDecapsulate => {
                    let handle = self.pop_bytes(tag)?;
                    let expected = self.pop_bytes(tag)?;
                    let sealed = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_decapsulate(&sealed, &expected, &handle)
                        .map_err(boxed)?;
                    if let Some(pass) = self.flow_check(&check, tag)? {
                        return Ok(Some(pass));
                    }
                }
                LockInstruction::CheckDecapsulateVerify => {
                    let handle = self.pop_bytes(tag)?;
                    let expected = self.pop_bytes(tag)?;
                    let sealed = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_decapsulate(&sealed, &expected, &handle)
                        .map_err(boxed)?;
                    Self::flow_verify(check.passed(), tag)?;
                }
                LockInstruction::CheckCombinedSignature => {
                    let public_key = self.pop_bytes(tag)?;
                    let expected_message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_combined_signature(&signature, &expected_message, &public_key)
                        .map_err(boxed)?;
                    if let Some(pass) = self.flow_check(&check, tag)? {
                        return Ok(Some(pass));
                    }
                }
                LockInstruction::CheckCombinedSignatureVerify => {
                    let public_key = self.pop_bytes(tag)?;
                    let expected_message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_combined_signature(&signature, &expected_message, &public_key)
                        .map_err(boxed)?;
                    Self::flow_verify(check.passed(), tag)?;
                }
                LockInstruction::CheckDetachedSignature => {
                    let public_key = self.pop_bytes(tag)?;
                    let message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_detached_signature(&[], &signature, &message, &public_key)
                        .map_err(boxed)?;
                    if let Some(pass) = self.flow_check(&check, tag)? {
                        return Ok(Some(pass));
                    }
                }
                LockInstruction::CheckDetachedSignatureVerify => {
                    let public_key = self.pop_bytes(tag)?;
                    let message = self.pop_bytes(tag)?;
                    let signature = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_detached_signature(&[], &signature, &message, &public_key)
                        .map_err(boxed)?;
                    Self::flow_verify(check.passed(), tag)?;
                }
                LockInstruction::CheckPreimage => {
                    let digest = self.pop_bytes(tag)?;
                    let preimage = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_preimage(&preimage, &digest)
                        .map_err(boxed)?;
                    if let Some(pass) = self.flow_check(&check, tag)? {
                        return Ok(Some(pass));
                    }
                }
                LockInstruction::CheckPreimageVerify => {
                    let digest = self.pop_bytes(tag)?;
                    let preimage = self.pop_bytes(tag)?;
                    let check = self
                        .provider
                        .check_preimage(&preimage, &digest)
                        .map_err(boxed)?;
                    Self::flow_verify(check.passed(), tag)?;
                }
                LockInstruction::CheckMpcith => {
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
                    if let Some(pass) = self.flow_check(&check, tag)? {
                        return Ok(Some(pass));
                    }
                }
                LockInstruction::CheckMpcithVerify => {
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
                    Self::flow_verify(check.passed(), tag)?;
                }
                LockInstruction::CheckEqVerify => {
                    // a b -- : the right operand sits on top of the stack
                    let right = self.pop_bytes(tag)?;
                    let left = self.pop_bytes(tag)?;
                    Self::flow_verify(left == right, tag)?;
                }
                LockInstruction::CheckThreshold(minimum, signers) => {
                    let detail = self.threshold(minimum, signers, tag)?;
                    if let Some(detail) = detail {
                        let pass = self.record_pass(Some(detail))?;
                        return Ok(Some(pass));
                    }
                    self.record_fail()?;
                }
                LockInstruction::CheckThresholdVerify(minimum, signers) => {
                    let passed = self.threshold(minimum, signers, tag)?.is_some();
                    Self::flow_verify(passed, tag)?;
                }
                LockInstruction::ProvePossession => {
                    let handle = self.pop_bytes(tag)?;
                    let challenge = self.pop_challenge(tag)?;
                    let proof = self
                        .provider
                        .prove_possession(POSSESSION_CONTEXT, &challenge, &handle)
                        .map_err(boxed)?;
                    self.stack
                        .push(StackValue::Bytes(proof))
                        .map_err(|error| EvalError::StackViolation { error })?;
                }
                LockInstruction::CheckPossessionVerify => {
                    let public_key = self.pop_bytes(tag)?;
                    let proof = self.pop_bytes(tag)?;
                    let message = self.pop_bytes(tag)?;
                    // the proof operand is a canonical form: the
                    // leading codec varuint names the proof form the
                    // provider checks the payload through
                    if Codec::try_decode_from(proof.as_slice()).is_err() {
                        return Err(EvalError::InvalidOperand { tag });
                    }
                    let check = self
                        .provider
                        .check_possession(POSSESSION_CONTEXT, &proof, &message, &public_key)
                        .map_err(boxed)?;
                    // the possession check is a verify form: a fail stops
                    // the run with the tag, and a pass leaves the caller
                    // instructions to close the run
                    Self::flow_verify(check.passed(), tag)?;
                }
            }
        }
        Ok(None)
    }

    /// run the transcript of the role and report the outcome
    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        if self.ran {
            return Err(EvalError::AlreadyRun);
        }
        self.ran = true;
        let passed = match self.role {
            TranscriptRole::Verifier => {
                let instructions = self.multiproof.verifier_transcript().instructions();
                self.run_instructions(instructions)?
            }
            TranscriptRole::Prover => {
                let Some(prover) = self.multiproof.prover_transcript() else {
                    return Err(EvalError::MissingProver);
                };
                let instructions = prover.instructions();
                let passed = self.run_instructions(instructions)?;
                if passed.is_some() {
                    return Err(EvalError::ProofData);
                }
                // the terminal depth rule of the engine: one proof value
                if self.stack.len() != PlogEngine::MAX_PROOF_VALUES {
                    return Err(EvalError::ProofShape {
                        len: self.stack.len(),
                    });
                }
                return match self
                    .stack
                    .pop()
                    .map_err(|error| EvalError::StackViolation { error })?
                {
                    StackValue::Bytes(bytes) => Ok(EvalOutcome::Proof(bytes)),
                    _ => Err(EvalError::ProofShape { len: 1 }),
                };
            }
        };
        Ok(EvalOutcome::Verified(passed))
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

/// The genesis validation context of the log
///
/// The context runs the genesis lock the VLAD carries over a proposed
/// genesis entry, with the same name space the entry-authorization
/// context binds.
pub struct GenesisContext<'a, C> {
    core: RunCore<'a, C>,
}

impl<'a, C> GenesisContext<'a, C> {
    /// a genesis validation context
    ///
    /// The `role` selects the transcript of the genesis lock the run
    /// evaluates, and a prover run binds the relative name `signer` to
    /// the key handle it carries. The references of the genesis lock
    /// resolve through the reserved names of the run alone, so the
    /// genesis run binds no `/ctx` name.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::CallerStackNotEmpty`] when the caller stack
    /// carries a value, and [`EvalError::UnsupportedHash`] when public
    /// value 0 of the lock names no transcript hash of the build.
    pub fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        genesis: &'a Multiproof,
        provider: &'a C,
        role: TranscriptRole,
        signer: Option<Vec<u8>>,
    ) -> Result<Self, EvalError> {
        Ok(Self {
            core: RunCore::new(
                stack,
                committed,
                proposed,
                entry,
                genesis,
                provider,
                Bindings::Entry,
                role,
                signer,
            )?,
        })
    }
}

impl<C: CryptoProvider<Check: PassDetailled>> Context<PlogEngine> for GenesisContext<'_, C> {
    type Name = String;
    type Value = Vec<u8>;

    fn resolve(&self, name: &String) -> Option<Vec<u8>> {
        self.core.resolve(name.as_str())
    }

    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        self.core.evaluate()
    }
}

/// The entry-authorization validation context of the log
///
/// The context runs the binding at `/` of the governing list over one
/// entry: the entry-authorization run, one run per entry. It binds no
/// `/ctx` name.
pub struct EntryContext<'a, C> {
    core: RunCore<'a, C>,
}

impl<'a, C> EntryContext<'a, C> {
    /// an entry validation context
    ///
    /// The `role` selects the transcript of the lock the run evaluates,
    /// and a prover run binds the relative name `signer` to the key
    /// handle it carries.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::CallerStackNotEmpty`] when the caller stack
    /// carries a value, and [`EvalError::UnsupportedHash`] when public
    /// value 0 of the lock names no transcript hash of the build.
    pub fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        entry_lock: &'a Multiproof,
        provider: &'a C,
        role: TranscriptRole,
        signer: Option<Vec<u8>>,
    ) -> Result<Self, EvalError> {
        Ok(Self {
            core: RunCore::new(
                stack,
                committed,
                proposed,
                entry,
                entry_lock,
                provider,
                Bindings::Entry,
                role,
                signer,
            )?,
        })
    }
}

impl<C: CryptoProvider<Check: PassDetailled>> Context<PlogEngine> for EntryContext<'_, C> {
    type Name = String;
    type Value = Vec<u8>;

    fn resolve(&self, name: &String) -> Option<Vec<u8>> {
        self.core.resolve(name.as_str())
    }

    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        self.core.evaluate()
    }
}

/// The binding-run validation context of the log
///
/// The context runs one binding of the governing list over one target of
/// the entry. It binds the names `/ctx/entry/body` and
/// `/ctx/proposed/<path>`, and the relative names `key`, `op-index`, and
/// `proof` resolve through the target, beside the `signer` name of a
/// prover run. No other `/ctx` name resolves. The `key` name binds the
/// value the op target writes, or the committed primary key under the
/// changed binding path on a binding-change target, and the `proof` name
/// binds the proof data of the run: a prover run of the build resolves
/// it to nothing, because the proof exists only when the verifier runs.
pub struct BindingContext<'a, C> {
    core: RunCore<'a, C>,
}

impl<'a, C> BindingContext<'a, C> {
    /// a binding-run validation context
    ///
    /// The `run` is the proof name of the run, and the `op` carries the
    /// facts of an op target, and nothing on a binding-change target,
    /// whose changed or removed binding the `seat` carries, for the
    /// relative `key` name the run may read the seat's committed
    /// primary key through. The `role` selects the transcript of the
    /// binding the run evaluates, and a prover run binds the relative
    /// name `signer` to the key handle it carries.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::CallerStackNotEmpty`] when the caller stack
    /// carries a value, and [`EvalError::UnsupportedHash`] when public
    /// value 0 of the lock names no transcript hash of the build.
    pub fn new(
        stack: &mut Stack<StackValue>,
        committed: &'a Kvp,
        proposed: &'a Kvp,
        entry: &'a Entry,
        run_lock: &'a Multiproof,
        run: ProofName,
        op: Option<&'a Op>,
        seat: Option<&'a Key>,
        provider: &'a C,
        role: TranscriptRole,
        signer: Option<Vec<u8>>,
    ) -> Result<Self, EvalError> {
        Ok(Self {
            core: RunCore::new(
                stack,
                committed,
                proposed,
                entry,
                run_lock,
                provider,
                Bindings::Binding { run, op, seat },
                role,
                signer,
            )?,
        })
    }
}

impl<C: CryptoProvider<Check: PassDetailled>> Context<PlogEngine> for BindingContext<'_, C> {
    type Name = String;
    type Value = Vec<u8>;

    fn resolve(&self, name: &String) -> Option<Vec<u8>> {
        self.core.resolve(name.as_str())
    }

    fn evaluate(&mut self) -> Result<EvalOutcome, EvalError> {
        self.core.evaluate()
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryContext, EvalError, SPONGE_DOMAIN, normalize_path};
    use crate::entry::{BuildInputs, Builder, Entry};
    use crate::pairs::Kvp;
    use crate::types::{SeqNo, StackValue};
    use core::fmt;
    use multi_proof::{CryptoProvider, MpcithInputs, Stack, Verdict};
    use multi_transcript::TranscriptRole;
    use multi_vlad::Vlad;
    use std::collections::BTreeMap;

    /// the domain of the transcript state of the log
    #[test]
    fn test_sponge_domain() {
        assert_eq!(SPONGE_DOMAIN, b"provenance-log/multiproof-v1");
    }

    /// a trailing separator drops from a name-path, and the root stays
    #[test]
    fn test_normalize_path() {
        assert_eq!(normalize_path("/keys/primary/"), "/keys/primary");
        assert_eq!(normalize_path("/keys"), "/keys");
        assert_eq!(normalize_path("/"), "/");
    }

    /// the error of the permissive provider, never raised
    #[derive(Debug)]
    struct PermissiveError;

    impl fmt::Display for PermissiveError {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            write!(f, "the permissive provider fails no call")
        }
    }

    impl std::error::Error for PermissiveError {}

    /// the check verdict of the permissive provider, always passed
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PermissiveVerdict;

    impl Verdict for PermissiveVerdict {
        fn passed(&self) -> bool {
            true
        }
    }

    impl crate::provider::PassDetailled for PermissiveVerdict {
        fn pass_detail(&self) -> Option<&crate::provider::PassDetail> {
            None
        }
    }

    /// a provider whose every check passes and whose every generation
    /// runs, for the fixture builds of the run rules
    #[derive(Debug)]
    struct PermissiveProvider;

    impl CryptoProvider for PermissiveProvider {
        type Check = PermissiveVerdict;
        type Error = PermissiveError;

        fn hash(&self, data: &[u8], _codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
            Ok(data.to_vec())
        }

        fn sign(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(vec![0xaa, 0xbb])
        }

        fn encapsulate(
            &self,
            _plaintext: &[u8],
            _public_key: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(Vec::new())
        }

        fn check_decapsulate(
            &self,
            _sealed: &[u8],
            _expected: &[u8],
            _key_handle: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PermissiveVerdict)
        }

        fn check_combined_signature(
            &self,
            _signature: &[u8],
            _expected_msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PermissiveVerdict)
        }

        fn check_detached_signature(
            &self,
            _context: &[u8],
            _signature: &[u8],
            _msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PermissiveVerdict)
        }

        fn check_preimage(
            &self,
            _preimage: &[u8],
            _digest: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PermissiveVerdict)
        }

        fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
            Ok(PermissiveVerdict)
        }

        fn prove_possession(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(Vec::new())
        }

        fn check_possession(
            &self,
            _context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PermissiveVerdict)
        }
    }

    /// one built entry over the standing authorization lock, with no
    /// publications
    fn built_entry() -> Result<Entry, crate::Error> {
        Builder::default()
            .with_vlad(&Vlad::default())
            .with_seqno(&SeqNo::FIRST)
            .try_build(
                &Kvp::new(),
                &Kvp::new(),
                &PermissiveProvider,
                &BuildInputs {
                    vlad_commit: None,
                    bindings: Vec::new(),
                    governing: Vec::new(),
                    op_signers: Vec::new(),
                    change_signers: BTreeMap::new(),
                    authorization_lock: (*crate::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
                    authorization_signer: vec![7u8; 8],
                    entry_proof: None,
                    genesis: false,
                },
            )
    }

    /// the run rejects a caller stack that carries one value
    #[test]
    fn test_the_run_rejects_a_caller_stack_that_is_not_empty() {
        let entry = built_entry().expect("the test entry builds");
        let lock = (*crate::transcripts::ENTRY_AUTHORIZATION_LOCK).clone();
        let mut stack = Stack::new();
        stack
            .push(StackValue::Bytes(vec![0x07]))
            .expect("the stack accepts one value");
        let Err(error) = EntryContext::new(
            &mut stack,
            &Kvp::new(),
            &Kvp::new(),
            &entry,
            &lock,
            &PermissiveProvider,
            TranscriptRole::Verifier,
            None,
        ) else {
            panic!("the run accepts a caller stack that carries one value");
        };
        assert!(
            matches!(error, EvalError::CallerStackNotEmpty { len: 1 }),
            "the run rejects the caller stack: {error:?}"
        );
    }
}
