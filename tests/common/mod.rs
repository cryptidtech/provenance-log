// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures of the integration suites
//!
//! The fixtures build the whole flow of one log on the public API. The
//! ceremony mints the standing set, the site replays the genesis entry to
//! its committed state, and every appended entry rides the standing
//! entry-authorization lock: the build signs the entry proof with the
//! site signer, and the log replay checks it against the keys the state
//! publishes. The stateful signer advances through the build persister,
//! so every append consumes its own one-time leaf.

#![allow(clippy::missing_docs_in_private_items, dead_code)]

use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_key::{Multikey, ViewBuilder};
use multi_proof::CryptoProvider;
use multi_proof::{Builder as ContainerBuilder, PublicValue};
use multi_transcript::ValueIndex;
use multi_vlad::Vlad;
use provenance_log::engine::LockInstruction;
use provenance_log::entry::{BuildInputs, Publication};
use provenance_log::genesis::{self, Genesis};
use provenance_log::node::{LockAddress, NodeKind, NodeUpdate};
use provenance_log::op::Op;
use provenance_log::pairs::Kvp;
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::provider::{PassDetail, PassDetailled};
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::types::{CheckCount, SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{Entry, Key, Log};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// the standing published path of the primary key
pub const PRIMARY_PATH: &str = "/keys/primary";

/// the standing published path of the recovery key
pub const RECOVERY_PATH: &str = "/keys/recovery";

/// the standing name of the entry authorization proof
pub const ENTRY_PROOF_NAME: &str = "entry";

/// mints one depth-one merkle-Lamport key of the ceremony suite
#[must_use]
pub fn stateful_key() -> Multikey {
    multi_key::Builder::new_from_random_bytes_with_depth(
        Codec::LamportMerkleBlake3256Priv,
        1,
        &mut rand_010::rng(),
    )
    .expect("the stateful key builder stages")
    .try_build()
    .expect("the stateful key mints")
}

/// mints one `ML-DSA` signature key over one fixed seed
///
/// The ML-DSA keys carry no one-time leaves, so their proofs ride no
/// one-time record, and the fixed seed keeps every fixture entry
/// byte-deterministic.
#[must_use]
pub fn ml_dsa_key() -> Multikey {
    multi_key::Builder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[11_u8; 32])
        .try_build()
        .expect("the ML-DSA key mints")
}

/// the canonical public-key bytes one secret key derives
#[must_use]
pub fn public_bytes(secret: &Multikey) -> Vec<u8> {
    let public = ViewBuilder::new(secret)
        .conv()
        .build()
        .expect("the public key view dispatches")
        .to_public_key()
        .expect("the public key derives");
    Vec::from(&public)
}

/// the content address of one container
#[must_use]
pub fn address_of(lock: &Multiproof) -> LockAddress {
    LockAddress::of_lock(lock).expect("the lock digests")
}

/// the multihash of one byte string, over the entry-address codec
///
/// The digest matches the codec the entry address uses, so the provider's
/// preimage checks and the address rules speak one digest form.
#[must_use]
pub fn digest_of(bytes: &[u8]) -> Multihash {
    let mut builder = MultihashBuilder::new(Codec::Blake3).expect("the hash codec resolves");
    builder.update(bytes);
    builder.output_len(64);
    builder.try_build().expect("the digest builds")
}

/// the site of one ceremony: the published set over the replayed state
pub struct Site {
    /// the genesis set the ceremony published
    pub set: Genesis,
    /// the state the genesis entry's ops leave
    pub committed: Kvp,
    /// the canonical public-key bytes of the site signer
    pub primary_public: Vec<u8>,
}

impl Site {
    /// runs one ceremony and replays its genesis entry
    #[must_use]
    pub fn new() -> Self {
        let set = genesis::run(2, 3, &mut rand_010::rng()).expect("the ceremony runs");
        let mut committed = Kvp::new();
        let item = {
            let mut reported = set.log.verify();
            let item = reported
                .next()
                .expect("the one-entry log reports one item")
                .expect("the genesis entry verifies");
            assert!(
                reported.next().is_none(),
                "the ceremony log carries one entry",
            );
            item
        };
        committed
            .apply_entry_ops(&set.genesis_entry)
            .expect("the genesis ops apply to the replay state");
        assert_eq!(item.count, CheckCount::new(0), "a genesis pass counts zero");
        Self {
            primary_public: published_bytes(&set.genesis_entry, PRIMARY_PATH),
            set,
            committed,
        }
    }
}

impl Default for Site {
    fn default() -> Self {
        Self::new()
    }
}

/// the published byte form of one key file op of an entry
#[must_use]
pub fn published_bytes(entry: &Entry, path: &str) -> Vec<u8> {
    let wanted: Key = path
        .try_into()
        .unwrap_or_else(|_| panic!("the test path {path} parses as a key path"));
    for op in entry.ops() {
        let Op::Update(key, update) = op else {
            continue;
        };
        if key != &wanted {
            continue;
        }
        return match &update.value {
            Some(Value::Data(bytes)) => bytes.clone(),
            _ => panic!("the op of {path} carries no key value"),
        };
    }
    panic!("the entry carries no update op for {path}")
}

/// one stateful build signer
///
/// The signer holds the ring of secret states the build signs with. The
/// build provider files every successor state by its public byte form,
/// and the absorb step folds the successors back into the ring, so the
/// next build signs with the fresh leaf states and the site never
/// replays a consumed leaf. The first ring member signs the entry proof,
/// and any member signs a publication proof by its handle.
pub struct Signer {
    keys: Vec<Multikey>,
    sink: Arc<Mutex<BTreeMap<Vec<u8>, Multikey>>>,
}

impl Signer {
    /// a signer over one event-signer secret state
    #[must_use]
    pub fn new(key: Multikey) -> Self {
        Self::with_keys(Vec::from([key]))
    }

    /// a signer over the given ring of secret states
    #[must_use]
    pub fn with_keys(keys: Vec<Multikey>) -> Self {
        let sink = Arc::new(Mutex::new(BTreeMap::new()));
        Self { keys, sink }
    }

    /// the build provider over the signer's current ring
    ///
    /// The provider's purpose is the entry-authorization purpose, and the
    /// signature codecs of the post-quantum allowlist serve both protocol
    /// purposes, so one provider signs the entry proof and every
    /// publication proof of the build.
    #[must_use]
    pub fn provider(&self, purpose: Purpose) -> provenance_log::provider::PlogProvider {
        let sink = Arc::clone(&self.sink);
        provenance_log::provider::PlogProvider::new(purpose, self.keys.clone()).persist_with(
            move |advanced: &Multikey| {
                if let Ok(mut sink) = sink.lock() {
                    sink.insert(public_bytes(advanced), advanced.clone());
                }
            },
        )
    }

    /// folds the successor states the last build left into the ring
    ///
    /// The fold replaces every ring member whose current public byte form
    /// names a filed successor, so the ring advances key by key.
    pub fn absorb(&mut self) {
        if let Ok(sink) = self.sink.lock() {
            if sink.is_empty() {
                return;
            }
            let keys = self.keys.clone();
            for (position, public) in keys.iter().map(public_bytes).enumerate() {
                if let Some(next) = sink.get(&public) {
                    self.keys[position] = next.clone();
                }
            }
        }
        if let Ok(mut sink) = self.sink.lock() {
            sink.clear();
        }
    }

    /// the canonical public-key bytes the first ring member derives
    ///
    /// The byte form stays the root key across the leaf advances, so the
    /// handle of the signer stays stable in every prover container.
    #[must_use]
    pub fn public(&self) -> Vec<u8> {
        self.public_of(0)
    }

    /// the canonical public-key bytes the ring member at the index derives
    #[must_use]
    pub fn public_of(&self, index: usize) -> Vec<u8> {
        public_bytes(&self.keys[index])
    }

    /// the first ring member's current secret state
    #[must_use]
    pub fn key(&self) -> &Multikey {
        self.key_of(0)
    }

    /// the current secret state of the ring member at the index
    #[must_use]
    pub fn key_of(&self, index: usize) -> &Multikey {
        &self.keys[index]
    }
}

/// the build inputs of one appended entry over the standing lock
///
/// The signer handle binds the relative name `signer` of the standing
/// prover transcript.
#[must_use]
pub fn standing_inputs(signer: &Signer, publications: Vec<Publication>) -> BuildInputs {
    BuildInputs {
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: signer.public(),
        publications,
        genesis: false,
    }
}

/// the build inputs of a proposal over a custom lock
///
/// The signer handle binds the relative name `signer` of the prover
/// transcript the lock carries.
#[must_use]
pub fn inputs_over(
    authorization_lock: Multiproof,
    authorization_signer: Vec<u8>,
    publications: Vec<Publication>,
) -> BuildInputs {
    BuildInputs {
        authorization_lock,
        authorization_signer,
        publications,
        genesis: false,
    }
}

/// the sequence number of the next appended entry of one log
#[must_use]
pub fn next_seqno(log: &Log) -> SeqNo {
    let last = log
        .entries
        .values()
        .map(|entry| entry.seqno().as_u64())
        .max()
        .unwrap_or_else(|| SeqNo::FIRST.as_u64());
    SeqNo::new(last + 1)
}

/// the link pair of one appended entry: the head link, and the lipmaa
/// link of a lipmaa position, or the null multihash elsewhere
#[must_use]
pub fn links_of(log: &Log, seqno: SeqNo) -> (Multihash, Multihash) {
    let prev = log.head.clone();
    let lipmaa = if seqno.is_lipmaa() {
        let target = seqno.lipmaa().as_u64();
        log.entries
            .values()
            .find(|entry| entry.seqno().as_u64() == target)
            .map_or_else(Multihash::default, |entry| entry.address().clone())
    } else {
        Multihash::default()
    };
    (prev, lipmaa)
}

/// builds one appended entry over the caller's inputs, without committing
///
/// The proposed state is the caller's committed state over the ops, and
/// the signer absorbs every successor state the build leaves.
///
/// # Panics
///
/// Panics when the op application, the provider run, or the build order
/// reject a fixture the suite treats as well formed.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_entry(
    vlad: &Vlad,
    committed: &Kvp,
    seqno: SeqNo,
    prev: &Multihash,
    lipmaa: &Multihash,
    ops: &[Op],
    inputs: &BuildInputs,
    signer: &mut Signer,
) -> (Entry, Kvp) {
    let mut proposed = committed.clone();
    for op in ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the op of {} applies: {why}", op.path().as_str()));
    }
    let provider = signer.provider(Purpose::EventAuthorization);
    let built = provenance_log::entry::Builder::new()
        .with_vlad(vlad)
        .with_prev(prev)
        .with_lipmaa(lipmaa)
        .with_seqno(&seqno)
        .with_ops(ops)
        .try_build(committed, &proposed, &provider, inputs);
    drop(provider);
    signer.absorb();
    let entry = built.expect("the appended entry builds");
    (entry, proposed)
}

/// builds one appended entry over the standing lock, without committing it
///
/// The proposed state is the caller's committed state over the ops, and
/// the signer absorbs the successor state the build leaves.
///
/// # Panics
///
/// Panics when the op application, the provider run, or the build order
/// reject a fixture the suite treats as well formed.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_appended_entry(
    vlad: &Vlad,
    committed: &Kvp,
    seqno: SeqNo,
    prev: &Multihash,
    lipmaa: &Multihash,
    ops: &[Op],
    publications: Vec<Publication>,
    signer: &mut Signer,
) -> (Entry, Kvp) {
    let inputs = standing_inputs(signer, publications);
    build_entry(vlad, committed, seqno, prev, lipmaa, ops, &inputs, signer)
}

/// commits one appended entry to the log, and returns the entry
///
/// The commit runs the whole append flow: the replay of the log over the
/// appended entry, the structural gate over the landed state, and the
/// links and record advance.
///
/// # Panics
///
/// Panics when a well formed fixture append rejects, and names the
/// rejection.
#[must_use]
pub fn append_entry_over(
    log: &mut Log,
    vlad: &Vlad,
    committed: &mut Kvp,
    ops: &[Op],
    inputs: &BuildInputs,
    signer: &mut Signer,
) -> Entry {
    let seqno = next_seqno(log);
    let (prev, lipmaa) = links_of(log, seqno);
    let (entry, _proposed) =
        build_entry(vlad, committed, seqno, &prev, &lipmaa, ops, inputs, signer);
    log.try_append(&entry)
        .unwrap_or_else(|why| panic!("the entry at seqno {} appends: {why}", seqno.as_u64()));
    for op in ops {
        committed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the op of {} commits: {why}", op.path().as_str()));
    }
    entry
}

/// commits one appended entry over the standing lock, and returns the
/// entry
///
/// The commit runs the whole append flow over the standing entry
/// authorization: the build, the replay, the structural gate, and the
/// links and record advance.
///
/// # Panics
///
/// Panics when a well formed fixture append rejects, and names the
/// rejection.
#[must_use]
pub fn append_entry(
    log: &mut Log,
    vlad: &Vlad,
    committed: &mut Kvp,
    ops: &[Op],
    publications: Vec<Publication>,
    signer: &mut Signer,
) -> Entry {
    let seqno = next_seqno(log);
    let (prev, lipmaa) = links_of(log, seqno);
    let (entry, _proposed) = build_appended_entry(
        vlad,
        committed,
        seqno,
        &prev,
        &lipmaa,
        ops,
        publications,
        signer,
    );
    log.try_append(&entry)
        .unwrap_or_else(|why| panic!("the entry at seqno {} appends: {why}", seqno.as_u64()));
    for op in ops {
        committed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the op of {} commits: {why}", op.path().as_str()));
    }
    entry
}

/// builds one appended entry over the caller's inputs, without committing
/// it or advancing the log
///
/// The entry rides the next sequence number and the links the log serves,
/// and the signer absorbs every successor state the build leaves. The
/// commit is the caller's decision, so a rejection suite can run its own
/// gate or replay over the staged entry.
///
/// # Panics
///
/// Panics when the op application, the provider run, or the build order
/// reject a fixture the suite treats as well formed.
#[must_use]
pub fn stage_appended_entry(
    log: &Log,
    vlad: &Vlad,
    committed: &Kvp,
    ops: &[Op],
    inputs: &BuildInputs,
    signer: &mut Signer,
) -> Entry {
    let seqno = next_seqno(log);
    let (prev, lipmaa) = links_of(log, seqno);
    let (entry, _proposed) =
        build_entry(vlad, committed, seqno, &prev, &lipmaa, ops, inputs, signer);
    entry
}

/// the op that writes one file value under a lock, or creates it there
#[must_use]
pub fn file_op(path: &str, value: Value, lock: &LockAddress) -> Op {
    Op::Update(
        path.try_into()
            .unwrap_or_else(|_| panic!("the test path {path} parses as a key path")),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(value),
            lock: Some(lock.clone()),
        },
    )
}

/// the op that creates one folder under a lock
#[must_use]
pub fn folder_op(path: &str, lock: &LockAddress) -> Op {
    Op::Update(
        path.try_into()
            .unwrap_or_else(|_| panic!("the test path {path} parses as a key path")),
        NodeUpdate {
            kind: Some(NodeKind::Folder),
            value: None,
            lock: Some(lock.clone()),
        },
    )
}

/// the lock-only update of the standing entry node
#[must_use]
pub fn entry_op(lock: &LockAddress) -> Op {
    Op::Update(
        "/entry"
            .try_into()
            .expect("the entry path parses as a key path"),
        NodeUpdate {
            kind: None,
            value: None,
            lock: Some(lock.clone()),
        },
    )
}

/// the key publication of one entry: the op, the leaf lock, and the signer
///
/// The publication prover signs with the handle of the published key, so
/// the build provider must hold the secret the published bytes derive.
#[must_use]
pub fn publication(path: &str, published: &Multikey) -> Publication {
    Publication {
        path: path
            .try_into()
            .unwrap_or_else(|_| panic!("the test path {path} parses as a key path")),
        lock: (*KEY_PUBLICATION_LOCK).clone(),
        signer: public_bytes(published),
    }
}

/// the provider that signs nothing and fails every check
///
/// The null provider of the store-only suites: the build order runs no
/// check, so the provider answers the sign steps alone, and one fixed
/// byte string keeps every fixture entry byte-deterministic. A test-local
/// struct: the crate carries the same provider in the entry unit tests.
#[derive(Debug)]
pub struct NullProvider;

/// the error of the null provider
#[derive(Debug)]
pub struct NullError;

impl core::fmt::Display for NullError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the null provider does no work")
    }
}

impl std::error::Error for NullError {}

/// the check verdict of the null provider, always failed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NullVerdict;

impl multi_proof::Verdict for NullVerdict {
    fn passed(&self) -> bool {
        false
    }
}

impl PassDetailled for NullVerdict {
    fn pass_detail(&self) -> Option<&PassDetail> {
        None
    }
}

impl CryptoProvider for NullProvider {
    type Check = NullVerdict;
    type Error = NullError;

    fn hash(&self, data: &[u8], _codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(data.to_vec())
    }

    fn sign(
        &self,
        _context: &[u8],
        _challenge: &[u8],
        _key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Ok([0xaa, 0xbb].to_vec())
    }

    fn encapsulate(&self, _plaintext: &[u8], _public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(Vec::new())
    }

    fn check_decapsulate(
        &self,
        _sealed: &[u8],
        _expected: &[u8],
        _key_handle: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        Ok(NullVerdict)
    }

    fn check_combined_signature(
        &self,
        _signature: &[u8],
        _expected_msg: &[u8],
        _public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        Ok(NullVerdict)
    }

    fn check_detached_signature(
        &self,
        _context: &[u8],
        _signature: &[u8],
        _msg: &[u8],
        _public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        Ok(NullVerdict)
    }

    fn check_preimage(&self, _preimage: &[u8], _digest: &[u8]) -> Result<Self::Check, Self::Error> {
        Ok(NullVerdict)
    }

    fn check_mpcith(
        &self,
        _inputs: &multi_proof::MpcithInputs,
    ) -> Result<Self::Check, Self::Error> {
        Ok(NullVerdict)
    }

    fn prove_possession(
        &self,
        _context: &[u8],
        _challenge: &[u8],
        _key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Err(NullError)
    }

    fn check_possession(
        &self,
        _context: &[u8],
        _proof: &[u8],
        _message: &[u8],
        _public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        Err(NullError)
    }
}

/// builds one store-only entry over the null provider
///
/// The store-only suites exercise the pair store's bookkeeping alone, so
/// the entry carries the fixed proof bytes of the null provider at the
/// standing entry-authorization lock, over the null VLAD wire form.
///
/// # Panics
///
/// Panics when the store-only body rejects at its build.
#[must_use]
pub fn kv_entry(ops: &[Op]) -> Entry {
    let committed = Kvp::new();
    let mut proposed = Kvp::new();
    for op in ops {
        proposed.apply_op(op).unwrap_or_else(|why| {
            panic!("the store-only op of {} applies: {why}", op.path().as_str())
        });
    }
    let provider = NullProvider;
    let inputs = BuildInputs {
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: Vec::from(b"null handle"),
        publications: Vec::new(),
        genesis: false,
    };
    provenance_log::entry::Builder::new()
        .with_vlad(&Vlad::default())
        .with_seqno(&SeqNo::FIRST)
        .with_ops(ops)
        .try_build(&committed, &proposed, &provider, &inputs)
        .unwrap_or_else(|why| panic!("the store-only entry builds: {why}"))
}

/// one verifier container over the given values and transcript
///
/// The custom containers of the interpreter suites: the resolution rules
/// and the folder reads of a run come out of the value pushes. Public
/// value 0 is the hash sigil the builder owns, so the caller values take
/// the positions `1..=n` of the table and every `push` immediate names
/// one position of that table.
///
/// # Panics
///
/// Panics when the container table rejects at its compile-time shape
/// check.
#[must_use]
pub fn custom_verifier(
    purpose: Purpose,
    values: Vec<PublicValue>,
    instructions: Vec<LockInstruction>,
) -> Multiproof {
    ContainerBuilder::engine(purpose, provenance_log::proof::Family::Signature)
        .public_values(values)
        .verifier(instructions)
        .try_build()
        .expect("the custom verifier container builds")
}

/// one lock over the given values and the two transcript tables
///
/// The custom locks of the interpreter suites that build: the verifier
/// table is the shape the replay runs, and the prover table derives the
/// same challenge under the same labels and signs it, so a build over
/// the lock produces proof bytes the replay checks. The caller values
/// take the positions `1..=n` of the table behind the hash sigil at 0.
///
/// # Panics
///
/// Panics when a transcript table rejects at its compile-time shape
/// check.
#[must_use]
pub fn custom_lock(
    purpose: Purpose,
    values: Vec<PublicValue>,
    verifier: Vec<LockInstruction>,
    prover: Vec<LockInstruction>,
) -> Multiproof {
    ContainerBuilder::engine(purpose, provenance_log::proof::Family::Signature)
        .public_values(values)
        .verifier(verifier)
        .prover(prover)
        .try_build()
        .expect("the custom lock builds")
}

/// one byte-string public value
#[must_use]
pub fn bytes_value(bytes: &[u8]) -> PublicValue {
    PublicValue::Bytes(bytes.to_vec())
}

/// one reference public value
#[must_use]
pub fn reference(name: &str) -> PublicValue {
    PublicValue::Reference(
        multi_proof::Reference::new(name.to_owned()).expect("the reference name fits the cap"),
    )
}

/// one `push` of a public value
#[must_use]
pub fn push(index: u32) -> LockInstruction {
    LockInstruction::Push(ValueIndex::new(index))
}

/// the standing-shaped entry-authorization verifier over one state path
///
/// The table copies the standing lock's shape, and its two detached
/// checks both bind the resolved key at the path, so a proof of the key
/// passes at the first check with count zero, and a foreign proof fails
/// both checks with no count.
#[must_use]
pub fn ea_verifier_over(path: &str) -> Multiproof {
    custom_verifier(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference(path),
            reference(path),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            LockInstruction::Over,
            LockInstruction::Over,
            push(5),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Pop,
            push(6),
            LockInstruction::CheckDetachedSignature,
        ],
    )
}

/// the standing-shaped entry-authorization lock over one state path
///
/// The verifier table copies the standing lock's shape with both checks
/// bound at the resolved key of the path, and the prover repeats the
/// absorb and squeeze steps and signs with the key the relative name
/// `signer` names, so a build over the lock carries a proof the replay
/// verifies.
#[must_use]
pub fn ea_lock_over(path: &str) -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference(path),
            reference(path),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            LockInstruction::Over,
            LockInstruction::Over,
            push(5),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Pop,
            push(6),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(7),
            LockInstruction::Sign,
        ],
    )
}

/// the one-time record over one key and one position
#[must_use]
pub fn record_of(key: &[u8], leaf: u64) -> provenance_log::pairs::OneTimePairs {
    let mut record = provenance_log::pairs::OneTimePairs::new();
    record.insert(key, leaf);
    record
}

/// a one-entry store with one folder and one file under it
///
/// The store rules of the plain nodes ride through the standing
/// entry-authorization binding the genesis ceremony installs.
#[must_use]
pub fn store_with_folder() -> Kvp {
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let leaf = address_of(&KEY_PUBLICATION_LOCK);
    let entry = kv_entry(&[
        folder_op("/store", &standing),
        file_op("/store/leaf", Value::Str(String::from("data")), &leaf),
    ]);
    let mut store = Kvp::new();
    store
        .apply_entry_ops(&entry)
        .expect("the folder fixture applies");
    store
}

/// the version constant the suites patch against
#[must_use]
pub fn current_version() -> u64 {
    Version::CURRENT.as_u64()
}
