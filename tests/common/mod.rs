// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures of the integration suites
//!
//! The fixtures build the whole flow of one log on the public API. The
//! site mints the standing set, publishes its keys through the genesis
//! entry, and binds the standing entry-authorization lock at the root of
//! the binding list, so its VLAD carries the same lock as its message and
//! the whole log replays: every appended entry rides the root binding at
//! `/`. The ML-DSA keys carry no one-time leaves, so the fixtures keep
//! every signature byte-deterministic over the fixed seeds.

#![allow(clippy::missing_docs_in_private_items, dead_code)]

use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_key::{Multikey, ViewBuilder};
use multi_proof::provider::CryptoProvider;
use multi_proof::{Builder as ContainerBuilder, PublicValue};
use multi_transcript::ValueIndex;
use multi_vlad::{Builder as VladBuilder, Vlad};
use provenance_log::engine::LockInstruction;
use provenance_log::entry::BuildInputs;
use provenance_log::error::Error as PlogError;
use provenance_log::lock::LockBinding;
use provenance_log::op::Op;
use provenance_log::pairs::Kvp;
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::provider::{PassDetail, PassDetailled};
use provenance_log::transcripts::KEY_PUBLICATION_LOCK;
use provenance_log::types::{SeqNo, Version};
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

/// mints one `ML-DSA` signature key
///
/// The keys carry no one-time leaves, so their proofs ride no one-time
/// record, and every fixture entry that a site signs is deterministic
/// given that site's keys: the ops, the links, and the sequence numbers
/// of the suites are fixed content.
#[must_use]
pub fn ml_dsa_key() -> Multikey {
    multi_key::Builder::new_from_random_bytes(Codec::MlDsa65Priv, &mut rand_010::rng())
        .expect("the ML-DSA key builder stages")
        .try_build()
        .expect("the ML-DSA key mints")
}

/// mints one `ML-DSA` signature key over one seed byte
///
/// The seeded form mints one fixed key, for the tests that assert byte
/// values of their own fixtures.
#[must_use]
pub fn ml_dsa_key_of(seed: u8) -> Multikey {
    multi_key::Builder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[seed; 32])
        .try_build()
        .expect("the ML-DSA key mints")
}

/// the canonical public-key bytes one secret key derives
///
/// The bytes ride the wire form of the build: the sealed VBARE message
/// under the `vbare` feature, and the multiformats frame otherwise, so
/// every published-key value, key handle, and provider ring key speaks
/// the same form.
#[must_use]
pub fn public_bytes(secret: &Multikey) -> Vec<u8> {
    public_bytes_in(secret, provenance_log::wire::DEFAULT_WIRE_FORM)
}

/// the canonical public-key bytes one secret key derives, in the form
///
/// The byte form routes the fixtures over a log of one form: a vbare
/// site publishes, handles, and ring-files every key in the sealed byte
/// form, a multiformats site in the multiformats frame, so a run's
/// provider shares the byte form of one log.
#[must_use]
pub fn public_bytes_in(secret: &Multikey, form: provenance_log::wire::WireForm) -> Vec<u8> {
    let public = ViewBuilder::new(secret)
        .conv()
        .build()
        .expect("the public key view dispatches")
        .to_public_key()
        .expect("the public key derives");
    form.key_bytes(&public)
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

/// the standing-shaped entry-authorization lock over one fixed key
///
/// The verifier absorbs the entry fields, squeezes one challenge, and
/// checks the proof against the fixed public key bytes, so the lock never
/// resolves a key from the state and serves both the entry authorization
/// and the root binding of the fixtures. The prover repeats the two
/// absorptions and the squeeze, and signs with the key the relative name
/// `signer` names.
///
/// # Panics
///
/// Panics when the container table rejects at its compile-time shape
/// check.
#[must_use]
pub fn site_lock(public: &[u8]) -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            bytes_value(public),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(5),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    )
}

/// the site of one fixture: the published set over the replayed state
///
/// The site minted one primary key and one recovery key, published both
/// through the genesis entry, and bound the standing root lock at `/`.
/// The genesis entry's VLAD carries the same lock as its message, so the
/// replay runs the genesis entry through the genesis context and every
/// later entry through the root binding. The site signer signs every
/// later entry, and the root lock's verifier checks it against the fixed
/// public key the lock carries.
pub struct Site {
    /// the genesis VLAD the site minted, the log's own identifier
    pub vlad: Vlad,
    /// the assembled log
    pub log: Log,
    /// the state the genesis entry's ops leave
    pub committed: Kvp,
    /// the root binding the site binds, the lock at `/`
    pub root_binding: LockBinding,
    /// the site signer over the primary key
    pub signer: Signer,
    /// the recovery secret of the site, for the suites that use it
    pub recovery: Multikey,
    /// the canonical public-key bytes of the recovery key
    pub recovery_public: Vec<u8>,
    /// the standing root lock
    pub root_lock: Multiproof,
}

impl Site {
    /// runs the fixture ceremony and replays its genesis entry
    ///
    /// # Panics
    ///
    /// Panics when a well formed fixture step rejects: the suite treats
    /// the site construction as sound.
    #[must_use]
    pub fn new() -> Self {
        Self::build(provenance_log::wire::DEFAULT_WIRE_FORM)
    }

    /// runs the fixture ceremony in the given wire form, and replays its
    /// genesis entry
    ///
    /// Every byte string the site mints rides the given form: the
    /// published keys, the VLAD commit, the signer handles, the log, and
    /// the provider of every build pass. A vbare site's verify paths then
    /// route the same form, so the site replays in every build that
    /// carries the form.
    ///
    /// # Panics
    ///
    /// Panics when a well formed fixture step rejects: the suite treats
    /// the site construction as sound.
    #[must_use]
    pub fn with_wire_form(form: provenance_log::wire::WireForm) -> Self {
        Self::build(form)
    }

    /// the shared body of the two constructors
    fn build(form: provenance_log::wire::WireForm) -> Self {
        let primary = ml_dsa_key();
        let recovery = ml_dsa_key();
        let primary_public = public_bytes_in(&primary, form);
        let recovery_public = public_bytes_in(&recovery, form);
        let root_lock = site_lock(&primary_public);
        let vlad = VladBuilder::default()
            .with_signing_key(&primary)
            .with_message(
                &form
                    .vlad_message(&root_lock)
                    .expect("the root lock of the fixture wires"),
            )
            .try_build()
            .expect("the site VLAD builds");

        // the genesis entry: the two key publications, the root binding,
        // and the possession proofs of both published keys
        let ops = vec![
            data_op(PRIMARY_PATH, &primary_public),
            data_op(RECOVERY_PATH, &recovery_public),
        ];
        let bindings = LockBinding::canonical(vec![
            LockBinding::new(Key::default(), root_lock.clone()).expect("the root binds"),
        ])
        .expect("the single binding canonicalizes");
        let mut proposed = Kvp::new();
        for op in &ops {
            proposed
                .apply_op(op)
                .expect("the fixture genesis state applies");
        }

        let mut signer = Signer::with_wire_form(vec![primary, recovery.clone()], form);
        let provider = signer.provider(Purpose::EventAuthorization);
        let input = BuildInputs {
            bindings: bindings.clone(),
            governing: Vec::new(),
            op_signers: vec![Some(primary_public.clone()), Some(recovery_public.clone())],
            change_signers: BTreeMap::new(),
            authorization_lock: root_lock.clone(),
            // the genesis run signs through the `signer` reference of the
            // prover transcript: the handle of the site's primary key
            authorization_signer: primary_public,
            genesis: true,
        };
        let genesis_entry = provenance_log::entry::Builder::new()
            .with_wire_form(form)
            .with_vlad(&vlad)
            .with_seqno(&SeqNo::FIRST)
            .with_ops(&ops)
            .try_build(&Kvp::new(), &proposed, &provider, &input)
            .expect("the fixture genesis entry builds");
        drop(provider);
        signer.absorb();

        let committed = proposed.clone();
        let mut log = provenance_log::log::Builder::new()
            .with_wire_form(form)
            .with_vlad(&vlad)
            .append_entry(&genesis_entry)
            .try_build()
            .expect("the site log builds");
        // the opening ledger: the walk records the one-time leaves the
        // published proofs spent, so the log the site returns seeds the
        // next entry's runs from a record that already marks them, like
        // the ceremony's own log seeds
        let mut consumed = provenance_log::pairs::OneTimePairs::new();
        for item in log.verify() {
            consumed.merge(&item.expect("the site log replays").consumed);
        }
        log.consumed_one_time = consumed.export();
        Self {
            vlad,
            log,
            committed,
            root_binding: bindings
                .into_iter()
                .next()
                .expect("the binding list holds the root"),
            signer,
            recovery,
            recovery_public,
            root_lock,
        }
    }
}

impl Default for Site {
    fn default() -> Self {
        Self::new()
    }
}

/// one stateful build signer
///
/// The signer holds the ring of secret states the build signs with. The
/// build provider files every successor state by its public byte form,
/// and the absorb step folds the successors back into the ring, so the
/// next build signs with the fresh leaf states and the site never
/// replays a consumed leaf. The first ring member signs the entry proof,
/// and any member signs a possession proof by its handle.
///
/// The derived clone shares the successor sink, so one absorbed leaf is
/// visible through every clone of the signer.
#[derive(Clone)]
pub struct Signer {
    keys: Vec<Multikey>,
    /// the wire form the provider, the handles, and the ring naming ride
    form: provenance_log::wire::WireForm,
    sink: Arc<Mutex<BTreeMap<Vec<u8>, Multikey>>>,
}

impl Signer {
    /// a signer over one event-signer secret state
    #[must_use]
    pub fn new(key: Multikey) -> Self {
        Self::with_keys(Vec::from([key]))
    }

    /// a signer over the given ring of secret states
    ///
    /// The signer mints its handles and providers in the build's default
    /// wire form, like the default site. A run over a log of another
    /// form constructs through [`Signer::with_wire_form`].
    #[must_use]
    pub fn with_keys(keys: Vec<Multikey>) -> Self {
        Self::with_wire_form(keys, provenance_log::wire::DEFAULT_WIRE_FORM)
    }

    /// a signer over the given ring of secret states and wire form
    ///
    /// The signer's build provider files every key under the handle
    /// bytes of the given form, and every handle and published byte form
    /// the fixtures mint through it speak the given form: the one byte
    /// form of one log.
    #[must_use]
    pub fn with_wire_form(keys: Vec<Multikey>, form: provenance_log::wire::WireForm) -> Self {
        let sink = Arc::new(Mutex::new(BTreeMap::new()));
        Self { keys, form, sink }
    }

    /// the build provider over the signer's current ring
    ///
    /// The provider's purpose is the entry-authorization purpose, and the
    /// signature codecs of the post-quantum allowlist serve both protocol
    /// purposes, so one provider signs the entry proof and every
    /// possession proof of the build. The provider mints in the wire
    /// form of the signer, so the bytes of one run speak the one form of
    /// one log.
    #[must_use]
    pub fn provider(&self, purpose: Purpose) -> provenance_log::provider::PlogProvider {
        let sink = Arc::clone(&self.sink);
        let form = self.form;
        provenance_log::provider::PlogProvider::with_wire_form(purpose, form, self.keys.clone())
            .persist_with(move |advanced: &Multikey| {
                if let Ok(mut sink) = sink.lock() {
                    sink.insert(public_bytes_in(advanced, form), advanced.clone());
                }
            })
    }

    /// the wire form the signer mints its bytes in
    ///
    /// The handles, the published key bytes, and the build provider of
    /// the signer speak this form: the wire form of the log the signer
    /// builds over. The entry builders of the suites route this form, so
    /// one staged entry stages in the byte form of its signer.
    #[must_use]
    pub fn form(&self) -> provenance_log::wire::WireForm {
        self.form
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
            for (position, public) in keys
                .iter()
                .map(|key| public_bytes_in(key, self.form))
                .enumerate()
            {
                if let Some(next) = sink.get(&public) {
                    self.keys[position] = next.clone();
                }
            }
        }
        if let Ok(mut sink) = self.sink.lock() {
            sink.clear();
        }
    }

    /// carries one key in the ring after the standing members
    ///
    /// An appended key serves one possession proof whose handle names
    /// its public form: the test admits the published key before the
    /// build that publishes it.
    pub fn add_key(&mut self, key: Multikey) {
        self.keys.push(key);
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
    ///
    /// The bytes ride the wire form of the signer.
    #[must_use]
    pub fn public_of(&self, index: usize) -> Vec<u8> {
        public_bytes_in(&self.keys[index], self.form)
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

/// the build inputs of one appended entry over the root binding
///
/// The signer handle binds the relative name `signer` of the standing
/// prover transcript, and the bindings and the governing list name the
/// full binding sets the build and the replay read. The authorization
/// lock is the lock of the governing root binding, because the
/// authorization run of the entry reads the governing list.
#[must_use]
pub fn standing_inputs(
    signer: &Signer,
    bindings: Vec<LockBinding>,
    governing: Vec<LockBinding>,
) -> BuildInputs {
    let authorization_lock = governing
        .iter()
        .find(|binding| *binding.path() == Key::default())
        .map_or_else(
            || (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
            |binding| binding.lock().clone(),
        );
    BuildInputs {
        authorization_lock,
        authorization_signer: signer.public(),
        bindings,
        governing,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        genesis: false,
    }
}

/// the build inputs of a proposal over a custom lock
#[must_use]
pub fn inputs_over(
    authorization_lock: Multiproof,
    authorization_signer: Vec<u8>,
    bindings: Vec<LockBinding>,
    governing: Vec<LockBinding>,
) -> BuildInputs {
    BuildInputs {
        authorization_lock,
        authorization_signer,
        bindings,
        governing,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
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
        .with_wire_form(signer.form())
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

/// commits one appended entry over the standing root lock, and returns
/// the entry
#[must_use]
pub fn append_site_entry(
    site: &mut Site,
    ops: &[Op],
    bindings: Vec<LockBinding>,
    op_signers: Vec<Option<Vec<u8>>>,
) -> Entry {
    let governing = vec![site.root_binding.clone()];
    let inputs = BuildInputs {
        authorization_lock: site.root_lock.clone(),
        authorization_signer: site.signer.public(),
        bindings,
        governing,
        op_signers,
        change_signers: BTreeMap::new(),
        genesis: false,
    };
    append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        ops,
        &inputs,
        &mut site.signer,
    )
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

/// the op that writes one value at one path
#[must_use]
pub fn value_op(path: &str, value: Value) -> Op {
    Op::Update(
        path.try_into()
            .unwrap_or_else(|why| panic!("the test path {path} parses as a key path: {why}")),
        value,
    )
}

/// the op that writes one byte-string value at one path
#[must_use]
pub fn data_op(path: &str, bytes: &[u8]) -> Op {
    value_op(path, Value::Data(bytes.to_vec()))
}

/// the op that deletes one path
#[must_use]
pub fn delete_op(path: &str) -> Op {
    Op::Delete(
        path.try_into()
            .unwrap_or_else(|why| panic!("the test path {path} parses as a key path: {why}")),
    )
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
    let binding = LockBinding::new(
        Key::default(),
        (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
    )
    .expect("the root binds");
    let inputs = BuildInputs {
        authorization_lock: (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: Vec::from(b"null handle"),
        bindings: vec![binding],
        governing: Vec::new(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        genesis: false,
    };
    provenance_log::entry::Builder::new()
        .with_vlad(&Vlad::default())
        .with_seqno(&SeqNo::FIRST)
        .with_ops(ops)
        .try_build(&committed, &proposed, &provider, &inputs)
        .unwrap_or_else(|why| panic!("the store-only entry builds: {why}"))
}

/// one entry over the given raw ops, with the proposed state empty
///
/// The replay harness over ops that the store rules reject at the
/// staging time: the entry builder holds the ops against an empty
/// proposed state, so the failed prefix of one entry rides the batch
/// undo tests without a staging panic.
///
/// # Panics
///
/// Panics when the raw body rejects at its build.
#[must_use]
pub fn raw_entry(ops: &[Op]) -> Entry {
    let committed = Kvp::new();
    let provider = NullProvider;
    let binding = LockBinding::new(
        Key::default(),
        (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
    )
    .expect("the root binds");
    let inputs = BuildInputs {
        authorization_lock: (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: Vec::from(b"null handle"),
        bindings: vec![binding],
        governing: Vec::new(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        genesis: false,
    };
    provenance_log::entry::Builder::new()
        .with_vlad(&Vlad::default())
        .with_seqno(&SeqNo::FIRST)
        .with_ops(ops)
        .try_build(&committed, &committed, &provider, &inputs)
        .unwrap_or_else(|why| panic!("the raw entry builds: {why}"))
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

/// the version constant the suites patch against
#[must_use]
pub fn current_version() -> u64 {
    Version::CURRENT.as_u64()
}

/// re-export the key-publication lock of the standing tables
#[must_use]
pub fn key_publication_lock() -> &'static Multiproof {
    &KEY_PUBLICATION_LOCK
}

/// the store rejection type the suites match on
pub type StoreError = PlogError;
