// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures of the integration suites
//!
//! The fixtures build the whole flow of one log on the public API. The
//! site mints the standing set, publishes its keys through the genesis
//! entry, and binds the standing entry-authorization lock at the root of
//! the binding list beside the standing key-publication lock at `/keys`,
//! so its VLAD carries the genesis lock as its message and the whole log
//! replays: every appended entry rides the root binding at `/`, and its
//! key publications ride the binding at `/keys`. The ML-DSA keys carry
//! no one-time leaves, so the fixtures keep
//! every signature byte-deterministic over the fixed seeds.

#![allow(clippy::missing_docs_in_private_items, dead_code)]

/// the pinned test provider of the custom-provider suites
pub mod fixture_provider;

use multi_cid::Cid;
use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_key::{Multikey, ViewBuilder};
use multi_proof::provider::CryptoProvider;
use multi_proof::{Builder as ContainerBuilder, PublicValue};
use multi_sig::Multisig;
use multi_trait::Null as _;
use multi_transcript::ValueIndex;
use multi_vlad::{Builder as VladBuilder, Vlad};
use provenance_log::engine::LockInstruction;
use provenance_log::entry::BuildInputs;
use provenance_log::error::Error as PlogError;
use provenance_log::lock::LockBinding;
use provenance_log::op::Op;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::provider::{PassDetail, PassDetailled, PlogProvider, ProviderError};
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::types::{SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{Entry, Key, Log};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

/// the standing published path of the primary key
pub const PRIMARY_PATH: &str = "/keys/primary";

/// the standing published path of the recovery key
pub const RECOVERY_PATH: &str = "/keys/recovery";

/// the standing name of the entry authorization proof
pub const ENTRY_PROOF_NAME: &str = "entry";

/// mints one depth-one merkle-Lamport key of the ceremony suite
///
/// The `pqc` build refuses the 256-bit Lamport rows at the key builder,
/// so the fixture mints the one-time BLAKE3-512 row over that profile.
#[must_use]
pub fn stateful_key() -> Multikey {
    #[cfg(not(feature = "pqc"))]
    let codec = Codec::LamportMerkleBlake3256Priv;
    #[cfg(feature = "pqc")]
    let codec = Codec::LamportMerkleBlake3512Priv;
    multi_key::Builder::new_from_random_bytes_with_depth(codec, 1, &mut rand_010::rng())
        .expect("the stateful key builder stages")
        .try_build()
        .expect("the stateful key mints")
}

/// mints one depth-one merkle key of the build's genesis suite
///
/// The genesis model holds the VLAD slot key to the merkle-Lamport row
/// the build's ceremony mints: the BLAKE3-512 row in the standard
/// build, the SHA2-512 row under `fips`, and the row serves every
/// profile, because the slot gate of the genesis branch runs in every
/// build.
#[must_use]
pub fn merkle_lamport_vlad_key() -> Multikey {
    #[cfg(not(feature = "fips"))]
    let codec = Codec::LamportMerkleBlake3512Priv;
    #[cfg(feature = "fips")]
    let codec = Codec::LamportMerkleSha2512Priv;
    multi_key::Builder::new_from_random_bytes_with_depth(codec, 1, &mut rand_010::rng())
        .expect("the site vlad key builder stages")
        .try_build()
        .expect("the site vlad key mints")
}

/// the fixed seed of the store-only fixture vlad key
///
/// The readable vector of the JSON form pins exact bytes, whose
/// signature depends on the key that made it: the fixture mints the
/// key from the fixed-seed standard rng, as the recorded vectors of
/// the KAT do, so the pins of the store-only suites hold in every
/// run.
const FIXTURE_VLAD_KEY_SEED: u64 = 0x70_6c_6f_67;

/// mints one real vlad over the canonical container message of the
/// standing lock
///
/// The strict decode of the family keeps no null sentinel: the fixture
/// vlad signs one leaf of the canonical container message, whose
/// combined commit the structure rules keep. The key mints from the
/// fixed-seed rng, so every call mints the same key, and the mint
/// consumes one leaf of a fresh stateful copy, whose advanced state
/// drops.
#[must_use]
pub fn fixture_vlad() -> Vlad {
    use rand_010::SeedableRng as _;
    #[cfg(not(feature = "fips"))]
    let codec = Codec::LamportMerkleBlake3512Priv;
    #[cfg(feature = "fips")]
    let codec = Codec::LamportMerkleSha2512Priv;
    let mut rng = rand_010::rngs::StdRng::seed_from_u64(FIXTURE_VLAD_KEY_SEED);
    let key = multi_key::Builder::new_from_random_bytes_with_depth(codec, 1, &mut rng)
        .expect("the fixture vlad key builder stages")
        .try_build()
        .expect("the fixture vlad key mints");
    let (minted, _successor) = VladBuilder::default()
        .with_signing_key(&key)
        .with_message(&provenance_log::wire::vlad_message_bytes(
            &(*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        ))
        .try_build_advance()
        .expect("the fixture vlad signs");
    minted.vlad
}

/// the CID of the VLAD the entry rule pins, computed from one VLAD
///
/// The genesis entry carries the full VLAD, and every entry above it
/// carries this CID: `CIDv1` over the vlad sigil, whose digest rides the
/// commit-digest codec of the build, BLAKE3 in the standard build and
/// SHA2-512 under `fips`.
///
/// # Panics
///
/// Panics when the rule CID of a well formed fixture VLAD rejects: the
/// suite treats the fixture vlad as sound.
#[must_use]
pub fn rule_vlad_cid(vlad: &Vlad) -> Cid {
    #[cfg(feature = "fips")]
    let codec = Codec::Sha2512;
    #[cfg(not(feature = "fips"))]
    let codec = Codec::Blake3;
    vlad.cid(codec).expect("the rule VLAD CID mints")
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
/// The bytes ride the multiformats `Multikey` frame, so every
/// published-key value, key handle, and provider ring key speaks the
/// same byte form.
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

/// asserts one multi-key result the `pqc` profile gate refuses
///
/// The profile refuses the codec ahead of every log op, so the profile
/// probes assert the gate error whose variant names the codec: the
/// publication the key would seek never forms.
///
/// # Panics
///
/// Panics when the result is `Ok`, or when the error names another
/// codec.
#[cfg(feature = "pqc")]
pub fn assert_gate_refuses<T>(result: Result<T, multi_key::Error>, wanted: Codec, label: &str) {
    let Err(error) = result else {
        panic!("{label}: the profile gate refuses {wanted:?}");
    };
    let multi_key::Error::Attributes(multi_key::error::AttributesError::UnsupportedCodec(codec)) =
        &error
    else {
        panic!("{label}: the profile gate names {wanted:?}: {error:?}");
    };
    assert_eq!(*codec, wanted, "the profile gate names the refused codec");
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

/// the prover twin of the canonical genesis lock of one fixture
///
/// The twin the fixture genesis builds run: the same public values and
/// the same verifier transcript as the published verifier-only
/// [`provenance_log::transcripts::genesis_lock`], with the relative name
/// `signer` last in the value table and the `sign` program the build
/// signs with, so the verifier value indices of the published container
/// carry over and the build yields the one-time proof the published
/// container checks. The crate keeps its own twin private to the
/// ceremony, so the fixtures carry this hand-built form.
///
/// # Panics
///
/// Panics when the container table rejects at its compile-time shape
/// check.
#[must_use]
pub fn genesis_prover_twin(ephemeral_public: &[u8]) -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            bytes_value(ephemeral_public),
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("signer"),
        ],
        vec![
            push(2),
            push(3),
            push(4),
            LockInstruction::Absorb,
            push(5),
            LockInstruction::Squeeze,
            push(1),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(3),
            push(4),
            LockInstruction::Absorb,
            push(5),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    )
}

/// flips one byte of the `sign-message` label of one container
///
/// The flip is a wire-valid mutation: the container decodes, carries
/// its slot value, and differs from the canonical build of the same
/// slot, so it separates the canonicality gate from the decode failure
/// in the suites whose tamper form rides it.
///
/// # Panics
///
/// Panics when the label is absent, the flip breaks the decode, or
/// the mutated form fails its parse: the callers pin the container to
/// forms that carry the label.
#[must_use]
pub fn flip_sign_message_byte(container: &Multiproof) -> Multiproof {
    let mut wire_form = container.encode();
    let label = b"sign-message";
    let at = wire_form
        .windows(label.len())
        .position(|span| span == label)
        .map_or_else(
            || panic!("the container carries the sign-message label"),
            |at| at + label.len() - 1,
        );
    wire_form[at] ^= 0x01;
    Multiproof::try_from(wire_form.as_slice()).expect("the mutated container decodes")
}

/// the site of one fixture: the published set over the replayed state
///
/// The site minted one primary key and one recovery key, published both
/// through the genesis entry, and bound the standing
/// entry-authorization lock at `/` beside the key-publication lock at
/// `/keys`. The genesis entry's VLAD carries the canonical genesis lock
/// as its message, whose slot holds the ephemeral identity key the
/// site drops after the commit and the genesis proof: the replay runs
/// the genesis entry through the genesis context and every later entry
/// through the standing root binding. The site signer signs every
/// later entry, and the standing lock's verifier checks it against the
/// published key set.
/// splits the leaf-one state of one recovery key into its share set
///
/// The split runs over the state the genesis possession proof left, so
/// every share's next signature is the leaf the split carried.
#[must_use]
pub fn split_shares(advanced: &Multikey, threshold: usize, count: usize) -> Vec<Multikey> {
    ViewBuilder::new(advanced)
        .threshold()
        .build()
        .expect("the threshold view dispatches")
        .split(threshold, count)
        .expect("the recovery split splits")
}

/// the raw share-signature blob of one signed share
///
/// The `Multisig` container wraps the scheme blob in the `SigData`
/// attribute, and the holder's ledger reads the blob wire alone.
#[must_use]
pub fn share_material(signed: &Multisig) -> Vec<u8> {
    multi_sig::ViewBuilder::new(signed)
        .data()
        .build()
        .expect("the share view dispatches")
        .sig_bytes()
        .expect("the share material reads")
}

/// signs the guardian shares of one threshold over one challenge and
/// combines the set into the leaf-one recovery signature
///
/// Every holder signs its share and records the leaf the share spends
/// once, so the reused-share rule sees the ledger the run carries.
///
/// # Panics
///
/// Panics when a formed share set signs or combines with a rejection:
/// the suite treats the share set as sound.
#[must_use]
pub fn guardian_combined_shares(
    shares: &[Multikey],
    threshold: usize,
    recovery_public: &[u8],
    challenge: &[u8],
) -> Multisig {
    let mut share_sigs = Vec::new();
    for share in shares.iter().take(threshold) {
        let (signed, _successor) = provenance_log::recovery_share_sign(share, challenge)
            .expect("the guardian share signs");
        let mut guard = provenance_log::provider::SignStateGuard::new();
        provenance_log::record_recovery_share(
            &mut guard,
            recovery_public,
            &share_material(&signed),
        )
        .expect("the guardian records its leaf");
        share_sigs.push(signed);
    }
    provenance_log::combine_recovery_shares(&share_sigs, threshold)
        .expect("the guardian shares combine")
}

/// the recording provider delegates every call to the provider it
/// wraps, and files the challenge of every `sign` call it serves by the
/// handle the call names. A recovery build runs its possession proofs
/// over the provider's own possession path, so the map carries one
/// challenge after the build: the challenge the authorization run
/// squeezed, keyed by the handle the prover transcript named.
pub struct ChallengeRecorder {
    pub inner: PlogProvider,
    pub challenges: Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>>,
}

impl ChallengeRecorder {
    /// a recorder over one wrapped provider and one fresh challenge map
    #[must_use]
    pub fn new(inner: PlogProvider) -> Self {
        Self {
            inner,
            challenges: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

impl CryptoProvider for ChallengeRecorder {
    type Check = provenance_log::provider::Check;
    type Error = ProviderError;

    fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.inner.hash(data, codec)
    }

    fn sign(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        if let Ok(mut map) = self.challenges.lock() {
            map.insert(key_handle.to_vec(), challenge.to_vec());
        }
        self.inner.sign(context, challenge, key_handle)
    }

    fn encapsulate(&self, plaintext: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.inner.encapsulate(plaintext, public_key)
    }

    fn check_decapsulate(
        &self,
        sealed: &[u8],
        expected: &[u8],
        key_handle: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner.check_decapsulate(sealed, expected, key_handle)
    }

    fn check_combined_signature(
        &self,
        signature: &[u8],
        expected_msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner
            .check_combined_signature(signature, expected_msg, public_key)
    }

    fn check_detached_signature(
        &self,
        context: &[u8],
        signature: &[u8],
        msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner
            .check_detached_signature(context, signature, msg, public_key)
    }

    fn check_preimage(&self, preimage: &[u8], digest: &[u8]) -> Result<Self::Check, Self::Error> {
        self.inner.check_preimage(preimage, digest)
    }

    fn check_mpcith(&self, inputs: &multi_proof::MpcithInputs) -> Result<Self::Check, Self::Error> {
        self.inner.check_mpcith(inputs)
    }

    fn prove_possession(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        self.inner.prove_possession(context, challenge, key_handle)
    }

    fn check_possession(
        &self,
        context: &[u8],
        proof: &[u8],
        message: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner
            .check_possession(context, proof, message, public_key)
    }
}

pub struct Site {
    /// the genesis VLAD the site minted, the log's own identifier
    pub vlad: Vlad,
    /// the assembled log
    pub log: Log,
    /// the state the genesis entry's ops leave
    pub committed: Kvp,
    /// the root binding the site binds, the lock at `/`
    pub root_binding: LockBinding,
    /// the standing key-publication binding the site binds at `/keys`
    pub keys_binding: LockBinding,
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
        Self::with_standing_keys(ml_dsa_key(), ml_dsa_key())
    }

    /// runs the fixture ceremony over the given standing keys
    ///
    /// The primary and the recovery key may ride different algorithms:
    /// a stateless primary beside a stateful merkle-Lamport recovery is
    /// the mixed-algorithm site the standing lock probes key by key.
    ///
    /// # Panics
    ///
    /// Panics when a well formed fixture step rejects: the suite treats
    /// the site construction as sound.
    #[must_use]
    pub fn with_standing_keys(primary: Multikey, recovery: Multikey) -> Self {
        // the ephemeral identity key of the genesis model: leaf zero signs
        // the combined commit of the VLAD, leaf one signs the genesis
        // proof, and the secret drops after the two signatures
        let ephemeral = merkle_lamport_vlad_key();
        let primary_public = public_bytes(&primary);
        let recovery_public = public_bytes(&recovery);
        let ephemeral_public = public_bytes(&ephemeral);
        // the standing root: the standing entry-authorization lock rides
        // the root binding, and the genesis entry binds it like the
        // ceremony's own binding set
        let root_lock = (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone();
        // the genesis container: the canonical verifier-only genesis lock
        // over the ephemeral's public form, whose bytes the VLAD commit
        // carries in every profile, because the builder advances the
        // stateful key
        let genesis_container = provenance_log::transcripts::genesis_lock(&ephemeral_public)
            .expect("the fixture genesis lock builds");
        let (minted, leaf_one) = VladBuilder::default()
            .with_signing_key(&ephemeral)
            .with_message(&provenance_log::wire::vlad_message_bytes(
                &genesis_container,
            ))
            .try_build_advance()
            .expect("the site VLAD builds");
        let vlad = minted.vlad;

        // the genesis entry: the two key publications, the root binding,
        // the standing key-publication binding at /keys, and the run
        // proofs of both published keys through the /keys lock
        let ops = vec![
            data_op(PRIMARY_PATH, &primary_public),
            data_op(RECOVERY_PATH, &recovery_public),
        ];
        let bindings = LockBinding::canonical(vec![
            LockBinding::new(Key::default(), root_lock.clone()).expect("the root binds"),
            LockBinding::new(
                Key::try_from("/keys/").expect("the keys path parses"),
                (*KEY_PUBLICATION_LOCK).clone(),
            )
            .expect("the keys binding binds"),
        ])
        .expect("the binding pair canonicalizes");
        let mut proposed = Kvp::new();
        for op in &ops {
            proposed
                .apply_op(op)
                .expect("the fixture genesis state applies");
        }

        let mut signer = Signer::with_keys(vec![primary, recovery.clone(), leaf_one]);
        let provider = signer.provider(Purpose::EventAuthorization);
        let input = BuildInputs {
            vlad_commit: Some(Vec::from(&minted.commit)),
            bindings: bindings.clone(),
            governing: Vec::new(),
            op_signers: vec![Some(primary_public), Some(recovery_public.clone())],
            change_signers: BTreeMap::new(),
            // the genesis run signs through the `signer` reference of the
            // prover twin: the handle of the ephemeral key, whose leaf one
            // the build signs
            authorization_lock: genesis_prover_twin(&ephemeral_public),
            authorization_signer: ephemeral_public,
            entry_proof: None,
            genesis: true,
        };
        let genesis_entry = provenance_log::entry::Builder::new()
            .with_vlad(&vlad)
            .with_seqno(&SeqNo::FIRST)
            .with_ops(&ops)
            .try_build(&Kvp::new(), &proposed, &provider, &input)
            .expect("the fixture genesis entry builds");
        drop(provider);
        signer.absorb();

        let committed = proposed.clone();
        let mut log = provenance_log::log::Builder::new()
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
        log.consumed_one_time = consumed.export().expect("the consumed record exports");
        Self {
            vlad,
            log,
            committed,
            root_binding: bindings
                .first()
                .cloned()
                .expect("the binding list holds the root"),
            keys_binding: bindings
                .last()
                .cloned()
                .expect("the binding list holds /keys"),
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
    /// The signer's build provider files every key under the handle
    /// bytes of its derived public key.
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
    /// possession proof of the build.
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

/// the standing binding list of one site: the root binding, and the
/// standing key-publication binding at `/keys`
///
/// The binding list the appended entries of a site carry and run over:
/// a key publication rides the `/keys` binding, whose run proves the
/// possession of the published key.
#[must_use]
pub fn standing_bindings(site: &Site) -> Vec<LockBinding> {
    Vec::from([site.root_binding.clone(), site.keys_binding.clone()])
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
        vlad_commit: None,
        authorization_lock,
        authorization_signer: signer.public(),
        bindings,
        governing,
        op_signers: Vec::new(),
        // the standing governing list carries the key-publication binding
        // at position one, whose runs prove the possession of the key the
        // seat holds, so the changer's handle rides the position
        change_signers: BTreeMap::from([(1usize, signer.public())]),
        entry_proof: None,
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
        vlad_commit: None,
        authorization_lock,
        authorization_signer,
        bindings,
        governing,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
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
/// link of a lipmaa position, or the null CID elsewhere
#[must_use]
pub fn links_of(log: &Log, seqno: SeqNo) -> (Cid, Cid) {
    let prev = log.head.clone();
    let lipmaa = if seqno.is_lipmaa() {
        let target = seqno.lipmaa().as_u64();
        log.entries
            .values()
            .find(|entry| entry.seqno().as_u64() == target)
            .map_or_else(Cid::null, |entry| entry.address().clone())
    } else {
        Cid::null()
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
    prev: &Cid,
    lipmaa: &Cid,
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
    // the slot form keys to the sequence number: the genesis entry
    // carries the full VLAD, and every entry above it carries the CID
    // of the VLAD the rule pins
    let builder = if seqno == SeqNo::FIRST {
        provenance_log::entry::Builder::new().with_vlad(vlad)
    } else {
        let cid = rule_vlad_cid(vlad);
        provenance_log::entry::Builder::new().with_vlad_cid(&cid)
    };
    let built = builder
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

/// the entry whose authorization speaks for the key the committed
/// history published
///
/// The rekeyed committed state the caller passes carries the rotations
/// the history published, so the build's runs verify the authorization
/// against the keys the log replays there. The signer's first ring
/// member carries that key's secret state, whose public form the
/// authorization names, and the fresh primary key the rotation
/// publishes rides the ring for its possession proof.
///
/// # Panics
///
/// Panics when a well formed fixture step rejects: the suite treats
/// the build as sound.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn published_entry(
    site: &RecoverySite,
    rekeyed: &Kvp,
    seqno: provenance_log::types::SeqNo,
    prev: &Cid,
    lipmaa: &Cid,
    payload: &[u8],
    target: Multikey,
    signer: &mut Signer,
) -> provenance_log::Entry {
    let (mut ops, op_signers, _) = rotation_ops(&Rotation::PrimaryOnly { primary: target });
    ops.push(data_op("/fork/pair", payload));
    let bindings = site.standing_pair();
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.canonical_root.lock().clone(),
        authorization_signer: signer.public(),
        bindings: bindings.clone(),
        governing: bindings,
        op_signers,
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    build_entry(
        &site.vlad, rekeyed, seqno, prev, lipmaa, &ops, &inputs, signer,
    )
    .0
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
    // the governing list is the prior locks of the site: the standing
    // root binding, and the standing key-publication binding at /keys
    let governing = standing_bindings(site);
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: site.signer.public(),
        bindings,
        governing,
        op_signers,
        change_signers: BTreeMap::from([(1usize, site.signer.public())]),
        entry_proof: None,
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
/// multisig frame keeps every fixture entry byte-deterministic. A
/// test-local struct: the crate carries the same provider in the entry
/// unit tests, and the typed ingest of the build holds the fixed sign
/// output to the multisig form.
#[derive(Debug)]
pub struct NullProvider;

/// the fixed multisig proof the null provider signs
///
/// The typed ingest of the build holds the entry proof at the standing
/// entry-authorization lock to the `Multisig` form, so the fixed sign
/// output of the provider rides one canonical multisig frame, whose
/// fixed message and signature bytes keep the fixture entries
/// byte-deterministic.
#[must_use]
pub fn null_multisig_frame() -> Vec<u8> {
    let fixed = multi_sig::Builder::new(Codec::EddsaMsig)
        .with_message_bytes(b"null provider")
        .with_signature_bytes(&[0xaa, 0xbb])
        .try_build()
        .expect("the fixed multisig frame builds");
    Vec::from(&fixed)
}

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
        Ok(null_multisig_frame())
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

/// builds one store-only entry over the null provider and the vlad it
/// rides
///
/// The store-only suites exercise the pair store's bookkeeping alone,
/// so the entry carries the fixed multisig proof bytes of the null
/// provider at the standing entry-authorization lock, over the vlad
/// the caller hands in.
///
/// # Panics
///
/// Panics when the store-only body rejects at its build.
fn store_only_entry(ops: &[Op], vlad: &Vlad) -> Entry {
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
        vlad_commit: None,
        authorization_lock: (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: Vec::from(b"null handle"),
        bindings: vec![binding],
        governing: Vec::new(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    provenance_log::entry::Builder::new()
        .with_vlad(vlad)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(ops)
        .try_build(&committed, &proposed, &provider, &inputs)
        .unwrap_or_else(|why| panic!("the store-only entry builds: {why}"))
}

/// builds one store-only entry over the null provider, whose vlad is
/// the fixture signature
///
/// The suite entries whose wire the suites decode ride this vlad,
/// whose null form the strict decode of the family rejects. The count
/// pins, whose fillers the decode never reads, ride [`zero_entry`].
///
/// # Panics
///
/// Panics when the store-only body rejects at its build.
#[must_use]
pub fn kv_entry(ops: &[Op]) -> Entry {
    store_only_entry(ops, &fixture_vlad())
}

/// builds one store-only entry over the null provider, whose vlad is
/// the null form
///
/// The null vlad stays constructible at the build: the build rules
/// keep it, and the strict decode rejects it. The count pins of the
/// suites fill their maps with this entry, whose zero fields keep the
/// fixture inside the memory of the suite process.
///
/// # Panics
///
/// Panics when the store-only body rejects at its build.
#[must_use]
pub fn zero_entry(ops: &[Op]) -> Entry {
    store_only_entry(ops, &Vlad::default())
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
        vlad_commit: None,
        authorization_lock: (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: Vec::from(b"null handle"),
        bindings: vec![binding],
        governing: Vec::new(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    provenance_log::entry::Builder::new()
        .with_vlad(&fixture_vlad())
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

/// the folder binding lock over one key's public form
///
/// The verifier folds the entry body the run carries into the squeeze
/// label, and checks the run's own proof against the key the lock fixes.
/// The prover repeats the fold and signs with the handle the run
/// selects, so a run under a foreign handle fails the check.
#[must_use]
pub fn folder_lock(public: &[u8]) -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/ctx/entry/body"),
            bytes_value(b"sub-run"),
            bytes_value(b"sub-challenge"),
            bytes_value(public),
            reference("proof"),
            reference("signer"),
        ],
        vec![
            push(5),
            push(2),
            push(1),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(4),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(2),
            push(1),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    )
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

/// the threshold of the recovery tier the fixtures split and combine
/// over
pub const THRESHOLD: usize = 3;

/// builds one primary-authorized candidate at one open position
///
/// The candidate rides the standing canonical lock, whose primary
/// check the signer ring's first key speaks for, publishes the fresh
/// primary key the caller passes, and carries the data op whose payload
/// the caller passes, so two candidates over one payload pair stay
/// distinct entries while every signature consumes the same leaf state
/// the ring holds.
///
/// # Panics
///
/// Panics when a well formed fixture step rejects: the suite treats
/// the build as sound.
#[must_use]
pub fn primary_candidate(
    site: &RecoverySite,
    seqno: SeqNo,
    prev: &Cid,
    lipmaa: &Cid,
    payload: &[u8],
    fresh: Multikey,
    signer: &mut Signer,
) -> provenance_log::Entry {
    let (mut ops, op_signers, _) = rotation_ops(&Rotation::PrimaryOnly { primary: fresh });
    ops.push(data_op("/fork/pair", payload));
    let bindings = site.standing_pair();
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.canonical_root.lock().clone(),
        authorization_signer: site.primary_public.clone(),
        bindings: bindings.clone(),
        governing: bindings,
        op_signers,
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        prev,
        lipmaa,
        &ops,
        &inputs,
        signer,
    )
    .0
}

/// the new pairs one appended entry grew the log's record by, against
/// the record the log carried before the append
pub fn appended_leaves(before: &OneTimePairs, after: &OneTimePairs) -> Vec<(Vec<u8>, u64)> {
    let old: BTreeMap<&[u8], &BTreeSet<u64>> = before
        .iter()
        .map(|(key, positions)| (key.as_slice(), positions))
        .collect();
    let mut growth = Vec::new();
    for (key, positions) in after.iter() {
        for position in positions {
            if !old
                .get(key.as_slice())
                .is_some_and(|had| had.contains(position))
            {
                growth.push((key.clone(), *position));
            }
        }
    }
    growth
}

/// the pairs two appended lists hold alike
pub fn pairs_in_both(one: &[(Vec<u8>, u64)], other: &[(Vec<u8>, u64)]) -> Vec<(Vec<u8>, u64)> {
    one.iter()
        .filter(|pair| other.contains(pair))
        .cloned()
        .collect()
}

/// mints one depth-one VLAD identity key of the fixture suite
///
/// The identity key signs exactly twice: its leaf zero signs the
/// combined commit of the genesis VLAD, and its leaf one signs the
/// genesis proof. The secret drops after the two signatures.
#[must_use]
pub fn suite_vlad_key() -> Multikey {
    merkle_lamport_vlad_key()
}

/// the fixture site of the recovery flow
///
/// The site mints one depth-one primary and one depth-one recovery key
/// over the suite, builds its genesis entry whose VLAD carries the
/// canonical genesis lock over the fixed public form of the identity
/// key, and splits the leaf-one state the recovery possession proof
/// left into the share set the guardians hold. The site signer carries
/// the primary's leaf-one state and spends the identity key's leaf one
/// on the genesis proof, and the identity's secret drops after the two
/// signatures.
pub struct RecoverySite {
    /// the genesis VLAD the site minted, the log's own identifier
    pub vlad: Vlad,
    /// the assembled log: the genesis entry and its replay ledger
    pub log: Log,
    /// the state the genesis entry's ops leave
    pub committed: Kvp,
    /// the site signer over the primary and the ephemeral leaf states
    pub signer: Signer,
    /// the published bytes of the primary key
    pub primary_public: Vec<u8>,
    /// the published bytes of the recovery key
    pub recovery_public: Vec<u8>,
    /// the share set the recovery split left
    pub shares: Vec<Multikey>,
    /// the standing entry-authorization binding the site rides
    pub canonical_root: LockBinding,
    /// the standing key-publication binding at `/keys`
    pub keys_binding: LockBinding,
}

impl RecoverySite {
    /// runs the fixture ceremony and replays its genesis entry
    ///
    /// # Panics
    ///
    /// Panics when a well formed fixture step rejects: the suite treats
    /// the site construction as sound.
    #[must_use]
    pub fn new(threshold: usize, share_count: usize) -> Self {
        let primary = merkle_lamport_vlad_key();
        let recovery = merkle_lamport_vlad_key();
        let primary_public = public_bytes(&primary);
        let recovery_public = public_bytes(&recovery);
        // the genesis identity key: leaf zero signs the combined commit
        // of the VLAD, leaf one signs the genesis proof, and the secret
        // drops after the two signatures
        let identity = suite_vlad_key();
        // the verifier-only container: the bytes the VLAD commit carries,
        // exactly as the ceremony order fixes it; the build twin signs
        // the entry proof with the identity's leaf one
        let identity_public = public_bytes(&identity);
        let genesis_lock = provenance_log::transcripts::genesis_lock(&identity_public)
            .expect("the fixture genesis lock builds");
        let (minted, identity_leaf) = VladBuilder::default()
            .with_signing_key(&identity)
            .with_message(&provenance_log::wire::vlad_message_bytes(&genesis_lock))
            .try_build_advance()
            .expect("the fixture site VLAD builds");
        let vlad = minted.vlad;

        let ops = vec![
            data_op(PRIMARY_PATH, &primary_public),
            data_op(RECOVERY_PATH, &recovery_public),
        ];
        // the genesis entry binds the standing entry-authorization lock
        // at the root, exactly as the ceremony orders it, so the model
        // carries no root to adopt and every later entry rides the
        // canonical lock from the first append
        let canonical_root = LockBinding::new(Key::default(), (*ENTRY_AUTHORIZATION_LOCK).clone())
            .expect("the genesis root binds");
        let keys_binding = LockBinding::new(
            Key::try_from("/keys/").expect("the keys path parses"),
            (*KEY_PUBLICATION_LOCK).clone(),
        )
        .expect("the keys binding binds");
        let bindings = LockBinding::canonical(vec![canonical_root.clone(), keys_binding.clone()])
            .expect("the genesis binding pair canonicalizes");
        let mut proposed = Kvp::new();
        for op in &ops {
            proposed
                .apply_op(op)
                .expect("the site genesis state applies");
        }

        let mut signer = Signer::with_keys(vec![primary, recovery, identity_leaf]);
        let provider = signer.provider(Purpose::EventAuthorization);
        let input = BuildInputs {
            vlad_commit: Some(Vec::from(&minted.commit)),
            bindings,
            governing: Vec::new(),
            op_signers: vec![Some(primary_public.clone()), Some(recovery_public.clone())],
            change_signers: BTreeMap::new(),
            // the genesis run signs through the `signer` reference of the
            // prover twin: the handle of the identity key, whose leaf one
            // the build signs
            authorization_lock: genesis_prover_twin(&identity_public),
            authorization_signer: identity_public.clone(),
            entry_proof: None,
            genesis: true,
        };
        let genesis_entry = provenance_log::entry::Builder::new()
            .with_vlad(&vlad)
            .with_seqno(&provenance_log::types::SeqNo::FIRST)
            .with_ops(&ops)
            .try_build(&Kvp::new(), &proposed, &provider, &input)
            .expect("the site genesis entry builds");
        drop(provider);
        signer.absorb();

        // the site's log replays its genesis entry, whose walk seeds the
        // one-time ledger with the leaves the possession proofs spent
        let mut log = provenance_log::log::Builder::new()
            .with_vlad(&vlad)
            .append_entry(&genesis_entry)
            .try_build()
            .expect("the site log builds");
        let mut consumed = provenance_log::pairs::OneTimePairs::new();
        for item in log.verify() {
            consumed.merge(&item.expect("the site log replays").consumed);
        }
        log.consumed_one_time = consumed.export().expect("the consumed record exports");

        // the leaf-one state the recovery possession proof left: the
        // split hands the shares to the guardians and leaves the site
        // signer without the recovery state
        let recovery_advanced = signer.key_of(1).clone();
        let shares = split_shares(&recovery_advanced, threshold, share_count);
        signer = Signer::with_keys(vec![signer.key_of(0).clone()]);

        Self {
            vlad,
            log,
            committed: proposed,
            signer,
            primary_public,
            recovery_public,
            shares,
            canonical_root,
            keys_binding,
        }
    }

    /// the standing pair of bindings the entries stage and run over
    #[must_use]
    pub fn standing_pair(&self) -> Vec<LockBinding> {
        vec![self.canonical_root.clone(), self.keys_binding.clone()]
    }
}

/// signs the guardian shares of the threshold over one challenge and
/// combines the set into the leaf-one recovery signature
///
/// Every holder signs its share and records the leaf the share spends
/// once, so the reused-share rule sees the ledger the run carries.
///
/// # Panics
///
/// Panics when a formed share set signs or combines with a rejection:
/// the suite treats the share set as sound.
#[must_use]
pub fn guardian_combined_signature(site: &RecoverySite, challenge: &[u8]) -> Multisig {
    guardian_combined_shares(&site.shares, THRESHOLD, &site.recovery_public, challenge)
}

/// the standing keys one recovery-authorized entry rotates to
///
/// The rotation rule holds a recovery-authorized entry to a fresh value
/// for each of the two standing paths, and the partial forms of this
/// set ride one path alone: the fixtures use them to exercise the
/// rejections the rule reports for a standing set the entry does not
/// republish in full.
#[must_use]
pub enum Rotation {
    /// the entry publishes nothing
    None,
    /// the entry publishes both standing keys
    Both {
        /// the fresh primary key the entry rotates to
        primary: Multikey,
        /// the fresh recovery key the entry rotates to
        recovery: Multikey,
    },
    /// the entry publishes the recovery key alone, which the rule rejects
    RecoveryOnly {
        /// the fresh recovery key the entry publishes
        recovery: Multikey,
    },
    /// the entry publishes the primary key alone, which the rule rejects
    PrimaryOnly {
        /// the fresh primary key the entry publishes
        primary: Multikey,
    },
}

/// the ops and the fresh handles of one rotation set
///
/// The ops publish in path order over the fresh public handles, and the
/// handles list carries one handle per publishing op, so the two passes
/// pin the same possession proofs over the same fresh keys.
pub fn rotation_ops(
    rotations: &Rotation,
) -> (Vec<provenance_log::Op>, Vec<Option<Vec<u8>>>, Vec<Multikey>) {
    match rotations {
        Rotation::None => (Vec::new(), Vec::new(), Vec::new()),
        Rotation::Both { primary, recovery } => {
            let new_primary_public = public_bytes(primary);
            let new_recovery_public = public_bytes(recovery);
            (
                vec![
                    data_op(PRIMARY_PATH, &new_primary_public),
                    data_op(RECOVERY_PATH, &new_recovery_public),
                ],
                vec![Some(new_primary_public), Some(new_recovery_public)],
                vec![primary.clone(), recovery.clone()],
            )
        }
        Rotation::RecoveryOnly { recovery } => {
            let new_recovery_public = public_bytes(recovery);
            (
                vec![data_op(RECOVERY_PATH, &new_recovery_public)],
                vec![Some(new_recovery_public)],
                vec![recovery.clone()],
            )
        }
        Rotation::PrimaryOnly { primary } => {
            let new_primary_public = public_bytes(primary);
            (
                vec![data_op(PRIMARY_PATH, &new_primary_public)],
                vec![Some(new_primary_public)],
                vec![primary.clone()],
            )
        }
    }
}

/// builds one recovery-authorized entry over the site's share set
///
/// The build runs the two-pass flow the staged entry proof serves. The
/// first build runs the whole prover order over a throwaway
/// authorization signer, whose provider files the challenge the
/// authorization run squeezed; the guardians sign their shares over
/// that challenge and the combine joins them into the leaf-one
/// signature; the second build stages the combined bytes as the entry
/// proof directly, so the possession proofs of the two passes sign
/// byte-identical proofs over the same fresh key states.
///
/// The caller passes the standing keys the entry rotates to, by the
/// [`Rotation`] form: both keys, one key alone, or none for the entry
/// that rotates nothing.
///
/// # Panics
///
/// Panics when a well formed recovery flow rejects: the suite treats
/// the build as sound.
#[must_use]
pub fn recovery_authorized_entry(
    site: &RecoverySite,
    seqno: provenance_log::types::SeqNo,
    prev: &multi_cid::Cid,
    lipmaa: &multi_cid::Cid,
    rotations: &Rotation,
) -> Entry {
    // the ops and the fresh keys whose possession proofs the
    // key-publication runs prove
    let (ops, op_signers, fresh_keys) = rotation_ops(rotations);

    // the pass one build: the throwaway signer whose sign call the
    // capture files, and the fresh keys whose possession runs the
    // build proves
    let throwaway = merkle_lamport_vlad_key();
    let throwaway_public = public_bytes(&throwaway);
    let mut ring = vec![throwaway];
    ring.extend(fresh_keys.iter().cloned());
    let recorder = ChallengeRecorder::new(
        PlogProvider::new(Purpose::EventAuthorization, ring)
            .persist_with(|_successor: &Multikey| {}),
    );

    let bindings = site.standing_pair();
    let mut proposed = site.committed.clone();
    for op in &ops {
        proposed.apply_op(op).expect("the recovery op applies");
    }
    // both passes ride the entry above the genesis, so the slot carries
    // the CID of the site's VLAD under the rule
    let site_cid = rule_vlad_cid(&site.vlad);
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: bindings.clone(),
        op_signers: op_signers.clone(),
        change_signers: BTreeMap::new(),
        authorization_lock: site.canonical_root.lock().clone(),
        authorization_signer: throwaway_public.clone(),
        entry_proof: None,
        genesis: false,
    };
    let pass_one = provenance_log::entry::Builder::new()
        .with_vlad_cid(&site_cid)
        .with_prev(prev)
        .with_lipmaa(lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&site.committed, &proposed, &recorder, &inputs)
        .expect("the pass one build of the recovery entry builds");

    // the challenge the authorization run squeezed rides the capture
    // under the throwaway handle alone
    let challenge = {
        let map = recorder.challenges.lock().expect("the challenge map locks");
        assert_eq!(
            map.len(),
            1,
            "the pass one build serves one sign call: {map:?}"
        );
        map.get(&throwaway_public)
            .cloned()
            .expect("the throwaway handle keys the challenge")
    };

    // the guardians sign their shares over the challenge and the
    // combine joins the set into the leaf-one recovery signature
    let recovery_sig = guardian_combined_signature(site, &challenge);

    // the second build stages the combined bytes as the entry proof,
    // whose key-publication runs sign with the fresh keys of a fresh
    // provider ring
    let pass_two_provider = PlogProvider::new(Purpose::EventAuthorization, fresh_keys)
        .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: bindings,
        // the second pass pins the same possession handles the ops
        // publish, so both passes prove the same publications
        op_signers,
        change_signers: BTreeMap::new(),
        authorization_lock: site.canonical_root.lock().clone(),
        authorization_signer: throwaway_public,
        entry_proof: Some(Vec::from(&recovery_sig)),
        genesis: false,
    };
    let pass_two = provenance_log::entry::Builder::new()
        .with_vlad_cid(&site_cid)
        .with_prev(prev)
        .with_lipmaa(lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&site.committed, &proposed, &pass_two_provider, &inputs)
        .expect("the pass two build of the recovery entry builds");
    for (one, two) in pass_one.ops().iter().zip(pass_two.ops().iter()) {
        assert_eq!(one, two, "the two passes disagree on the ops");
    }
    pass_two
}
