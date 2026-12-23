// SPDX-License-Identifier: Apache-2.0

//! The threshold recovery flow of the log
//!
//! The suite stands one fixture site whose standing set rides the
//! merkle-Lamport suite of standing keys: a depth-one primary, a
//! depth-one recovery key whose share set the guardians hold, and a
//! depth-three ephemeral whose leaves cover the one commit, the one
//! genesis entry proof, and the one adopter entry proof the site signs.
//! The `pqc` profile's VLAD gate admits depth-one trees alone, so over
//! `pqc` the VLAD commit rides a throwaway depth-one key of the suite
//! and the ephemeral's leaves cover the entry proofs alone.
//! The site adopts the standing entry-authorization lock in its first
//! appended entry, and every later entry rides the canonical lock, whose
//! recovery check runs first and whose primary check runs second, so a
//! recovery proof passes with count zero and a primary proof passes
//! with count one.
//!
//! The recovery entry of the suite carries the whole two-pass flow the
//! staged entry proof serves: the first build runs the possession runs
//! and the authorization run over a throwaway signer whose provider
//! files the challenge the run squeezed, the guardians sign their
//! shares over that challenge, the combine joins them into the leaf-one
//! signature, and the second build stages the combined bytes as the
//! entry proof. The entry whose proof passes the recovery check carries
//! the rotation rule, the entry the rule rejects, and the fork
//! resolution that ranks the recovery pass over the primary pass.

#[path = "common/mod.rs"]
mod common;

use common::{
    Signer, append_entry_over, build_entry, data_op, links_of, ml_dsa_key, next_seqno,
    public_bytes, site_lock,
};
use multi_codec::Codec;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder as KeyViewBuilder};
use multi_proof::provider::CryptoProvider;
use multi_sig::Multisig;
use multi_vlad::{Builder as VladBuilder, Vlad};
use provenance_log::entry::BuildInputs;
use provenance_log::error::{Error, LogError};
use provenance_log::key::Key;
use provenance_log::lock::LockBinding;
use provenance_log::pairs::Kvp;
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::provider::{PlogProvider, ProviderError, SignStateGuard};
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::value::Value;
use provenance_log::{
    Entry, Log, combine_recovery_shares, record_recovery_share, recovery_share_sign,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// the standing key codec of the fixture suite: the `BLAKE3-512` row of
/// the registry in the standard build, and the `SHA-2-512` row in the
/// `fips` build
#[cfg(not(feature = "fips"))]
const SUITE_KEY_CODEC: Codec = Codec::LamportMerkleBlake3512Priv;

/// the standing key codec of the fixture suite in the `fips` build
#[cfg(feature = "fips")]
const SUITE_KEY_CODEC: Codec = Codec::LamportMerkleSha2512Priv;

/// the published path of the primary key
const PRIMARY_PATH: &str = "/keys/primary";

/// the published path of the recovery key
const RECOVERY_PATH: &str = "/keys/recovery";

/// the threshold of the recovery tier the fixtures split and combine
/// over
const THRESHOLD: usize = 3;

/// mints one depth-one key of the fixture suite
#[must_use]
fn suite_key() -> Multikey {
    KeyBuilder::new_from_random_bytes_with_depth(SUITE_KEY_CODEC, 1, &mut rand_010::rng())
        .expect("the suite key builder stages")
        .try_build()
        .expect("the suite key mints")
}

/// mints one depth-three key of the fixture suite
#[must_use]
fn suite_leaf_key() -> Multikey {
    KeyBuilder::new_from_random_bytes_with_depth(SUITE_KEY_CODEC, 3, &mut rand_010::rng())
        .expect("the suite leaf key builder stages")
        .try_build()
        .expect("the suite leaf key mints")
}

/// mints one depth-one VLAD key of the fixture suite
///
/// The `pqc` profile's VLAD gate admits depth-one trees alone, so the
/// commit rides this throwaway key and the depth-three ephemeral's
/// leaves stay on the entry proofs.
#[cfg(feature = "pqc")]
#[must_use]
fn suite_vlad_key() -> Multikey {
    KeyBuilder::new_from_random_bytes_with_depth(SUITE_KEY_CODEC, 1, &mut rand_010::rng())
        .expect("the suite vlad key builder stages")
        .try_build()
        .expect("the suite vlad key mints")
}

/// splits the leaf-one state of one recovery key into its share set
///
/// The split runs over the state the genesis possession proof left, so
/// every share's next signature is the leaf the split carried.
#[must_use]
fn split_shares(advanced: &Multikey, threshold: usize, count: usize) -> Vec<Multikey> {
    KeyViewBuilder::new(advanced)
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
fn share_material(signed: &Multisig) -> Vec<u8> {
    multi_sig::ViewBuilder::new(signed)
        .data()
        .build()
        .expect("the share view dispatches")
        .sig_bytes()
        .expect("the share material reads")
}

/// the recording provider delegates every call to the provider it
/// wraps, and files the challenge of every `sign` call it serves by the
/// handle the call names. A recovery build runs its possession proofs
/// over the provider's own possession path, so the map carries one
/// challenge after the build: the challenge the authorization run
/// squeezed, keyed by the handle the prover transcript named.
struct ChallengeRecorder {
    inner: PlogProvider,
    challenges: Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>>,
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

/// the fixture site of the recovery flow
///
/// The site mints one depth-one primary, one depth-one recovery, and
/// one depth-three ephemeral over the suite, builds its genesis entry
/// over the fixed public bytes of the ephemeral, and splits the leaf-one
/// state the recovery possession proof left into the share set the
/// guardians hold. The site signer carries the primary's leaf-one state
/// and the ephemeral's leaf-two state, whose public bytes name the
/// handle every site entry proof signs with.
///
/// The `pqc` profile's VLAD gate admits depth-one trees alone, so over
/// `pqc` the VLAD commit rides a throwaway depth-one key of the suite
/// and the ephemeral's leaves cover the entry proofs alone.
pub struct RecoverySite {
    /// the genesis VLAD the site minted, the log's own identifier
    vlad: Vlad,
    /// the assembled log: the genesis entry and its replay ledger
    log: Log,
    /// the state the genesis entry's ops leave
    committed: Kvp,
    /// the site signer over the primary and the ephemeral leaf states
    signer: Signer,
    /// the published bytes of the primary key
    primary_public: Vec<u8>,
    /// the published bytes of the recovery key
    recovery_public: Vec<u8>,
    /// the fixed public bytes of the ephemeral, which the genesis lock
    /// pins
    ephemeral_public: Vec<u8>,
    /// the share set the recovery split left
    shares: Vec<Multikey>,
    /// the genesis root binding the genesis entry staged
    genesis_root: LockBinding,
    /// the standing entry-authorization binding the site adopts
    canonical_root: LockBinding,
    /// the standing key-publication binding at `/keys`
    keys_binding: LockBinding,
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
        let primary = suite_key();
        let recovery = suite_key();
        let ephemeral = suite_leaf_key();
        let primary_public = public_bytes(&primary);
        let recovery_public = public_bytes(&recovery);
        let ephemeral_public = public_bytes(&ephemeral);
        let root_lock: Multiproof = site_lock(&ephemeral_public);
        // the VLAD commit signs leaf zero of the ephemeral, whose
        // successor state signs the genesis entry proof at leaf one
        //
        // the `pqc` profile's VLAD gate admits depth-one trees alone,
        // so over `pqc` the commit rides a throwaway depth-one key of
        // the suite and the ephemeral's leaves stay on the entry proofs
        #[cfg(not(feature = "pqc"))]
        let (vlad, ephemeral_leaf) = VladBuilder::default()
            .with_signing_key(&ephemeral)
            .with_message(&provenance_log::wire::vlad_message_bytes(&root_lock))
            .try_build_advance()
            .expect("the fixture site VLAD builds");
        #[cfg(feature = "pqc")]
        let (vlad, ephemeral_leaf) = {
            let (vlad, _spent) = VladBuilder::default()
                .with_signing_key(&suite_vlad_key())
                .with_message(&provenance_log::wire::vlad_message_bytes(&root_lock))
                .try_build_advance()
                .expect("the fixture site VLAD builds");
            (vlad, ephemeral)
        };

        let ops = vec![
            data_op(PRIMARY_PATH, &primary_public),
            data_op(RECOVERY_PATH, &recovery_public),
        ];
        let genesis_root =
            LockBinding::new(Key::default(), root_lock.clone()).expect("the genesis root binds");
        let keys_binding = LockBinding::new(
            Key::try_from("/keys/").expect("the keys path parses"),
            (*KEY_PUBLICATION_LOCK).clone(),
        )
        .expect("the keys binding binds");
        let canonical_root = LockBinding::new(Key::default(), (*ENTRY_AUTHORIZATION_LOCK).clone())
            .expect("the canonical root binds");
        let bindings = LockBinding::canonical(vec![genesis_root.clone(), keys_binding.clone()])
            .expect("the genesis binding pair canonicalizes");
        let mut proposed = Kvp::new();
        for op in &ops {
            proposed
                .apply_op(op)
                .expect("the site genesis state applies");
        }

        let mut signer = Signer::with_keys(vec![primary, recovery, ephemeral_leaf]);
        let provider = signer.provider(Purpose::EventAuthorization);
        let input = BuildInputs {
            bindings,
            governing: Vec::new(),
            op_signers: vec![Some(primary_public.clone()), Some(recovery_public.clone())],
            change_signers: BTreeMap::new(),
            authorization_lock: root_lock,
            authorization_signer: ephemeral_public.clone(),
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
        log.consumed_one_time = consumed.export();

        // the leaf-one state the recovery possession proof left: the
        // split hands the shares to the guardians and leaves the site
        // signer without the recovery state
        let recovery_advanced = signer.key_of(1).clone();
        let shares = split_shares(&recovery_advanced, threshold, share_count);
        signer = Signer::with_keys(vec![signer.key_of(0).clone(), signer.key_of(2).clone()]);

        Self {
            vlad,
            log,
            committed: proposed,
            signer,
            primary_public,
            recovery_public,
            ephemeral_public,
            shares,
            genesis_root,
            canonical_root,
            keys_binding,
        }
    }

    /// the standing pair of bindings the adopted entries stage and run
    /// over
    #[must_use]
    pub fn standing_pair(&self) -> Vec<LockBinding> {
        vec![self.canonical_root.clone(), self.keys_binding.clone()]
    }
}

/// adopts the standing entry-authorization lock in the next entry
///
/// The entry carries no op and no key change, so its only proof is the
/// ephemeral signature the genesis lock checks against the fixed public
/// bytes, which the site signer's ephemeral state signs.
///
/// # Panics
///
/// Panics when the well formed adopter rejects: the suite treats the
/// append as sound.
pub fn adopt_standing_lock(site: &mut RecoverySite) {
    let governing = vec![site.genesis_root.clone(), site.keys_binding.clone()];
    let bindings = site.standing_pair();
    let inputs = BuildInputs {
        authorization_lock: site_lock(&site.ephemeral_public),
        authorization_signer: site.ephemeral_public.clone(),
        bindings,
        governing,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let adopt_entry = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    assert_eq!(site.log.head, *adopt_entry.address(), "the adopter lands");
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
fn guardian_combined_signature(site: &RecoverySite, challenge: &[u8]) -> Multisig {
    let mut share_sigs = Vec::new();
    for share in site.shares.iter().take(THRESHOLD) {
        let (signed, _successor) =
            recovery_share_sign(share, challenge).expect("the guardian share signs");
        let mut guard = SignStateGuard::new();
        record_recovery_share(&mut guard, &site.recovery_public, &share_material(&signed))
            .expect("the guardian records its leaf");
        share_sigs.push(signed);
    }
    combine_recovery_shares(&share_sigs, THRESHOLD).expect("the guardian shares combine")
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
fn rotation_ops(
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
    let throwaway = suite_key();
    let throwaway_public = public_bytes(&throwaway);
    let mut ring = vec![throwaway];
    ring.extend(fresh_keys.iter().cloned());
    let recorder = ChallengeRecorder {
        inner: PlogProvider::new(Purpose::EventAuthorization, ring)
            .persist_with(|_successor: &Multikey| {}),
        challenges: Arc::new(Mutex::new(BTreeMap::new())),
    };

    let bindings = site.standing_pair();
    let mut proposed = site.committed.clone();
    for op in &ops {
        proposed.apply_op(op).expect("the recovery op applies");
    }
    let inputs = BuildInputs {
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
        .with_vlad(&site.vlad)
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
        .with_vlad(&site.vlad)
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

/// three guardians recover the log and rotate both standing keys
///
/// The recovery entry of the three-of-five tier rides the canonical
/// lock, whose recovery check passes the combined leaf-one signature at
/// count zero, and the rotation rule reads the two fresh standing keys
/// the entry publishes through their possession proofs, so the append
/// lands the fresh standing set over the reserved paths.
#[test]
fn three_guardians_recover_the_log_and_rotate_both_standing_keys() {
    let mut site = RecoverySite::new(THRESHOLD, 5);
    adopt_standing_lock(&mut site);

    let new_primary = suite_key();
    let new_recovery = suite_key();
    let new_primary_public = public_bytes(&new_primary);
    let new_recovery_public = public_bytes(&new_recovery);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::Both {
            primary: new_primary,
            recovery: new_recovery,
        },
    );
    site.log
        .try_append(&entry)
        .unwrap_or_else(|why| panic!("the recovery entry appends: {why}"));
    for op in &[
        data_op(PRIMARY_PATH, &new_primary_public),
        data_op(RECOVERY_PATH, &new_recovery_public),
    ] {
        site.committed.apply_op(op).expect("the rotation commits");
    }

    let fresh_recovery: Key = RECOVERY_PATH.try_into().expect("the path parses");
    let fresh_primary: Key = PRIMARY_PATH.try_into().expect("the path parses");
    let fresh_recovery = site
        .committed
        .get_value(&fresh_recovery)
        .cloned()
        .expect("the fresh recovery key commits");
    let fresh_primary = site
        .committed
        .get_value(&fresh_primary)
        .cloned()
        .expect("the fresh primary key commits");
    assert!(
        matches!(fresh_recovery, Value::Data(bytes) if bytes == new_recovery_public),
        "the fresh recovery key commits over the reserved path"
    );
    assert!(
        matches!(fresh_primary, Value::Data(bytes) if bytes == new_primary_public),
        "the fresh primary key commits over the reserved path"
    );
    assert_eq!(
        site.log.head,
        *entry.address(),
        "the append lands the entry"
    );
}

/// a recovery entry without rotation rejects
///
/// The combined signature of the guardians passes the recovery check,
/// and the recovery rule rejects the entry whose ops publish no fresh
/// key: the tier the shares spend buys the fresh standing set alone,
/// never a second pass over the standing one.
#[test]
fn a_recovery_entry_without_rotation_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);
    adopt_standing_lock(&mut site);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(&site, seqno, &prev, &lipmaa, &Rotation::None);
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the recovery entry without rotation rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the standing entry: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// a recovery entry publishing the recovery key alone rejects
///
/// The combined signature of the guardians passes the recovery check,
/// and the recovery rule rejects the entry whose ops publish the fresh
/// recovery key alone: the standing set the tier re-opens the log
/// through carries the fresh primary key too, and a repurchase that
/// buys one half of the standing set leaves the other half standing
/// with no fresh value, so the entry publishes no full rotation.
#[test]
fn a_recovery_entry_publishing_only_the_recovery_key_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);
    adopt_standing_lock(&mut site);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::RecoveryOnly {
            recovery: suite_key(),
        },
    );
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the recovery entry publishing the recovery key alone rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the recovery-only standing set: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// a recovery entry publishing the primary key alone rejects
///
/// The combined signature of the guardians passes the recovery check,
/// and the recovery rule rejects the entry whose ops publish the fresh
/// primary key alone: a recovery-authorized entry names no fresh value
/// at the recovery path, so the tier's shares buy no fresh standing set
/// and the entry publishes no rotation the rule re-opens the log over.
#[test]
fn a_recovery_entry_publishing_only_the_primary_key_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);
    adopt_standing_lock(&mut site);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::PrimaryOnly {
            primary: suite_key(),
        },
    );
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the recovery entry publishing the primary key alone rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the primary-only standing set: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// a recovery entry rotating the ceremony recovery into a foreign codec
/// rejects
///
/// The fixture's standing recovery key carries the ceremony suite, whose
/// shares the guardians hold, and the rotation rule holds the fresh
/// recovery key to that suite: an entry whose recovery pass publishes a
/// foreign codec leaves the shares a tier their next split cannot ride,
/// so the entry rejects with the no-rotation rejection.
#[test]
fn a_recovery_entry_rotating_the_ceremony_recovery_to_a_foreign_codec_rejects() {
    let mut site = RecoverySite::new(THRESHOLD, 5);
    adopt_standing_lock(&mut site);

    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    let entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::Both {
            primary: suite_key(),
            recovery: ml_dsa_key(),
        },
    );
    let want = seqno.as_u64();
    let rejected = site.log.try_append(&entry);
    let Err(error) = rejected else {
        panic!("the foreign-codec recovery rotation rejects");
    };
    let Error::Log(LogError::RecoveryWithoutRotation {
        seqno: reported,
        entry_link: Some(link),
    }) = error
    else {
        panic!("the recovery rule rejects the foreign-codec recovery key: {error:?}");
    };
    assert_eq!(
        reported,
        Some(want),
        "the rejection names the entry's seqno"
    );
    assert_eq!(
        &link,
        entry.address(),
        "the rejection names the entry's address"
    );
}

/// the recovery proof outranks the primary proof at the same sequence
/// number
///
/// Two candidates at one fork position carry the recovery pass and the
/// primary pass of the canonical lock: the recovery candidate's combined
/// signature passes the recovery check at count zero, and the primary
/// candidate's signature fails the recovery check and passes the
/// primary check at count one, so the count rung of the ladder picks
/// the recovery entry in either call order.
#[test]
fn the_recovery_proof_outranks_the_primary_proof_at_the_same_seqno() {
    let mut site = RecoverySite::new(THRESHOLD, 5);
    adopt_standing_lock(&mut site);

    let new_primary = suite_key();
    let new_recovery = suite_key();
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);

    let recovery_entry = recovery_authorized_entry(
        &site,
        seqno,
        &prev,
        &lipmaa,
        &Rotation::Both {
            primary: new_primary,
            recovery: new_recovery,
        },
    );

    // the primary candidate: the primary's live signature over the same
    // sequence number and links, whose body carries no publication run
    let mut primary_signer = Signer::with_keys(vec![site.signer.key_of(0).clone()]);
    let bindings = site.standing_pair();
    let inputs = BuildInputs {
        authorization_lock: site.canonical_root.lock().clone(),
        authorization_signer: site.primary_public.clone(),
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let (primary_entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &prev,
        &lipmaa,
        &[],
        &inputs,
        &mut primary_signer,
    );

    let winner = site
        .log
        .resolve_fork(&[recovery_entry.clone(), primary_entry.clone()])
        .expect("the fork resolves");
    assert_eq!(
        winner, 0,
        "the recovery candidate wins the first call order"
    );
    let winner = site
        .log
        .resolve_fork(&[primary_entry, recovery_entry])
        .expect("the fork resolves over the second call order");
    assert_eq!(
        winner, 1,
        "the recovery candidate wins the second call order"
    );
}

#[cfg(feature = "pqc")]
mod pqc {
    use super::*;

    /// an `Ed25519` key whose material the profile's key views refuse,
    /// so the publication the key would seek never forms
    ///
    /// The profile leaves `Ed25519` out of every gate and key view, so
    /// even the public bytes a publication would pin cannot derive from
    /// the secret: the gate error ahead of every log op names the
    /// codec, and the publication never reaches the provider.
    #[test]
    fn a_pqc_build_rejects_an_ed25519_key_publication() {
        let secret = KeyBuilder::new(Codec::Ed25519Priv)
            .with_key_bytes(&[0u8; 32])
            .try_build()
            .expect("the Ed25519 key mints");
        common::assert_gate_refuses(
            KeyViewBuilder::new(&secret).conv().build(),
            Codec::Ed25519Priv,
            "the Ed25519 key's public view",
        );
    }

    /// a `BLAKE3-256` merkle-Lamport genesis whose staging the
    /// profile's key gate refuses ahead of any log op
    ///
    /// The profile leaves the `BLAKE3-256` row out of the key builder,
    /// so the genesis key cannot mint, and the publication the key
    /// would seek never reaches the provider.
    #[test]
    fn a_pqc_build_rejects_a_blake3_256_lamport_genesis() {
        common::assert_gate_refuses(
            KeyBuilder::new_from_random_bytes_with_depth(
                Codec::LamportMerkleBlake3256Priv,
                1,
                &mut rand_010::rng(),
            ),
            Codec::LamportMerkleBlake3256Priv,
            "the BLAKE3-256 merkle-Lamport key staging",
        );
    }
}

#[cfg(all(feature = "pqc", feature = "compat"))]
mod pqc_compat {
    use super::*;

    /// an `ES256` key whose material the profile's key views refuse,
    /// so the publication the key would seek never forms
    ///
    /// With `compat` also on, the profile still leaves the classical
    /// `P-256` row out of every gate and key view, so the compat codec
    /// never reaches the provider.
    #[test]
    fn a_pqc_compat_build_rejects_an_es256_key_publication() {
        let secret = KeyBuilder::new(Codec::P256Priv)
            .with_key_bytes(&[1u8; 32])
            .try_build()
            .expect("the P256 key mints");
        common::assert_gate_refuses(
            KeyViewBuilder::new(&secret).conv().build(),
            Codec::P256Priv,
            "the P256 key's public view",
        );
    }
}

/// the `fips` build names the `SHA-2-512` registry row of the ceremony
/// suite, whose fixture keys the suite mints and whose whole recovery
/// flow the e2e tests of the suite pass under the same build
#[test]
#[cfg(feature = "fips")]
fn a_fips_genesis_uses_the_sha2_512_suite() {
    assert_eq!(
        provenance_log::GENESIS_SUITE,
        "lamport-merkle-sha2-512-v1",
        "the fips build names the SHA2-512 registry row"
    );
}

/// the standard build names the `BLAKE3-512` registry row of the
/// ceremony suite
#[test]
#[cfg(not(feature = "fips"))]
fn the_standard_genesis_mints_the_blake3_512_suite() {
    assert_eq!(
        provenance_log::GENESIS_SUITE,
        "lamport-merkle-blake3-512-v1",
        "the standard build names the BLAKE3-512 registry row"
    );
}
