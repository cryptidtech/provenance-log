// SPDX-License-Identifier: Apache-2.0

//! The lifecycle suites of the verified-only genesis model
//!
//! The suites run the model's lifecycle end to end. The ceremony adopts
//! its genesis log, the primary tier appends an entry that rotates its
//! own published key through the standing key-publication lock, and the
//! recovery tier appends an entry the guardian shares authorize that
//! rotates both standing keys. The tamper forms of the genesis identity
//! reject at the resolve of the genesis entry, ahead of any lock run:
//! a container that carries a prover transcript, a VLAD another key
//! signed, a container that is not the canonical build, and a slot key
//! whose codec the build's genesis gate refuses.
//!
//! The two-leaf preflight of the identity key rides the ceremony's own
//! unit tests (`src/genesis.rs`), where the preflight rejects a key
//! with a spent leaf and a key with more than the two required leaves.

mod common;

use common::{
    ChallengeRecorder, PRIMARY_PATH, RECOVERY_PATH, bytes_value, custom_verifier, data_op,
    flip_sign_message_byte, genesis_prover_twin, links_of, merkle_lamport_vlad_key, next_seqno,
    public_bytes, push, rule_vlad_cid,
};
use multi_cid::Cid;
use multi_codec::Codec;
use multi_key::{Builder as MultikeyBuilder, Multikey};
use multi_proof::PublicValue;
use multi_trait::{EncodeInto as _, TryDecodeFrom as _};
use multi_vlad::Builder as VladBuilder;
use provenance_log::engine::LockInstruction;
use provenance_log::entry::{BuildInputs, Builder as EntryBuilder};
use provenance_log::error::{EntryError, Error as PlogError, LogError, ProposalError};
use provenance_log::genesis::Genesis;
use provenance_log::lock::{LockBinding, ProofName};
use provenance_log::log::Builder as LogBuilder;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::provider::PlogProvider;
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, genesis_lock};
use provenance_log::types::SeqNo;
use provenance_log::value::Value;
use provenance_log::wire::vlad_message_bytes;
use provenance_log::{Entry, Key, Log};
use std::collections::BTreeMap;

/// the genesis ceremony of one suite, over the standing two-of-three
/// tier
///
/// # Panics
///
/// Panics when a well formed ceremony rejects: the suite treats the
/// ceremony as sound.
#[must_use]
fn ceremony() -> Genesis {
    provenance_log::genesis::run(2, 3, &mut rand_010::rng())
        .unwrap_or_else(|why| panic!("the ceremony runs: {why}"))
}

/// replays the ops of the genesis entry into the state they leave
///
/// # Panics
///
/// Panics when a genesis op fails its application: the suite treats
/// the genesis entry as sound.
#[must_use]
fn committed_state(entry: &Entry) -> Kvp {
    let mut committed = Kvp::new();
    for op in entry.ops() {
        committed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the genesis op applies: {why}"));
    }
    committed
}

/// the published byte string of the standing key at one path
///
/// # Panics
///
/// Panics when the path holds no byte-string value: the genesis entry
/// publishes both standing keys.
#[must_use]
fn published_bytes(committed: &Kvp, path: &str) -> Vec<u8> {
    let key = Key::try_from(path)
        .unwrap_or_else(|why| panic!("the path {path} parses as a key path: {why}"));
    match committed.get_value(&key).cloned() {
        Some(Value::Data(bytes)) => bytes,
        other => panic!("the published key {path} reads as data: {other:?}"),
    }
}

/// the sequence number and check count of every report of one verify
/// pass
///
/// The pass runs to the end: the callers pin the reports of the clean
/// logs, whose every entry resolves.
///
/// # Panics
///
/// Panics when any entry rejects.
fn pass_counts(log: &Log) -> Vec<(u64, u32)> {
    log.verify()
        .map(|report| {
            let report = report.unwrap_or_else(|why| panic!("the pass verifies: {why}"));
            (report.entry.seqno().as_u64(), report.count.as_u32())
        })
        .collect()
}

/// assembles one genesis log whose VLAD commits the caller's container
///
/// The VLAD rides the combined build over the commit key, whose leaf
/// state drops with the build scope; the genesis proof rides the twin
/// of the authorization signer; the entry carries one plain value op,
/// whose runs the replay never reaches on a tampered form.
///
/// # Panics
///
/// Panics when a well formed tamper build rejects: the suites treat
/// the build side as permissive, so a rejection here is a fixture
/// defect, not the tamper's rejection.
#[must_use]
fn tampered_log(
    container: &Multiproof,
    commit_key: &Multikey,
    authorization_signer: &Multikey,
    ring: Vec<Multikey>,
) -> Log {
    tampered_log_with_bindings(
        container,
        commit_key,
        authorization_signer,
        ring,
        Vec::new(),
    )
}

/// the tampered-genesis build over a caller's binding list
///
/// The binding list the genesis entry stages, whose break of the
/// binding-list rules the binding rule suites pin: the container and
/// the VLAD signature ride their canonical forms, so the resolve passes
/// and the rejection the replay reports is the binding rule's alone.
///
/// # Panics
///
/// Panics when a well formed tamper build rejects: the suites treat
/// the build side as permissive, so a rejection here is a fixture
/// defect, not the tamper's rejection.
#[must_use]
fn tampered_log_with_bindings(
    container: &Multiproof,
    commit_key: &Multikey,
    authorization_signer: &Multikey,
    ring: Vec<Multikey>,
    bindings: Vec<LockBinding>,
) -> Log {
    let (minted, _leaf) = VladBuilder::default()
        .with_signing_key(commit_key)
        .with_message(&vlad_message_bytes(container))
        .try_build_advance()
        .expect("the tamper VLAD builds");
    let vlad = minted.vlad;
    let ops = vec![data_op(
        "/notes/genesis",
        b"the tampered genesis carries one plain op",
    )];
    let proposed = {
        let mut state = Kvp::new();
        for op in &ops {
            state.apply_op(op).expect("the plain op applies");
        }
        state
    };
    let builder = PlogProvider::new(Purpose::EventAuthorization, ring)
        .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        vlad_commit: Some(Vec::from(&minted.commit)),
        bindings,
        governing: Vec::new(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        authorization_lock: genesis_prover_twin(&public_bytes(authorization_signer)),
        authorization_signer: public_bytes(authorization_signer),
        entry_proof: None,
        genesis: true,
    };
    let entry = EntryBuilder::new()
        .with_vlad(&vlad)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &builder, &inputs)
        .expect("the tamper genesis entry builds");
    LogBuilder::new()
        .with_vlad(&vlad)
        .append_entry(&entry)
        .try_build()
        .expect("the tamper log builds")
}

/// the first rejection of one verify pass over the log
fn first_rejection(log: &Log) -> Option<PlogError> {
    log.verify().find_map(Result::err)
}

/// assembles the primary-tier entry of one ceremony: one seqno-one
/// entry whose op rotates the standing primary key through its
/// possession proof
///
/// # Panics
///
/// Panics when a well formed step rejects: the suite treats the
/// primary flow as sound.
#[must_use]
fn primary_rotation_entry(genesis: &Genesis) -> Entry {
    let committed = committed_state(&genesis.genesis_entry);
    let fresh_primary = merkle_lamport_vlad_key();
    let fresh_primary_public = public_bytes(&fresh_primary);
    let ops = vec![data_op(PRIMARY_PATH, &fresh_primary_public)];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the fresh primary op applies: {why}"));
    }
    let bindings = genesis.genesis_entry.locks().to_vec();
    let seqno = next_seqno(&genesis.log);
    let (prev, lipmaa) = links_of(&genesis.log, seqno);
    let builder = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![genesis.primary_key.clone(), fresh_primary],
    )
    .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: vec![Some(fresh_primary_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: public_bytes(&genesis.primary_key),
        entry_proof: None,
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&committed, &proposed, &builder, &inputs)
        .expect("the primary entry builds")
}

/// one primary-rotating step of the chained ceremony tier
///
/// The step builds one entry over the log's next sequence number and
/// links, whose op rotates the standing primary key through its
/// possession proof, and whose entry proof the caller's key signs. The
/// possession sign leaves the successor state of the fresh key, which
/// the step captures, so the next step's entry proof rides the leaf
/// state the possession consumed.
///
/// # Panics
///
/// Panics when a well formed step rejects: the suite treats the
/// primary flow as sound.
#[must_use]
fn chained_primary_rotation(
    log: &Log,
    genesis: &Genesis,
    committed: &Kvp,
    authorizer: &Multikey,
) -> (Entry, Kvp, Multikey) {
    use std::sync::{Arc, Mutex};

    let fresh = merkle_lamport_vlad_key();
    let fresh_public = public_bytes(&fresh);
    let ops = vec![data_op(PRIMARY_PATH, &fresh_public)];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the chained rotation op applies: {why}"));
    }
    let bindings = genesis.genesis_entry.locks().to_vec();
    let governing = bindings.clone();
    let seqno = next_seqno(log);
    let (prev, lipmaa) = links_of(log, seqno);
    let next: Arc<Mutex<Option<Multikey>>> = Arc::new(Mutex::new(None));
    let handle_public = fresh_public.clone();
    let slot = Arc::clone(&next);
    let builder = PlogProvider::new(Purpose::EventAuthorization, vec![authorizer.clone(), fresh])
        .persist_with(move |successor: &Multikey| {
            if public_bytes(successor) == handle_public {
                slot.lock()
                    .expect("the successor slot locks")
                    .replace(successor.clone());
            }
        });
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings,
        governing,
        op_signers: vec![Some(fresh_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: public_bytes(authorizer),
        entry_proof: None,
        genesis: false,
    };
    let entry = EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(committed, &proposed, &builder, &inputs)
        .unwrap_or_else(|why| panic!("the chained rotation entry builds: {why}"));
    let successor = next
        .lock()
        .expect("the successor slot locks")
        .take()
        .unwrap_or_else(|| panic!("the possession leaves a successor"));
    (entry, proposed, successor)
}

/// the recovery entry the guardians stage over fixed links
///
/// The first pass runs the whole prover order over a throwaway
/// authorization signer, whose sign call the recorder files with the
/// challenge the authorization run squeezed. The guardians sign the
/// threshold shares over the recorded challenge, and the second pass
/// stages the combined bytes as the entry proof, whose possession runs
/// sign byte-identical proofs over the fresh keys' unspent states.
///
/// # Panics
///
/// Panics when a well formed step rejects: the suite treats the
/// recovery flow as sound.
#[must_use]
fn guardian_replacement_entry(
    genesis: &Genesis,
    committed: &Kvp,
    bindings: Vec<LockBinding>,
    seqno: SeqNo,
    prev: &Cid,
    lipmaa: &Cid,
) -> Entry {
    let fresh_primary = merkle_lamport_vlad_key();
    let fresh_recovery = merkle_lamport_vlad_key();
    let fresh_primary_public = public_bytes(&fresh_primary);
    let fresh_recovery_public = public_bytes(&fresh_recovery);
    let ops = vec![
        data_op(PRIMARY_PATH, &fresh_primary_public),
        data_op(RECOVERY_PATH, &fresh_recovery_public),
    ];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the replacement op applies: {why}"));
    }
    let governing = bindings.clone();
    let throwaway = merkle_lamport_vlad_key();
    let throwaway_public = public_bytes(&throwaway);
    let recorder = ChallengeRecorder::new(
        PlogProvider::new(
            Purpose::EventAuthorization,
            vec![throwaway, fresh_primary.clone(), fresh_recovery.clone()],
        )
        .persist_with(|_successor: &Multikey| {}),
    );
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: governing.clone(),
        op_signers: vec![
            Some(fresh_primary_public.clone()),
            Some(fresh_recovery_public.clone()),
        ],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: throwaway_public.clone(),
        entry_proof: None,
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(prev)
        .with_lipmaa(lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(committed, &proposed, &recorder, &inputs)
        .expect("the first pass builds");
    let challenge = {
        let map = recorder.challenges.lock().expect("the challenge map locks");
        assert_eq!(map.len(), 1, "the first pass serves one sign call: {map:?}");
        map.get(&throwaway_public)
            .cloned()
            .expect("the throwaway handle keys the challenge")
    };
    let combined = common::guardian_combined_shares(
        &genesis.recovery_shares,
        2,
        &published_bytes(committed, RECOVERY_PATH),
        &challenge,
    );
    let pass_two_provider = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![fresh_primary, fresh_recovery],
    )
    .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings,
        governing,
        op_signers: vec![Some(fresh_primary_public), Some(fresh_recovery_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: throwaway_public,
        entry_proof: Some(Vec::from(&combined)),
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(prev)
        .with_lipmaa(lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(committed, &proposed, &pass_two_provider, &inputs)
        .expect("the second pass builds")
}

#[test]
fn the_primary_tier_appends_and_the_pass_reports_the_counts() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let entry = primary_rotation_entry(&genesis);
    log.try_append(&entry)
        .unwrap_or_else(|why| panic!("the primary tier's entry appends: {why}"));
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32), (1, 1)]),
        "the genesis run reports count zero and the primary run count one",
    );
}

#[test]
fn the_recovery_tier_appends_and_rotates_both_keys() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let committed = committed_state(&genesis.genesis_entry);
    let recovery_public = published_bytes(&committed, RECOVERY_PATH);
    // the fresh standing keys the entry publishes through the
    // key-publication binding
    let fresh_primary = merkle_lamport_vlad_key();
    let fresh_recovery = merkle_lamport_vlad_key();
    let fresh_primary_public = public_bytes(&fresh_primary);
    let fresh_recovery_public = public_bytes(&fresh_recovery);
    let ops = vec![
        data_op(PRIMARY_PATH, &fresh_primary_public),
        data_op(RECOVERY_PATH, &fresh_recovery_public),
    ];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the rotation op applies: {why}"));
    }
    let bindings = genesis.genesis_entry.locks().to_vec();
    let governing = bindings.clone();
    let seqno = next_seqno(&genesis.log);
    let (prev, lipmaa) = links_of(&genesis.log, seqno);

    // the first pass runs the whole prover order over a throwaway
    // authorization signer, whose sign call the recorder files with the
    // challenge the authorization run squeezed
    let throwaway = merkle_lamport_vlad_key();
    let throwaway_public = public_bytes(&throwaway);
    let recorder = ChallengeRecorder::new(
        PlogProvider::new(
            Purpose::EventAuthorization,
            vec![throwaway, fresh_primary.clone(), fresh_recovery.clone()],
        )
        .persist_with(|_successor: &Multikey| {}),
    );
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: governing.clone(),
        op_signers: vec![
            Some(fresh_primary_public.clone()),
            Some(fresh_recovery_public.clone()),
        ],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: throwaway_public.clone(),
        entry_proof: None,
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&committed, &proposed, &recorder, &inputs)
        .expect("the first pass builds");
    let challenge = {
        let map = recorder.challenges.lock().expect("the challenge map locks");
        assert_eq!(map.len(), 1, "the first pass serves one sign call: {map:?}");
        map.get(&throwaway_public)
            .cloned()
            .expect("the throwaway handle keys the challenge")
    };

    // the guardians sign the threshold shares over the challenge and
    // the combine joins the set into the leaf-one recovery signature
    let combined =
        common::guardian_combined_shares(&genesis.recovery_shares, 2, &recovery_public, &challenge);

    // the second pass stages the combined bytes as the entry proof,
    // whose possession runs sign byte-identical proofs over the fresh
    // keys' unspent states
    let pass_two_provider = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![fresh_primary, fresh_recovery],
    )
    .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings,
        governing,
        op_signers: vec![Some(fresh_primary_public), Some(fresh_recovery_public)],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: throwaway_public,
        entry_proof: Some(Vec::from(&combined)),
        genesis: false,
    };
    let entry = EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&committed, &proposed, &pass_two_provider, &inputs)
        .expect("the second pass builds");
    log.try_append(&entry)
        .unwrap_or_else(|why| panic!("the recovery entry appends: {why}"));
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32), (1, 0)]),
        "the recovery run reports count zero",
    );
}

#[test]
fn the_vlad_message_carries_no_prover() {
    let genesis = ceremony();
    let container = Multiproof::try_from(genesis.vlad.message())
        .expect("the VLAD message decodes as a container");
    assert!(
        container.prover_transcript().is_none(),
        "the published container carries no prover transcript",
    );
    // the published container is the canonical build over its own slot,
    // whose value index one the resolve of the genesis branch reads
    let slot = match container.public_values().get(1) {
        Some(PublicValue::Bytes(bytes)) => bytes.clone(),
        other => panic!("the ephemeral slot reads as bytes: {other:?}"),
    };
    let rebuilt = genesis_lock(&slot).expect("the canonical container rebuilds");
    assert_eq!(
        container, rebuilt,
        "the published container is the canonical build over its slot",
    );
}

#[test]
fn a_genesis_vlad_over_a_prover_carrying_container_rejects() {
    // the twin carries the prover transcript the published log can
    // never carry, so the resolve rejects the container ahead of the
    // slot read and the VLAD signature
    let identity = merkle_lamport_vlad_key();
    let twin = genesis_prover_twin(&public_bytes(&identity));
    let log = tampered_log(&twin, &identity, &identity, vec![identity.clone()]);
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::GenesisLockCarriesProver))
        ),
        "the prover-carrying container rejects at its transcript gate: {rejection:?}",
    );
}

#[test]
fn a_vlad_signed_by_another_key_rejects() {
    // the container is canonical over the identity key, but the VLAD's
    // combined signature rides another key, so the slot key does not
    // verify the commitment
    let identity = merkle_lamport_vlad_key();
    let other = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let log = tampered_log(
        &container,
        &other,
        &identity,
        vec![identity.clone(), other.clone()],
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(
                ProposalError::VladSignatureInvalid { .. }
            ))
        ),
        "the VLAD the other key signed rejects at its commitment gate: {rejection:?}",
    );
}

#[test]
fn a_non_canonical_container_rejects() {
    // the flipped byte keeps the container decodable and its slot
    // intact, but the rebuild over the slot differs, so the resolve
    // rejects the form ahead of the VLAD signature
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let mutated = flip_sign_message_byte(&container);
    let log = tampered_log(&mutated, &identity, &identity, vec![identity.clone()]);
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::GenesisLockNotCanonical))
        ),
        "the mutated container rejects at its canonicality gate: {rejection:?}",
    );
}

#[test]
fn a_version_seven_entry_rejects() {
    // the entry wire version rode seven before the verified-only VLAD
    // break, so a genesis entry patched to the retired version decodes
    // not
    let genesis = ceremony();
    let wire = genesis.genesis_entry.encode_canonical();
    let mut patched = wire;
    let encoded = 7_u64.encode_into();
    patched[2] = encoded[0];
    let rejection = Entry::try_from(patched.as_slice());
    assert!(
        matches!(
            rejection,
            Err(PlogError::Entry(EntryError::InvalidVersion(7)))
        ),
        "the version-seven wire rejects at its decode: {rejection:?}",
    );
}

#[test]
fn a_foreign_slot_codec_rejects() {
    // the slot pins one decode-only foreign-codec key, so the slot
    // decodes and the genesis gate refuses the codec ahead of the
    // rebuild and the VLAD signature
    let foreign = MultikeyBuilder::new(Codec::Ed25519Pub)
        .with_key_bytes(&[0u8; 32])
        .try_build()
        .expect("the foreign slot key builds");
    let container = genesis_lock(&Vec::from(&foreign)).expect("the foreign-slot container builds");
    let commit = merkle_lamport_vlad_key();
    let log = tampered_log(&container, &commit, &commit, vec![commit.clone()]);
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(
                ProposalError::GenesisEphemeralKeyUnsupported
            ))
        ),
        "the foreign slot codec rejects at its key gate: {rejection:?}",
    );
}

#[test]
fn a_genesis_root_binding_off_the_standing_lock_rejects() {
    // the container and the VLAD signature ride their canonical forms,
    // so the resolve passes, and the root binding the entry stages
    // carries the event-authorization purpose and a grant while it is
    // not the standing entry-authorization lock, whose content address
    // a genesis root alone carries: the binding rule rejects the root
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let twin = genesis_prover_twin(&public_bytes(&identity));
    let root = LockBinding::new(Key::default(), twin).expect("the twin root binds");
    let log = tampered_log_with_bindings(
        &container,
        &identity,
        &identity,
        vec![identity.clone()],
        vec![root],
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(
                ProposalError::RootNotEntryAuthorizationLock
            ))
        ),
        "the root off the standing lock rejects at the binding rule: {rejection:?}",
    );
}

#[test]
fn a_genesis_without_a_root_binding_rejects() {
    // the entry stages no binding at the root, while the container and
    // the VLAD signature stay in their canonical forms, so the resolve
    // passes and the binding list rule rejects the list whose root
    // binding is missing
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let log = tampered_log_with_bindings(
        &container,
        &identity,
        &identity,
        vec![identity.clone()],
        Vec::new(),
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::MissingRootBinding))
        ),
        "the rootless binding list rejects at the binding rule: {rejection:?}",
    );
}

#[test]
fn a_genesis_root_binding_without_a_grant_rejects() {
    // the root binding carries the event-authorization purpose, but the
    // verifier transcript carries no signature, threshold, or possession
    // check, so the grant rule of the binding list rejects the root
    let identity = merkle_lamport_vlad_key();
    let container = genesis_lock(&public_bytes(&identity)).expect("the canonical container builds");
    let plain = custom_verifier(
        Purpose::EventAuthorization,
        vec![bytes_value(b"one"), bytes_value(b"two")],
        vec![push(1), push(2), push(1), LockInstruction::CheckEqVerify],
    );
    let root = LockBinding::new(Key::default(), plain).expect("the plain root binds");
    let log = tampered_log_with_bindings(
        &container,
        &identity,
        &identity,
        vec![identity.clone()],
        vec![root],
    );
    let rejection = first_rejection(&log);
    assert!(
        matches!(
            rejection,
            Some(PlogError::Proposal(ProposalError::RootBindingNotGrant))
        ),
        "the root without a grant rejects at the grant rule: {rejection:?}",
    );
}

#[test]
fn the_genesis_entry_appends_to_an_empty_log() {
    // the empty log carries no governing list, and the gate of the
    // append reads the binding list the genesis entry stages as the
    // governing list of its own checks, so the standing grant at the
    // root serves the collections of the entry and the append commits
    let genesis = ceremony();
    let mut log = LogBuilder::new()
        .with_vlad(&genesis.vlad)
        .try_build()
        .expect("the empty log builds");
    // the empty record of the site: the canonical zero-count export,
    // which the append imports as the seed of the entry's runs
    log.consumed_one_time = OneTimePairs::new()
        .export()
        .expect("the empty record exports");
    log.try_append(&genesis.genesis_entry)
        .unwrap_or_else(|why| panic!("the genesis entry appends to the empty log: {why}"));
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32)]),
        "the genesis run reports count zero",
    );
}

#[test]
fn a_primary_authorized_entry_without_its_rotation_rejects() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let committed = committed_state(&genesis.genesis_entry);
    // one plain note op, whose target the standing key-publication
    // binding does not govern: the ceremony primary authorizes the
    // entry, and the entry publishes no update of the primary path
    let ops = vec![data_op("/notes/ride", b"the plain ride")];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the plain ride op applies: {why}"));
    }
    let bindings = genesis.genesis_entry.locks().to_vec();
    let seqno = next_seqno(&genesis.log);
    let (prev, lipmaa) = links_of(&genesis.log, seqno);
    let builder = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![genesis.primary_key.clone()],
    )
    .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: public_bytes(&genesis.primary_key),
        entry_proof: None,
        genesis: false,
    };
    let entry = EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(&committed, &proposed, &builder, &inputs)
        .expect("the plain primary entry builds");
    let rejected = log.try_append(&entry);
    assert!(
        matches!(
            &rejected,
            Err(PlogError::Log(LogError::PrimaryWithoutRotation { .. }))
        ),
        "the ceremony primary's pass publishes no rotation and rejects: {rejected:?}",
    );
    assert_eq!(log.entries.len(), 1, "the rejected entry leaves the log");
}

#[test]
fn three_primary_rotations_chain_over_the_ceremony_tier() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let mut committed = committed_state(&genesis.genesis_entry);
    // round one authorizes with the ceremony primary of the genesis;
    // each later round authorizes with the key the last round published,
    // whose possession successor carries the leaf state the entry proof
    // rides
    let mut authorizer = genesis.primary_key.clone();
    for round in 0..3 {
        let (entry, proposed, successor) =
            chained_primary_rotation(&log, &genesis, &committed, &authorizer);
        log.try_append(&entry)
            .unwrap_or_else(|why| panic!("the entry of round {round} appends: {why}"));
        committed = proposed;
        authorizer = successor;
    }
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32), (1, 1), (2, 1), (3, 1)]),
        "the three chained primary passes report their runs",
    );
}

#[test]
fn the_recovery_tier_replaces_the_forged_primary_entry() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let committed = committed_state(&genesis.genesis_entry);
    let bindings = genesis.genesis_entry.locks().to_vec();
    let seqno = next_seqno(&genesis.log);
    // the links the forged entry and the replacement share, which the
    // log's genesis head fixes ahead of the forged append
    let (prev, lipmaa) = links_of(&genesis.log, seqno);

    // the forged seqno-one entry: the ceremony primary signs the
    // primary-rotating shape the single-use rule holds its passes to,
    // so the append lands the entry the site did not stage
    let forged = primary_rotation_entry(&genesis);
    log.try_append(&forged)
        .unwrap_or_else(|why| panic!("the forged entry appends: {why}"));

    // the replacement the guardians stage over the same links: the
    // threshold pass rotates both standing keys
    let replacement =
        guardian_replacement_entry(&genesis, &committed, bindings, seqno, &prev, &lipmaa);
    // the recovery pass of the replacement wins the rung over the
    // primary pass of the forged entry, whose check count runs higher
    let replaced = log
        .try_replace(&replacement)
        .unwrap_or_else(|why| panic!("the replace runs: {why}"));
    assert!(replaced, "the recovery entry wins the rung and lands");
    assert_eq!(
        log.head,
        *replacement.address(),
        "the replacement takes the head",
    );
    assert!(
        log.entries
            .iter()
            .all(|(_, entry)| *entry.address() != *forged.address()),
        "the forged entry leaves the log",
    );
    let counts = pass_counts(&log);
    assert_eq!(
        counts,
        Vec::from([(0_u64, 0_u32), (1, 0)]),
        "the replacement's recovery pass reports count zero",
    );
}

/// the publication entry of one new signing key over the ceremony tier
///
/// The entry rotates the standing primary key, the publication the
/// single-use rule holds every primary-authorized entry to, and it
/// publishes the new key at a fresh path under `/keys/`, whose op rides
/// the possession proof of the published key through the standing
/// key-publication lock, and whose entry proof the standing primary
/// signs. The build produces the entry, and the caller commits it.
///
/// # Panics
///
/// Panics when a well formed step rejects: the suite treats the
/// publication flow as sound.
#[must_use]
fn primary_publication_entry(genesis: &Genesis, committed: &Kvp) -> (Entry, Vec<u8>, Vec<u8>) {
    // the new key, and the rotated standing primary key
    let fresh_key = merkle_lamport_vlad_key();
    let fresh_public = public_bytes(&fresh_key);
    let rotated = merkle_lamport_vlad_key();
    let rotated_public = public_bytes(&rotated);
    let ops = vec![
        data_op("/keys/secondary", &fresh_public),
        data_op(PRIMARY_PATH, &rotated_public),
    ];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the publication op applies: {why}"));
    }
    let bindings = genesis.genesis_entry.locks().to_vec();
    let seqno = next_seqno(&genesis.log);
    let (prev, lipmaa) = links_of(&genesis.log, seqno);
    let builder = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![genesis.primary_key.clone(), fresh_key, rotated],
    )
    .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: vec![Some(fresh_public.clone()), Some(rotated_public.clone())],
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: public_bytes(&genesis.primary_key),
        entry_proof: None,
        genesis: false,
    };
    let entry = EntryBuilder::new()
        .with_vlad_cid(&rule_vlad_cid(&genesis.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&ops)
        .try_build(committed, &proposed, &builder, &inputs)
        .expect("the publication entry builds");
    (entry, fresh_public, rotated_public)
}

#[test]
fn the_new_signing_key_publishes_through_the_keys_lock() {
    let genesis = ceremony();
    let mut log = genesis.log.clone();
    let committed = committed_state(&genesis.genesis_entry);
    let (entry, fresh_public, rotated_public) = primary_publication_entry(&genesis, &committed);
    // the publication appends the entry the genesis accepts, and the
    // pass carries the possession proofs beside the entry signature
    log.try_append(&entry).unwrap_or_else(|why| {
        panic!("the publication entry appends after the genesis accepts: {why}")
    });
    assert_eq!(pass_counts(&log).len(), 2, "the pass covers both entries");
    assert!(
        first_rejection(&log).is_none(),
        "the pass carries no rejection",
    );
    // the possession runs of the published keys name their proofs at
    // the ops
    let runs = entry
        .proof_names()
        .filter(|name| name.op_index().is_some())
        .count();
    assert_eq!(runs, 2, "the two key publications carry their proofs");
    // the entry proof decodes as the multisig the standing signature
    // check consumes
    entry
        .proof_multisig(&ProofName::entry())
        .expect("the entry proof decodes")
        .expect("the entry carries its proof");
    // the published keys carry the multikey frame, through the typed
    // accessor of the keys
    let mut committed = committed;
    for op in entry.ops() {
        committed.apply_op(op).expect("the publication commits");
    }
    let published = published_bytes(&committed, "/keys/secondary");
    assert_eq!(published, fresh_public, "the key publishes its bytes");
    let decoded = Value::Data(published)
        .as_multikey()
        .expect("the published key carries the frame")
        .expect("the key carries");
    assert_eq!(Vec::<u8>::from(&decoded), fresh_public);
    let decoded = Value::Data(published_bytes(&committed, PRIMARY_PATH))
        .as_multikey()
        .expect("the rotated key carries the frame")
        .expect("the key carries");
    assert_eq!(Vec::<u8>::from(&decoded), rotated_public);
}

#[test]
fn the_swapped_root_binding_rejects_at_the_fresh_build() {
    let genesis = ceremony();
    // the foreign root: one genesis-shape lock over a slot key no VLAD
    // commit carries, whose purpose and grant the binding rules accept
    let foreign_root =
        genesis_lock(&public_bytes(&merkle_lamport_vlad_key())).expect("the foreign root builds");
    // the readable form of the genesis entry, whose root binding the
    // test swaps: the re-decode re-seals the entry with the address of
    // its own tampered wire
    let mut json =
        serde_json::to_value(&genesis.genesis_entry).expect("the genesis entry serializes");
    let locks = json
        .get_mut("locks")
        .and_then(serde_json::Value::as_array_mut)
        .expect("the locks array rides");
    let root = locks.first_mut().expect("the genesis binds the root");
    assert_eq!(
        root.get("path").and_then(serde_json::Value::as_str),
        Some("/"),
        "the root binding rides the root path",
    );
    *root
        .get_mut("container")
        .expect("the binding carries the container") =
        serde_json::to_value(&foreign_root).expect("the foreign root serializes");
    let tampered: Entry = serde_json::from_value(json).expect("the swapped entry decodes");
    // the fresh build over the decoded entry rejects at the resolve of
    // the genesis entry
    let log = LogBuilder::new()
        .with_vlad(&genesis.vlad)
        .append_entry(&tampered)
        .try_build()
        .expect("the fresh log builds");
    let why = first_rejection(&log).expect("the swapped root rejects");
    assert!(
        matches!(
            &why,
            PlogError::Proposal(ProposalError::RootNotEntryAuthorizationLock)
        ),
        "the swapped root rejects with its own error: {why:?}",
    );
}

#[test]
fn the_foreign_entry_proof_rejects_at_the_decode_and_the_other_names_stay_raw() {
    let genesis = ceremony();
    // the genesis entry, whose entry proof the genesis lock's signature
    // check consumes: its foreign form rejects at the typed decode of
    // the wire and the readable forms
    let entry = genesis.genesis_entry;
    let foreign_bytes: &[u8] = b"tampered proof bytes";
    let foreign = multi_base::encode(multi_base::Base::Base58Btc, foreign_bytes)
        .expect("base58btc encoding is valid");
    // the readable form carries the entry proof, whose swap to the
    // foreign bytes rejects at the typed decode of the reading
    let mut json = serde_json::to_value(&entry).expect("the genesis entry serializes");
    let proofs = json
        .get_mut("proofs")
        .and_then(serde_json::Value::as_object_mut)
        .expect("the proofs map rides");
    proofs
        .insert(
            String::from("entry"),
            serde_json::Value::String(foreign.clone()),
        )
        .expect("the entry proof rides");
    let why = serde_json::from_value::<Entry>(json).expect_err("the foreign entry proof rejects");
    assert!(
        why.to_string().contains("multisig"),
        "the foreign entry proof rejects at its typed decode: {why}",
    );
    // the proof at the possession name keeps the raw form: the swap to
    // the foreign bytes decodes, because the typed ingest types the
    // entry name alone
    let other = entry
        .proof_names()
        .find(|name| name.op_index().is_some())
        .cloned()
        .expect("the possession proof rides");
    let mut json = serde_json::to_value(&entry).expect("the genesis entry serializes");
    let proofs = json
        .get_mut("proofs")
        .and_then(serde_json::Value::as_object_mut)
        .expect("the proofs map rides");
    proofs
        .insert(
            String::from(other.as_str()),
            serde_json::Value::String(foreign),
        )
        .expect("the possession proof rides");
    let swapped: Entry =
        serde_json::from_value(json).expect("the foreign possession proof keeps its raw form");
    assert_eq!(swapped.proof(&other), Some(foreign_bytes));
    // the wire form rejects the same swap: the entry proof the wire
    // carries rejects at the typed decode, and the possession proof
    // keeps the raw form there too
    let base = entry.encode_without_proof(Some(&ProofName::entry()));
    // the without form carries the possession proofs alone, whose count
    // the test raises for the foreign entry proof the test inserts
    // ahead of them, whose position keeps the ascending name order
    let count_at = entry.encode_body().len();
    let raised = base[count_at] + 1;
    let mut wire = Vec::with_capacity(base.len() + 24);
    let (head, rest_part) = base.split_at(count_at + 1);
    wire.extend_from_slice(head);
    *wire.last_mut().expect("the count rides") = raised;
    let name_len =
        u64::try_from(ProofName::entry().as_str().len()).expect("the name fits the wire");
    wire.extend(name_len.encode_into());
    wire.extend_from_slice(ProofName::entry().as_str().as_bytes());
    let foreign_len = u64::try_from(foreign_bytes.len()).expect("the proof fits the wire");
    wire.extend(foreign_len.encode_into());
    wire.extend_from_slice(foreign_bytes);
    wire.extend_from_slice(rest_part);
    let why = Entry::try_decode_from(&wire[..]).expect_err("the foreign entry proof rejects");
    let PlogError::Entry(EntryError::ProofNotMultisig { name }) = why else {
        panic!("the foreign entry proof rejects with its own error: {why:?}");
    };
    assert_eq!(name, "entry");
    let sound = entry.encode_canonical();
    let (_, rest) = Entry::try_decode_from(&sound[..]).expect("the sound wire decodes");
    assert_eq!(rest.len(), 0);
}

#[test]
fn the_foreign_key_value_rejects_at_the_readable_decode() {
    let genesis = ceremony();
    let committed = committed_state(&genesis.genesis_entry);
    let (entry, fresh_public, _rotated_public) = primary_publication_entry(&genesis, &committed);
    // the untouched readable form decodes, whose updates carry the
    // public keys and the possession runs carry their proofs
    let json = serde_json::to_value(&entry).expect("the publication entry serializes");
    let round: Entry = serde_json::from_value(json.clone()).expect("the readable form decodes");
    assert_eq!(
        Vec::<u8>::from(
            &round
                .ops()
                .first()
                .and_then(|op| op.value())
                .and_then(|value| value.as_multikey().expect("the publication carries"))
                .expect("the published key carries")
        ),
        fresh_public,
    );
    // the update under /keys/ whose byte string decodes to no multikey
    // rejects at the typed decode of the reading
    let garbage = [0xde_u8, 0xad];
    let encoded = multi_base::encode(multi_base::Base::Base58Btc, garbage)
        .expect("base58btc encoding is valid");
    let mut json = json;
    let ops = json
        .get_mut("ops")
        .and_then(serde_json::Value::as_array_mut)
        .expect("the ops array rides");
    let op = ops.first_mut().expect("the publication op rides");
    let body = op.get_mut("Update").expect("the update op rides");
    *body.get_mut("value").expect("the update value rides") =
        serde_json::json!({ "Data": encoded });
    let why = serde_json::from_value::<Entry>(json).expect_err("the garbage publication rejects");
    assert!(
        why.to_string()
            .contains("carries a value that is no public multikey"),
        "the garbage publication rejects: {why}",
    );
    // the key frame at a path outside the key trees rejects the same way
    let mut json = serde_json::to_value(&entry).expect("the publication entry serializes");
    let ops = json
        .get_mut("ops")
        .and_then(serde_json::Value::as_array_mut)
        .expect("the ops array rides");
    let op = &mut ops[1];
    let body = op.get_mut("Update").expect("the rotation op rides");
    *body.get_mut("path").expect("the path rides") =
        serde_json::Value::String(String::from("/notes/note"));
    let why = serde_json::from_value::<Entry>(json).expect_err("the outside publication rejects");
    assert!(
        why.to_string()
            .contains("sits outside the /keys/ and /kem/ prefixes"),
        "the outside publication rejects: {why}",
    );
    // a delete under /keys/ rejects the same way
    let mut json = serde_json::to_value(&entry).expect("the publication entry serializes");
    let ops = json
        .get_mut("ops")
        .and_then(serde_json::Value::as_array_mut)
        .expect("the ops array rides");
    *ops.first_mut().expect("the publication op rides") =
        serde_json::json!({ "Delete": { "path": "/keys/old" } });
    let why = serde_json::from_value::<Entry>(json).expect_err("the key delete rejects");
    assert!(
        why.to_string().contains("rejects on the keys rule"),
        "the key delete rejects: {why}",
    );
}
