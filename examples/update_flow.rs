// SPDX-License-Identifier: Apache-2.0

//! One authorized update appended behind a site genesis.
//!
//! The example runs the genesis model of the release: an ephemeral
//! merkle-Lamport key of one depth-one pool mints the identity commit of
//! the VLAD over the canonical verifier-only genesis lock, whose leaf
//! one signs the detached genesis proof, and the genesis entry binds the
//! standing entry-authorization lock at the root and the standing
//! key-publication lock at `/keys`. A foreign root lock would approve
//! its own installation, so the genesis entry binds the standing lock
//! the transcript fixes, and the names the runs resolve read the
//! committed state the entry lands.
//!
//! The genesis entry publishes both standing keys with their possession
//! proofs, the assembled log replay-validates, and the opening ledger
//! seeds the committed record. The update entry carries the CID of the
//! log VLAD in its slot, above the genesis entry, and its proof rides
//! the root binding whose references resolve over the committed keys.
//! The log admits the entry through `try_append`, whose gate
//! re-verifies the whole log over the committed record, and the walk
//! prints the readbacks and the `/vlad` resolution the later entries
//! carry.
//!
//! The update keys of the example are `ML-DSA` pairs minted over fixed
//! seeds, so the run prints the same addresses every run and the walks
//! carry no one-time leaf budget beyond the two leaves the identity
//! commit and the genesis proof spend. The canonical genesis ceremony
//! of [`provenance_log::genesis`] mints the full threshold ceremony;
//! see `examples/genesis.rs`.

use multi_cid::Cid;
use multi_codec::Codec;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::{Builder as ContainerBuilder, PublicValue, Reference};
use multi_trait::{EncodeInto as _, Null as _};
use multi_transcript::ValueIndex;
use multi_vlad::Builder as VladBuilder;
use provenance_log::entry::BuildInputs;
use provenance_log::key::Key;
use provenance_log::lock::LockBinding;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::{Family, Multiproof, Purpose};
use provenance_log::provider::PlogProvider;
use provenance_log::value::Value;
use provenance_log::{LockInstruction, Op, SeqNo, entry, log, transcripts};
use std::collections::BTreeMap;

/// the counter value the update writes
const COUNTER_ONE: u8 = 0x2A;

/// the seed of the ephemeral identity key, fixed so the run prints the
/// same addresses every run
const EPHEMERAL_SEED: u64 = 0x70_6c_6f_67;

/// the adopted site genesis, with the state the update builds from
struct Site {
    /// the assembled log, sealed to the genesis entry
    log: log::Log,
    /// the committed state the genesis replay landed
    committed: Kvp,
    /// the governing list of the genesis entry, the locks list the
    /// update's gate reads
    governing: Vec<LockBinding>,
    /// the standing primary secret, and the published wire form its
    /// runs resolve
    primary: Multikey,
    primary_wire: Vec<u8>,
    /// the CID of the VLAD the rule pins, the slot every later entry
    /// carries
    rule_cid: Cid,
}

fn main() {
    let mut site = site_genesis();

    // the update entry: one counter op at seqno 1, whose slot carries
    // the CID of the log VLAD and whose proof rides the standing root
    // lock, whose references resolve over the committed keys the
    // genesis entry landed
    println!("=== the update ===");
    let op = key_op("/counter", &[COUNTER_ONE]);
    let mut update_state = site.committed.clone();
    update_state.apply_op(&op).expect("the counter op applies");
    let seqno = SeqNo::new(1);
    // seqno 1 links back to the genesis entry, so the lipmaa link names
    // the genesis address, too
    let lipmaa = if seqno.is_lipmaa() {
        site.log.foot.clone()
    } else {
        Cid::null()
    };
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: site.governing.clone(),
        governing: site.governing.clone(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        authorization_lock: (*transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: site.primary_wire.clone(),
        genesis: false,
    };
    let provider = PlogProvider::new(
        Purpose::EventAuthorization,
        Vec::from([site.primary.clone()]),
    );
    let update_entry = entry::Builder::new()
        .with_vlad_cid(&site.rule_cid)
        .with_seqno(&seqno)
        .with_prev(&site.log.head)
        .with_lipmaa(&lipmaa)
        .with_op(&op)
        .try_build(&site.committed, &update_state, &provider, &inputs)
        .expect("the update entry builds and signs");
    drop(provider);

    // the append: the gate re-checks the structural duties, and the
    // replay re-verifies the whole log over the committed record
    site.log
        .try_append(&update_entry)
        .expect("the update entry passes the gate and the replay");
    println!("append: entry #1 joined the head");
    let slot_bytes = site.rule_cid.encode_into();
    let slot_hex: String = slot_bytes
        .iter()
        .fold(String::new(), |out, byte| out + &format!("{byte:02x}"));
    println!("replay: the slot of every later entry carries /vlad = 0x{slot_hex}");

    println!("=== the two-entry replay ===");
    for result in site.log.verify() {
        let report = result.expect("the two-entry log verifies");
        println!(
            "replay: entry #{} -> {}",
            report.entry.seqno().as_u64(),
            readback(&report.state),
        );
    }
}

/// the site genesis: the standing keys, the standing bindings, the
/// identity commit the ephemeral leaf mints, the genesis entry with its
/// proofs, and the replay that seeds the ledger
///
/// The VLAD the site pins signs over the canonical verifier-only
/// genesis lock of the ephemeral key, exactly as the ceremony orders
/// it: the combined commit rides leaf zero, the detached genesis proof
/// rides leaf one, and the ephemeral secret drops after the two
/// signatures.
fn site_genesis() -> Site {
    // the standing keys of the site: one `ML-DSA` pair per role, minted
    // over fixed seeds so the example prints the same addresses every run
    let primary = ml_dsa_key(1);
    let recovery = ml_dsa_key(2);
    let primary_wire = public_wire(&primary);
    let recovery_wire = public_wire(&recovery);

    // the ephemeral identity key of the genesis model, minted over one
    // fixed seed with depth one
    let ephemeral = merkle_lamport_key(EPHEMERAL_SEED);
    let ephemeral_public = public_wire(&ephemeral);
    let genesis_container =
        transcripts::genesis_lock(&ephemeral_public).expect("the canonical genesis lock builds");
    let (minted, leaf_one) = VladBuilder::default()
        .with_signing_key(&ephemeral)
        .with_message(&provenance_log::wire::vlad_message_bytes(
            &genesis_container,
        ))
        .try_build_advance()
        .expect("the site VLAD builds");
    let vlad = minted.vlad;
    let commit = Vec::from(&minted.commit);

    // the genesis ops: the two key publications
    let ops = Vec::from([
        key_op("/keys/primary", &primary_wire),
        key_op("/keys/recovery", &recovery_wire),
    ]);
    let mut proposed = Kvp::new();
    for op in &ops {
        proposed.apply_op(op).expect("the genesis op applies");
    }

    // the binding set the genesis binds: the standing entry-authorization
    // lock at the root, whose content address the rule fixes, and the
    // standing key-publication lock at /keys, whose runs prove the
    // possession of every published key
    let bindings = LockBinding::canonical(vec![
        LockBinding::new(
            Key::default(),
            (*transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        )
        .expect("the root binding binds"),
        LockBinding::new(
            Key::try_from("/keys/").expect("the keys path parses"),
            (*transcripts::KEY_PUBLICATION_LOCK).clone(),
        )
        .expect("the keys binding binds"),
    ])
    .expect("the binding pair canonicalizes");

    // the genesis build: the possession proof of every published key
    // through the /keys lock, then the genesis proof, whose prover twin
    // of the ephemeral container the leaf-one state signs
    let inputs = BuildInputs {
        vlad_commit: Some(commit),
        bindings,
        governing: Vec::new(),
        op_signers: Vec::from([Some(primary_wire.clone()), Some(recovery_wire)]),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        authorization_lock: genesis_prover_twin(&ephemeral_public),
        authorization_signer: ephemeral_public.clone(),
        genesis: true,
    };
    let provider = PlogProvider::new(
        Purpose::EventAuthorization,
        Vec::from([primary.clone(), recovery, leaf_one]),
    )
    // the ephemeral merkle leaves are one-time keys: every signature
    // advances the key, whose successor the persist channel records
    .persist_with(|_successor: &Multikey| {});
    let genesis_entry = entry::Builder::new()
        .with_vlad(&vlad)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &provider, &inputs)
        .expect("the genesis entry builds");
    drop(provider);
    drop(ephemeral);

    // the assembled log, whose replay seeds the opening ledger: every
    // one-time position the proofs spent rejects a later replay
    let mut log = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&genesis_entry)
        .try_build()
        .expect("the site log builds");
    let mut consumed = OneTimePairs::new();
    let mut committed = proposed;
    println!("=== the site genesis ===");
    for result in log.verify() {
        let report = result.expect("the genesis log verifies");
        committed = report.state.clone();
        consumed.merge(&report.consumed);
        println!(
            "replay: entry #{}, {} check(s), {}",
            report.entry.seqno().as_u64(),
            report.count.as_u32(),
            readback(&report.state),
        );
    }
    log.consumed_one_time = consumed.export().expect("the consumed record exports");
    println!("ledger: the opening record seeds the committed log");

    let governing = genesis_entry.locks().to_vec();
    let rule_cid = vlad
        .cid(rule_digest_codec())
        .expect("the rule CID of the site VLAD mints");
    Site {
        log,
        committed,
        governing,
        primary,
        primary_wire,
        rule_cid,
    }
}

/// the prover twin of the canonical genesis lock, whose run the genesis
/// proof of the build signs
///
/// The verifier checks the detached genesis proof over the entry the
/// run carries, and the prover signs the squeezed challenge with the
/// handle the run selects, the public form of the ephemeral key.
fn genesis_prover_twin(ephemeral_public: &[u8]) -> Multiproof {
    ContainerBuilder::engine(Purpose::EventAuthorization, Family::Signature)
        .public_values(Vec::from([
            bytes_value(ephemeral_public),
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("signer"),
        ]))
        .verifier(Vec::from([
            push(2),
            push(3),
            push(4),
            absorb(),
            push(5),
            squeeze(),
            push(1),
            check_detached(),
        ]))
        .prover(Vec::from([
            push(3),
            push(4),
            absorb(),
            push(5),
            squeeze(),
            push(6),
            sign(),
        ]))
        .try_build()
        .expect("the genesis prover twin builds")
}

/// the merkle-Lamport key the genesis model holds the VLAD slot to,
/// minted over one fixed seed with depth one
///
/// The BLAKE3-512 row serves the standard build, and the SHA2-512 row
/// serves the `fips` build, because the slot gate of the genesis model
/// runs in every build.
fn merkle_lamport_key(seed: u64) -> Multikey {
    use rand_010::SeedableRng as _;
    #[cfg(not(feature = "fips"))]
    let codec = Codec::LamportMerkleBlake3512Priv;
    #[cfg(feature = "fips")]
    let codec = Codec::LamportMerkleSha2512Priv;
    let mut rng = rand_010::rngs::StdRng::seed_from_u64(seed);
    KeyBuilder::new_from_random_bytes_with_depth(codec, 1, &mut rng)
        .expect("the identity key builder stages")
        .try_build()
        .expect("the identity key mints")
}

/// the digest codec the commit-digest rule pins, BLAKE3 in the standard
/// build and SHA2-512 under `fips`
const fn rule_digest_codec() -> Codec {
    #[cfg(feature = "fips")]
    {
        Codec::Sha2512
    }
    #[cfg(not(feature = "fips"))]
    {
        Codec::Blake3
    }
}

/// one `ML-DSA` key over one fixed byte seed
fn ml_dsa_key(seed: u8) -> Multikey {
    KeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[seed; 32])
        .try_build()
        .expect("the example key mints")
}

/// the canonical public-key bytes one secret key derives
fn public_wire(secret: &Multikey) -> Vec<u8> {
    let public = ViewBuilder::new(secret)
        .conv()
        .build()
        .expect("the public key view dispatches")
        .to_public_key()
        .expect("the public key derives");
    Vec::from(&public)
}

/// the op that publishes one name with binary data
fn key_op(path: &str, bytes: &[u8]) -> Op {
    Op::Update(
        Key::try_from(path).expect("the example path parses as a key path"),
        Value::Data(bytes.to_vec()),
    )
}

/// the readback the replay prints
fn readback(state: &Kvp) -> String {
    let counter = Key::try_from("/counter").expect("the path builds");
    match state.get_value(&counter) {
        Some(Value::Data(bytes)) => format!("/counter = {}", bytes[0]),
        _ => "/counter = no value".to_string(),
    }
}

/// one byte-string public value
fn bytes_value(bytes: &[u8]) -> PublicValue {
    PublicValue::Bytes(bytes.to_vec())
}

/// one reference public value
fn reference(name: &str) -> PublicValue {
    PublicValue::Reference(Reference::new(name.to_owned()).expect("the reference name fits"))
}

/// one `push` of a public value
const fn push(index: u32) -> LockInstruction {
    LockInstruction::Push(ValueIndex::new(index))
}

/// one `absorb` of the stacked label and data
const fn absorb() -> LockInstruction {
    LockInstruction::Absorb
}

/// one 64-octet `squeeze` under the stacked label
const fn squeeze() -> LockInstruction {
    LockInstruction::Squeeze
}

/// one detached-signature check
const fn check_detached() -> LockInstruction {
    LockInstruction::CheckDetachedSignature
}

/// one `sign` of the stacked challenge over the stacked handle
const fn sign() -> LockInstruction {
    LockInstruction::Sign
}
