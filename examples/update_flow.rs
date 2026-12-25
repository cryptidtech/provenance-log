// SPDX-License-Identifier: Apache-2.0

//! One authorized update appended behind a site genesis.
//!
//! The example mints the standing key pair of a site, seals its own
//! entry-authorization lock whose bytes value carries the primary's
//! published wire, and binds it at the root. The names the runs resolve
//! read the committed state alone, so a genesis entry cannot ride a lock
//! that references the keys the entry itself publishes: the root lock
//! embeds the signing key. The genesis entry publishes both keys with
//! their possession proofs, the assembled log replay-validates, the
//! opening ledger seeds the committed record, and the update entry
//! re-binds the root to the canonical entry-authorization lock — whose
//! references resolve over the committed keys from the next entry on —
//! while the update's own proof rides the root lock it replaces. The log
//! admits the entry through `try_append`, whose gate re-verifies the
//! whole log over the committed record, and the walk prints the
//! readbacks.
//!
//! The keys of the example are `ML-DSA` pairs minted over fixed seeds, so
//! the run is deterministic and the walks carry no one-time leaf budget.
//! The canonical genesis ceremony of [`provenance_log::genesis`] mints
//! the stateful suite whose two-leaf keys carry the budget instead; see
//! `examples/genesis.rs`.

use multi_cid::Cid;
use multi_codec::Codec;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::{Builder as ContainerBuilder, PublicValue, Reference};
use multi_trait::Null as _;
use multi_transcript::ValueIndex;
use multi_vlad::Minted;
use multi_vlad::Vlad;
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

/// the adopted site genesis, with the state the update builds from
struct Site {
    /// the assembled log, sealed to the genesis entry
    log: log::Log,
    /// the VLAD the site pins
    vlad: Vlad,
    /// the committed state the genesis replay landed
    committed: Kvp,
    /// the governing list of the genesis entry, the locks list the
    /// update's gate reads
    governing: Vec<LockBinding>,
    /// the standing root lock the genesis entry re-declares
    root_lock: Multiproof,
    /// the standing primary secret, and the published wire form its
    /// runs resolve
    primary: Multikey,
    primary_wire: Vec<u8>,
}

fn main() {
    let mut site = site_genesis();

    // the update entry: one counter op at seqno 1. The entry re-binds
    // the root to the canonical entry-authorization lock, whose
    // references resolve over the committed keys the genesis entry
    // landed, and its own proof rides the root lock it replaces
    let canonical = (*transcripts::ENTRY_AUTHORIZATION_LOCK).clone();
    let rebinding = LockBinding::canonical(vec![
        LockBinding::new(Key::default(), canonical).expect("the new root binds"),
    ])
    .expect("the single binding canonicalizes");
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
        bindings: rebinding,
        governing: site.governing.clone(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: site.primary_wire.clone(),
        genesis: false,
    };
    let provider = PlogProvider::new(
        Purpose::EventAuthorization,
        Vec::from([site.primary.clone()]),
    );
    let update_entry = entry::Builder::new()
        .with_vlad(&site.vlad)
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

/// the site genesis: the standing keys, the root binding, the VLAD, the
/// genesis entry with its proofs, and the replay that seeds the ledger
///
/// The genesis entry rides the site's own root lock, because the names
/// the runs resolve read the committed state alone: the canonical lock
/// the update re-binds to can resolve over the committed keys from the
/// next entry on.
fn site_genesis() -> Site {
    // the standing keys of the site: one `ML-DSA` pair per role, minted
    // over fixed seeds so the example prints the same addresses every run
    let primary = ml_dsa_key(1);
    let recovery = ml_dsa_key(2);
    let primary_wire = public_wire(&primary);
    let recovery_wire = public_wire(&recovery);

    // the root lock of the site: the entry-authorization shape whose
    // bytes value carries the primary's published wire, so the run needs
    // no state resolution. The verifier checks the entry proof against
    // the embedded key, and the prover binds the relative name `signer`
    // to the key handle the build selects
    let root_lock = site_root_lock(&primary_wire);
    let root_list = LockBinding::canonical(vec![
        LockBinding::new(Key::default(), root_lock.clone()).expect("the root binding binds"),
    ])
    .expect("the single binding canonicalizes");

    // the site VLAD: the combined commit over the standing lock's bytes,
    // so the genesis entry's root binding is the lock the VLAD carries
    let Minted { vlad, commit } = provenance_log::wire::vlad_builder()
        .with_signing_key(&primary)
        .with_message(&provenance_log::wire::vlad_message_bytes(&root_lock))
        .try_build()
        .expect("the site VLAD builds");

    // the genesis ops: the two key publications
    let ops = Vec::from([
        key_op("/keys/primary", &primary_wire),
        key_op("/keys/recovery", &recovery_wire),
    ]);
    let mut proposed = Kvp::new();
    for op in &ops {
        proposed.apply_op(op).expect("the genesis op applies");
    }

    // the genesis build: the possession proof of every published key,
    // then the entry-authorization proof, whose prover binds the
    // relative name `signer` to the primary's published wire
    let inputs = BuildInputs {
        bindings: root_list,
        governing: Vec::new(),
        op_signers: Vec::from([Some(primary_wire.clone()), Some(recovery_wire)]),
        change_signers: BTreeMap::new(),
        entry_proof: None,
        authorization_lock: root_lock.clone(),
        authorization_signer: primary_wire.clone(),
        genesis: true,
    };
    let provider = PlogProvider::new(
        Purpose::EventAuthorization,
        Vec::from([primary.clone(), recovery]),
    );
    let genesis_entry = entry::Builder::new()
        .with_vlad(&vlad)
        .with_vlad_commit(&commit)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &provider, &inputs)
        .expect("the genesis entry builds");
    drop(provider);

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
    log.consumed_one_time = consumed.export();
    println!("ledger: the opening record seeds the committed log");

    let governing = genesis_entry.locks().to_vec();
    Site {
        log,
        vlad,
        committed,
        governing,
        root_lock,
        primary,
        primary_wire,
    }
}

/// the root lock of the site: the entry-authorization shape whose bytes
/// value carries the primary's published wire
///
/// The verifier checks the entry proof against the embedded key, and the
/// prover binds the relative name `signer` to the key handle the build
/// selects.
fn site_root_lock(primary_wire: &[u8]) -> Multiproof {
    ContainerBuilder::engine(Purpose::EventAuthorization, Family::Signature)
        .public_values(Vec::from([
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            bytes_value(primary_wire),
            reference("signer"),
        ]))
        .verifier(Vec::from([
            push(1),
            push(2),
            push(3),
            absorb(),
            push(4),
            squeeze(),
            push(5),
            check_detached(),
        ]))
        .prover(Vec::from([
            push(2),
            push(3),
            absorb(),
            push(4),
            squeeze(),
            push(6),
            sign(),
        ]))
        .try_build()
        .expect("the site lock builds")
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
