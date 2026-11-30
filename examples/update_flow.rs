// SPDX-License-Identifier: Apache-2.0

//! An update flow: stage an entry, append it through the gate, replay the
//! log.
//!
//! The example mints the log's VLAD over its canonical root lock, builds
//! the genesis from the container the VLAD signs, stages an update against
//! the head entry's position, appends it through the structural acceptance
//! gate, and replays the whole log through the log's verify iterator.
//! The appended entry rotates the authorization key the log state
//! publishes, and its proof blobs carry the evidence that path's gate
//! duties demand: the publication pop proves possession of the published
//! key, the context-attributed authorization pop covers the path the entry
//! affects, and the entry's own authorization material rides at the
//! `entry/` name through the mint the entry's unlock field carries. The
//! replay pairs every entry's unlock with the governing lock containers;
//! the walk prints the run counts, the store sizes, and the rotated key
//! the final state reads back.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::{create_key_publication_pop, Multiproof, SuppliedValues};
use multi_trait::Null as _;
use multi_vlad::{vlad, Vlad};
use provenance_log::{container, entry, log, proposal_position, Key, Kvp, Op, SeqNo, Value};
use std::collections::BTreeMap;

/// the scheme suite the example signs and builds with
const SUITE: &str = "ml-dsa-65-v1";

/// a fixed example author key
///
/// ML-DSA expands the 32-byte seed deterministically, so the example builds
/// the same keypair and the same containers in every run. ML-DSA signs
/// statelessly, so no entry's containers consume one-time state.
fn example_key(seed: u8) -> Multikey {
    KeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[seed; 32])
        .try_build()
        .expect("the example key builds")
}

/// the public key material an update op publishes
fn published_key(secret: &Multikey) -> Vec<u8> {
    Vec::from(
        ViewBuilder::new(secret)
            .conv()
            .build()
            .expect("the conversion view builds")
            .to_public_key()
            .expect("the public key derives from the secret key"),
    )
}

/// stages one entry over a placeholder unlock; the caller composes the
/// position from the links it passes
fn staged_entry(vlad: &Vlad, seqno: SeqNo, prev: Option<&Multihash>, ops: &[Op]) -> entry::Builder {
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(seqno)
        .with_ops(ops)
        .with_unlock(&Multiproof::default());
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder
}

fn main() {
    let author = example_key(0x07);
    let successor = example_key(0x22);
    let published = published_key(&author);

    // the log identity: a throwaway seqno-0 position composes over the null
    // vlad, the canonical root lock seals over it with the log's message as
    // the lock comment, and the vlad mint signs the container bytes as its
    // identity commit message
    let seed = entry::Builder::default()
        .with_vlad(&Vlad::null())
        .with_seqno(SeqNo::FIRST)
        .with_ops(&[])
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged seed entry builds");
    let seed_position = proposal_position(&seed, &Vlad::null(), &Multihash::default())
        .expect("the seed position composes");
    let root_lock = container::seal_lock(
        &container::canonical_verifier_program(),
        SUITE,
        &seed_position.position(),
        None,
        Some("example update flow"),
    )
    .expect("the canonical root lock seals");
    let vlad = vlad::Builder::default()
        .with_signing_key(&author)
        .with_message(&Vec::from(root_lock))
        .try_build()
        .expect("the example identity builds");
    let first_lock = container::first_lock(&vlad).expect("the first lock reads back");

    // the genesis: publish the authorization key, mint the unlock over the
    // governing first lock, and rebuild the entry around the mint
    let genesis_ops = [Op::Update(
        "/keys/primary".try_into().expect("the key path builds"),
        Value::Data(published),
    )];
    let staged = staged_entry(&vlad, SeqNo::FIRST, None, &genesis_ops)
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged genesis builds");
    let update = proposal_position(&staged, &vlad, &Multihash::default())
        .expect("the genesis position composes");
    let genesis_unlock =
        container::build_unlock(&author, &first_lock, &update, &SuppliedValues::new())
            .expect("the genesis unlock seals");
    let genesis = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&genesis_ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&genesis_unlock.unlock)
        .try_build(|_| {
            Ok(BTreeMap::from([(
                "entry/".to_string(),
                genesis_unlock.material.clone(),
            )]))
        })
        .expect("the genesis entry rebuilds");
    let genesis_link = genesis.address();

    // the update: the appended entry publishes the successor's key on the
    // canonical authorization path, and the still-current key signs the
    // entry's unlock
    let update_ops = [Op::Update(
        "/keys/primary".try_into().expect("the key path builds"),
        Value::Data(published_key(&successor)),
    )];
    let staged = staged_entry(&vlad, SeqNo::new(1), Some(&genesis_link), &update_ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged update builds");
    let update =
        proposal_position(&staged, &vlad, &genesis_link).expect("the update position composes");

    // the per-path evidence the appended entry carries: the publication pop
    // proves possession of the published key, and the context-attributed
    // authorization pop covers the path the entry affects
    let path = update.published_path.as_str();
    let publication =
        create_key_publication_pop(&successor, SUITE, path.as_bytes(), &update.position())
            .expect("the publication pop builds");
    let authorization =
        container::path_authorization_pop(&successor, SUITE, &update.position(), path)
            .expect("the authorization pop builds");

    // the unlock mint over the governing first lock: the mint returns the
    // prover container the entry's unlock field carries and the detached
    // authorization material the proofs map carries at the `entry/` name
    let mint = container::build_unlock(&author, &first_lock, &update, &SuppliedValues::new())
        .expect("the update unlock seals");
    let evidence = BTreeMap::from([
        ("entry/".to_string(), mint.material.clone()),
        ("publication".to_string(), Vec::from(publication.proof)),
        ("authorization".to_string(), Vec::from(authorization.proof)),
    ]);
    let appended = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(1))
        .with_prev(&genesis_link)
        .with_ops(&update_ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&mint.unlock)
        .try_build(|_| Ok(evidence.clone()))
        .expect("the update entry rebuilds");

    // build the log with the genesis and append the update through the gate
    let mut plog = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&genesis)
        .try_build()
        .expect("the log builds");
    plog.try_append(&appended)
        .expect("the update entry passes the gate and the replay");
    println!("append: entry #1 passed the structural gate and joined the head");

    // the replay: the log's verify iterator pairs every entry's unlock
    // with the governing lock containers and applies its operations
    replay(&plog);
}

/// the appended log's verification replay the example prints
///
/// The replay pairs every entry's unlock with the governing lock
/// containers, applies the entries' operations, and prints one summary per
/// entry and the rotated key's readback.
fn replay(plog: &provenance_log::Log) {
    for result in plog.verify() {
        let (runs, entry, kvp) = result.expect("the update flow verifies");
        println!(
            "replay: entry #{}, {} pairing runs, {} store keys",
            entry.seqno().as_u64(),
            runs,
            kvp.len()
        );
        readback(&kvp, "/keys/primary");
    }
}

/// the appended key's readback the replay prints
///
/// The rotation's proof is the published value the replayed state carries
/// at the rotated path: the prints name the value kind the log serves.
fn readback(kvp: &Kvp<'_>, path: &str) {
    let want = Key::try_from(path).expect("the key path builds");
    let rotated = kvp.iter().find(|(key, _)| **key == want);
    if let Some((_, value)) = rotated {
        match value {
            Value::Data(bytes) => {
                println!("readback: {path} = {} data octets", bytes.len());
            }
            Value::Str(text) => println!("readback: {path} = {text:?}"),
            Value::Nil => println!("readback: {path} = nil"),
        }
    }
}
