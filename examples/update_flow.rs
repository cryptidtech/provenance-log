// SPDX-License-Identifier: Apache-2.0

//! An update flow: stage an entry, append it through the gate, replay the
//! log.
//!
//! The example builds the log from the seeded genesis of the container
//! flows, stages an update against the head entry's position, appends it
//! through the structural acceptance gate, and replays the whole log through
//! the engine's verify iterator. The appended entry rotates the
//! authorization key the log state publishes, and its proof blobs carry the
//! two-purpose evidence that path's gate duties demand: the publication pop
//! proves possession of the published key, and the context-attributed
//! authorization pop covers the path the entry affects. The replay pairs
//! every entry's unlock with the governing lock containers; the walk prints
//! the run counts, the store sizes, and the rotated key the final state
//! reads back.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::{create_key_publication_pop, Multiproof};
use multi_trait::Null as _;
use multi_vlad::{verifier_container, vlad, Vlad};
use provenance_log::{container, entry, log, proposal_position, Key, Op, SeqNo, Value};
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

/// stages one entry over the null unlock; the caller composes the position
/// from the links it passes
fn staged_entry(vlad: &Vlad, seqno: SeqNo, prev: Option<&Multihash>, ops: &[Op]) -> entry::Builder {
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(seqno)
        .with_ops(ops)
        .with_unlock(&Multiproof::null());
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder
}

fn main() {
    let author = example_key(0x07);
    let successor = example_key(0x22);
    let published = published_key(&author);
    let vlad = vlad::Builder::default()
        .with_signing_key(&author)
        .with_message(&verifier_container(b"example update flow"))
        .try_build()
        .expect("the example identity builds");

    // the genesis: publish the authorization key, seed the first lock, and
    // rebuild the entry around the real containers
    let genesis_ops = [Op::Update(
        "/keys/primary".try_into().expect("the key path builds"),
        Value::Data(published),
    )];
    let staged = staged_entry(&vlad, SeqNo::FIRST, None, &genesis_ops)
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged genesis builds");
    let update = proposal_position(&staged, &vlad, &Multihash::default())
        .expect("the genesis position composes");
    let first_lock = container::first_lock(SUITE, &update.position(), "example update flow")
        .expect("the first lock seals");
    let unlock = container::build_unlock(&author, SUITE, &update.position())
        .expect("the genesis unlock seals");
    let genesis = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&genesis_ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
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
    let evidence = BTreeMap::from([
        ("publication".to_string(), Vec::from(publication.proof)),
        ("authorization".to_string(), Vec::from(authorization.proof)),
    ]);
    let unlock = container::build_unlock(&author, SUITE, &update.position())
        .expect("the update unlock seals");
    let appended = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::new(1))
        .with_prev(&genesis_link)
        .with_ops(&update_ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(evidence.clone()))
        .expect("the update entry rebuilds");

    // build the log with the genesis and append the update through the gate
    let mut plog = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&genesis)
        .try_build()
        .expect("the log builds");
    plog.try_append(&appended)
        .expect("the update entry passes the gate and the replay");
    println!("append: entry #1 passed the structural gate and joined the head");

    // the replay: the engine's verify iterator pairs every entry's unlock
    // with the governing lock containers and applies its operations
    for result in plog.verify() {
        let (runs, entry, kvp) = result.expect("the update flow verifies");
        let want: Key = "/keys/primary".try_into().expect("the key path builds");
        println!(
            "replay: entry #{}, {} pairing runs, {} store keys",
            entry.seqno().as_u64(),
            runs,
            kvp.len()
        );
        let rotated = kvp.iter().find(|(path, _)| **path == want);
        if let Some((_, value)) = rotated {
            match value {
                Value::Data(bytes) => {
                    println!("readback: /keys/primary = {} data octets", bytes.len());
                }
                Value::Str(text) => println!("readback: /keys/primary = {text:?}"),
                Value::Nil => println!("readback: /keys/primary = nil"),
            }
        }
    }
}
