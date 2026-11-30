// SPDX-License-Identifier: Apache-2.0

//! Log-foot genesis over a verifier container, seeded from a VLAD message.
//!
//! The log identity is a VLAD whose message is a verifier container: a
//! throwaway seqno-0 position composes over the null VLAD, the canonical
//! root lock seals over it with the log's message as the lock comment, and
//! the VLAD mint signs the container bytes as the identity commit. The
//! first lock reads back from the identity message, the genesis entry
//! publishes the log's authorization key at the canonical state path, and
//! the unlock container the author mints pairs with the first lock through
//! the two-stage executor run. The walk prints the identity container, the
//! sealed lock, and the replay outcome of the seeded foot.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::{Multiproof, SuppliedValues};
use multi_trait::Null as _;
use multi_vlad::{vlad, Vlad};
use provenance_log::{container, entry, log, proposal_position, Op, SeqNo, Value};
use std::collections::BTreeMap;

/// the scheme suite the example signs and builds with
const SUITE: &str = "ml-dsa-65-v1";

/// the message text the log identity carries
///
/// A UTF-8 message names the log in the first-lock container's comment, so
/// the identity commit and the lock the pairing runs carry the same text.
const LOG_MESSAGE: &str = "example log-foot genesis";

/// the fixed example author key
///
/// ML-DSA expands the 32-byte seed deterministically, so the example builds
/// the same keypair and the same containers in every run.
fn author_key() -> Multikey {
    KeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x07u8; 32])
        .try_build()
        .expect("the example author key builds")
}

/// the public key material the log's genesis ops publish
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

/// the genesis ops of the example log
///
/// The two key ops are the same publishes every log's genesis carries: the
/// log identity's key path and the canonical authorization key the lock
/// programs resolve their signature keys from.
fn genesis_ops(published: &[u8]) -> [Op; 2] {
    [
        Op::Update(
            "/vlad/key".try_into().expect("the key path builds"),
            Value::Data(published.to_vec()),
        ),
        Op::Update(
            "/keys/primary".try_into().expect("the key path builds"),
            Value::Data(published.to_vec()),
        ),
    ]
}

fn main() {
    let secret = author_key();
    let published = published_key(&secret);

    // the log identity: a throwaway seqno-0 position composes over the null
    // VLAD, the canonical root lock seals over it, and the VLAD mint signs
    // the container bytes as its identity commit message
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
        Some(LOG_MESSAGE),
    )
    .expect("the canonical root lock seals");
    let vlad = vlad::Builder::default()
        .with_signing_key(&secret)
        .with_message(&Vec::from(root_lock))
        .try_build()
        .expect("the log identity builds from the first-lock message");
    vlad.validate()
        .expect("the identity carries the combined container form");
    println!(
        "identity: the VLAD signs a verifier container of {} octets",
        vlad.message().len()
    );

    // the first lock, read back from the identity message: the container
    // the pairing runs for the log's first entry is the container the VLAD
    // signed, byte for byte
    let first_lock = container::first_lock(&vlad).expect("the first lock reads back");
    println!(
        "first lock: {} octets, program of {} framed bytes, comment {:?}",
        Vec::from(first_lock.clone()).len(),
        first_lock.payload().len(),
        first_lock.comment
    );

    // stage the genesis entry over a placeholder unlock and compose the
    // position the containers seal
    let ops = genesis_ops(&published);
    let staged = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged genesis entry builds");
    let update = proposal_position(&staged, &vlad, &Multihash::default())
        .expect("the genesis position composes");

    // the explicit unlock container the author mints over the governing
    // first lock: the mint returns the detached authorization material too
    let unlock = container::build_unlock(&secret, &first_lock, &update, &SuppliedValues::new())
        .expect("the genesis unlock seals");
    println!("genesis unlock: the author sealed one prover container");

    // rebuild the entry around the real containers: the proofs map carries
    // the mint's authorization material at the `entry/` name
    let genesis = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&unlock.unlock)
        .try_build(|_| {
            Ok(BTreeMap::from([(
                "entry/".to_string(),
                unlock.material.clone(),
            )]))
        })
        .expect("the genesis entry rebuilds");
    let plog = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&genesis)
        .try_build()
        .expect("the log builds with its seeded foot");
    println!("log foot: the genesis entry's link is the head and foot of the log");

    // the replay runs the genesis pairing the seeded first lock governs: the
    // first verifying lock wins, and the entry joins the state
    for result in plog.verify() {
        match result {
            Ok((runs, entry, _)) => {
                println!(
                    "replay: entry #{}, foot verified with {} pairing runs",
                    entry.seqno().as_u64(),
                    runs
                );
            }
            Err(err) => {
                eprintln!("replay: the seeded foot failed ({err})");
                std::process::exit(1);
            }
        }
    }
}
