// SPDX-License-Identifier: Apache-2.0

//! Log-foot genesis over a verifier container, seeded from a VLAD message.
//!
//! The log identity is a VLAD whose message carries the verifier container
//! form, and the identity's message seeds the genesis entry's first lock.
//! The genesis entry publishes the log's authorization key at the canonical
//! state path, the first lock carries the framed canonical verifier program,
//! and the explicit unlock container the author signs pairs with the first
//! lock through the two-stage executor run. The walk prints the identity
//! container, the sealed lock, and the replay outcome of the seeded foot.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::Multiproof;
use multi_trait::Null as _;
use multi_vlad::{verifier_container, vlad};
use provenance_log::{container, entry, log, proposal_position, Op, SeqNo, Value};
use std::collections::BTreeMap;

/// the scheme suite the example signs and builds with
const SUITE: &str = "ml-dsa-65-v1";

/// the message text the log identity carries
///
/// A UTF-8 message is the log's name in the verifier container the identity
/// carries, and the same text seeds the first lock's message.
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

    // the log identity: the VLAD signs the verifier container over the log
    // message, so the identifier commitment binds the container form and its
    // message text
    let vlad = vlad::Builder::default()
        .with_signing_key(&secret)
        .with_message(&verifier_container(LOG_MESSAGE.as_bytes()))
        .try_build()
        .expect("the log identity builds from the verifier container message");
    vlad.validate()
        .expect("the identity carries the combined container form");
    println!(
        "identity: the VLAD carries a verifier container of {} octets",
        vlad.message().len()
    );

    // stage the genesis entry over the null unlock and compose the position
    // the containers seal
    let ops = genesis_ops(&published);
    let staged = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged genesis entry builds");
    let update = proposal_position(&staged, &vlad, &Multihash::default())
        .expect("the genesis position composes");

    // the first lock, seeded from the identity message: the canonical
    // verifier program rides the framed payload, and the identity message
    // lands in the lock's comment
    let first_lock = container::first_lock(SUITE, &update.position(), LOG_MESSAGE)
        .expect("the first lock seals");
    println!(
        "first lock: {} octets, program of {} framed bytes, message {:?}",
        Vec::from(first_lock.clone()).len(),
        first_lock.payload().len(),
        first_lock.comment
    );

    // the explicit unlock container the author signs over the position
    let unlock = container::build_unlock(&secret, SUITE, &update.position())
        .expect("the genesis unlock seals");
    println!("genesis unlock: the author sealed one prover container");

    // rebuild the entry around the real containers and build the log
    let genesis = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the genesis entry rebuilds");
    let plog = log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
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
