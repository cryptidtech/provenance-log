// SPDX-License-Identifier: Apache-2.0

//! An unlock pair running the two-stage deposit handoff.
//!
//! The example walks the pre-log pairing the log replay drives: over a
//! staged pending entry's position, the lock container is a verifier
//! multiproof whose payload frames the canonical verifier program, the
//! unlock container is the explicit push-only prover multiproof the author
//! mints over that lock, the prover run resolves its pushes and records
//! the deposit table under the pairing's namespace, and the verifier run
//! opens that table and executes the program's checks. The walk prints
//! both stages and the winning pair's consumption record.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::{KvpValue, Multiproof, ScriptContext, SignStateGuard, SuppliedValues};
use multi_trait::Null as _;
use multi_vlad::Vlad;
use provenance_log::{container, entry, proposal_position, Op, SeqNo, Value, RUN_NAMESPACE};
use std::collections::BTreeMap;

/// the scheme suite the example signs and builds with
const SUITE: &str = "ml-dsa-65-v1";

/// the fixed example author key
///
/// ML-DSA expands the 32-byte seed deterministically, so the example builds
/// the same keypair and the same containers in every run.
fn author_key() -> Multikey {
    KeyBuilder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[0x11u8; 32])
        .try_build()
        .expect("the example author key builds")
}

/// the public key material the pre-log ops publish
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

/// the run state's key-value pairs, from the pending entry's publishes
///
/// The verifier program resolves its signature key from the pending
/// entry's own publishes over the pre-log state: the map carries the
/// entry's ops the same way the pairing's key-value class resolves them,
/// and it carries the entry's own authorization material at the
/// `/proofs/entry/` path the program's push step names.
fn run_state(ops: &[Op], material: &[u8]) -> BTreeMap<String, KvpValue> {
    let mut proposed: BTreeMap<String, KvpValue> = BTreeMap::new();
    for op in ops {
        if let Op::Update(path, Value::Data(bytes)) = op {
            proposed.insert(path.to_string(), KvpValue::Bin(bytes.clone()));
        }
    }
    proposed.insert(
        "/proofs/entry/".to_string(),
        KvpValue::Bin(material.to_vec()),
    );
    proposed
}

fn main() {
    let secret = author_key();
    let published = published_key(&secret);

    // the pending pre-log entry: a seqno-0 record over the null vlad with a
    // null prev link whose position composes over the null genesis link
    let ops = [
        Op::Update(
            "/vlad/key".try_into().expect("the key path builds"),
            Value::Data(published.clone()),
        ),
        Op::Update(
            "/keys/primary".try_into().expect("the key path builds"),
            Value::Data(published),
        ),
    ];
    let staged = entry::Builder::default()
        .with_vlad(&Vlad::null())
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_unlock(&Multiproof::default())
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged entry builds");
    let update = proposal_position(&staged, &Vlad::null(), &Multihash::default())
        .expect("the pending position composes");

    // the containers: the lock seals over the staged position with the
    // canonical verifier program in its framed payload, and the prover
    // container is the unlock the pairing resolves
    let lock = container::seal_lock(
        &container::canonical_verifier_program(),
        SUITE,
        &update.position(),
        None,
        Some("example pre-log run"),
    )
    .expect("the verifier container seals");
    let unlock = container::build_unlock(&secret, &lock, &update, &SuppliedValues::new())
        .expect("the prover container seals");
    println!(
        "containers: verifier carries {} framed program octets, prover sealed over the same position",
        lock.payload().len()
    );

    // the run context: the pre-log state resolves the signature key from
    // the proposed side the pending entry publishes and the pushed
    // Multisig from the mint's authorization material, and the namespace
    // binding starts empty
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        run_state(&ops, &unlock.material),
        "/".to_string(),
        update.log_vlad.clone(),
        update.update_content.clone(),
    );
    let mut guard = SignStateGuard::new();
    let outcome =
        container::run_two_stage(&unlock.unlock, &lock, &update, &mut host, Some(&mut guard))
            .expect("the two-stage pairing verifies");
    println!("stage one: the prover run deposited its pushed material under {RUN_NAMESPACE:?}");
    println!("stage two: the verifier run opened that deposit and re-traced the statement over it");
    println!(
        "close: the unlock's pushed Multisig verified for the recorded sign-message squeeze; \
        the winning pair sealed a consumption record of {} octets",
        outcome.consumed.len()
    );
}
