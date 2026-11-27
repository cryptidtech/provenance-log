// SPDX-License-Identifier: Apache-2.0

//! An unlock container preparing the run state before the verifier executes.
//!
//! The example walks the pre-log pairing the log replay drives: the unlock
//! container is an explicit prover multiproof the author seals over the
//! pending position, the executor derives the prover side of the lock's
//! framed program, the prover run absorbs and seals the run state under the
//! pairing's namespace, and the verifier run opens that state and executes
//! the program's checks. The walk prints both stages and the winning pair's
//! consumption record.

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Builder as KeyBuilder, Multikey, ViewBuilder};
use multi_proof::{Declaration, KvpValue, Multiproof, ScriptContext, SignStateGuard};
use multi_trait::Null as _;
use multi_vlad::{verifier_container, vlad};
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

/// the proposed side of the run state, from the pending entry's ops
///
/// The verifier program resolves its signature keys from the proposed side
/// of the pending entry: the map carries the entry's publishes the same way
/// the log replay's pair maps compose them.
fn proposed_side(ops: &[Op]) -> BTreeMap<String, KvpValue> {
    let mut proposed: BTreeMap<String, KvpValue> = BTreeMap::new();
    for op in ops {
        if let Op::Update(path, Value::Data(bytes)) = op {
            proposed.insert(path.to_string(), KvpValue::Bin(bytes.clone()));
        }
    }
    proposed
}

fn main() {
    let secret = author_key();
    let published = published_key(&secret);
    let vlad = vlad::Builder::default()
        .with_signing_key(&secret)
        .with_message(&verifier_container(b"example pre-log unlock run"))
        .try_build()
        .expect("the example identity builds");

    // the pending pre-log entry: a seqno-0 record with a null prev link whose
    // position composes over the null genesis link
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
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .expect("the staged entry builds");
    let update = proposal_position(&staged, &vlad, &Multihash::default())
        .expect("the pending position composes");

    // the verifier container: the canonical lock program rides its framed
    // payload, and the explicit prover container is the unlock the pairing
    // resolves
    let lock = container::first_lock(SUITE, &update.position(), "example pre-log run")
        .expect("the verifier container seals");
    let unlock = container::build_unlock(&secret, SUITE, &update.position())
        .expect("the prover container seals");
    println!(
        "containers: verifier carries {} framed program octets, prover sealed over the same position",
        lock.payload().len()
    );

    // the run context: the pre-log state resolves the signature key from the
    // proposed side the pending entry publishes, and the namespace binding
    // starts empty
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        proposed_side(&ops),
        "/".to_string(),
        Vec::from(vlad),
        update.update_content.clone(),
        Declaration::new(),
    );
    let mut guard = SignStateGuard::new();
    let outcome =
        container::run_two_stage(&unlock.proof, &lock, &update, &mut host, Some(&mut guard))
            .expect("the two-stage pairing verifies");
    println!("stage one: the derived prover run sealed its run state under {RUN_NAMESPACE:?}");
    println!("stage two: the verifier run opened that state and paired the history checkpoint");
    println!(
        "close: the unlock's proof verified for the recorded sign-message squeeze; \
        the winning pair sealed a consumption record of {} octets",
        outcome.consumed.len()
    );
}
