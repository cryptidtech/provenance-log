// SPDX-License-Identifier: Apache-2.0

//! One authorized update appended to a ceremonial genesis.
//!
//! The example runs the canonical genesis ceremony, takes the genesis
//! replay's state and one-time record as the site's committed state, and
//! stages one data update at `/counter`. The update entry carries the
//! standing entry-authorization lock, and the primary key signs the entry
//! challenge at its leaf 1 through the provider. The log accepts the
//! entry through `try_append`, whose replay and gate check the whole log
//! again over the committed record, and the walk prints the readbacks.
//!
//! The leaf budget closes after this signature: the primary's two-leaf
//! pool spent leaf 0 on its publication proof and leaf 1 here, so the
//! log's next authorized entry needs a key rotation first.

use multi_key::{Multikey, ViewBuilder};
use provenance_log::entry::BuildInputs;
use provenance_log::key::Key;
use provenance_log::log::ReportedEntry;
use provenance_log::node::{LockAddress, NodeKind, NodeUpdate};
use provenance_log::proof::Purpose;
use provenance_log::provider::PlogProvider;
use provenance_log::value::Value;
use provenance_log::{entry, genesis, transcripts, Kvp, Op, SeqNo};

/// the recovery tier the example splits: two of three shares
const THRESHOLD: usize = 2;
const SHARE_COUNT: usize = 3;

/// the counter value the update writes
const COUNTER_ONE: u8 = 0x2A;

fn main() {
    // the genesis: the ceremony returns the whole adopted set, whose log
    // carries the genesis entry alone
    let set =
        genesis::run(THRESHOLD, SHARE_COUNT, &mut rand_010::rng()).expect("the ceremony runs");

    // the site's committed state and its committed one-time record: the
    // replay of the genesis log grows both, and the record pins the
    // leaves the genesis proofs consumed
    let report = set
        .log
        .verify()
        .next()
        .expect("the walk yields the genesis report")
        .expect("the genesis verifies");
    let committed = report.state.clone();
    let handle = primary_handle(&report, &set.primary_key);

    // the update: one create at a top-level path, whose node binds the
    // address of the standing entry-authorization container, so the
    // counter's later changes trace back to the entry gate
    let counter_lock = LockAddress::of_lock(&transcripts::ENTRY_AUTHORIZATION_LOCK)
        .expect("the standing lock addresses");
    let op = Op::Update(
        Key::try_from("/counter").expect("the path builds"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Data(vec![COUNTER_ONE])),
            lock: Some(counter_lock),
        },
    );

    // the staging state the build provers resolve their references over:
    // the committed state plus the op, exactly the state the gate
    // replays
    let mut proposed = committed.clone();
    proposed.apply_op(&op).expect("the op stages cleanly");

    // the producing provider: it holds the primary secret at its leaf 1,
    // whose sign consumes that leaf and advances the state, so the site
    // registers a persister that files the successor state ahead of the
    // release. The example drops the successor with the scope. A real
    // site writes the state to disk before any signature leaves the
    // house.
    let provider = PlogProvider::new(Purpose::EventAuthorization, vec![set.primary_key])
        .with_seed(&report.consumed)
        .persist_with(|_successor: &Multikey| {});

    // the entry: the standing entry-authorization lock, the primary's
    // proof over the entry challenge, and the data op
    let inputs = BuildInputs {
        authorization_lock: (*transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_prover: transcripts::entry_authorization_prover(&handle),
        publications: Vec::new(),
        genesis: false,
    };
    let update_entry = entry::Builder::new()
        .with_vlad(&set.vlad)
        .with_seqno(&SeqNo::new(1))
        .with_prev(&set.log.head)
        .with_op(&op)
        .try_build(&committed, &proposed, &provider, &inputs)
        .expect("the update entry builds and signs");

    // the append: the gate re-checks the structural duties, and the
    // replay re-verifies the whole log over the committed record
    let mut log = set.log;
    log.try_append(&update_entry)
        .expect("the update entry passes the gate and the replay");
    println!("append: entry #1 joined the head");

    // the independent replay of the two-entry log, whose final state
    // carries the update
    for result in log.verify() {
        let report = result.expect("the two-entry log verifies");
        println!(
            "replay: entry #{} -> {}",
            report.entry.seqno().as_u64(),
            readback(&report.state)
        );
    }

    // the budget: the primary's two leaves are gone, so the next
    // authorized entry needs a key rotation first
    println!("budget: the primary spent its leaves on its publication proof and this entry");
}

/// the primary key handle the committed state publishes
///
/// The `/keys/primary` value is the public Multikey wire form the
/// ceremony published, so the derive check pins the handle to the state,
/// and the prover carries exactly the handle the state reads back.
fn primary_handle(report: &ReportedEntry, primary: &Multikey) -> Vec<u8> {
    let public = ViewBuilder::new(primary)
        .conv()
        .build()
        .and_then(|view| view.to_public_key())
        .expect("the public key derives from the leaf-1 state");
    let wire = Vec::from(&public);
    let published = report
        .state
        .get_value(&Key::try_from("/keys/primary").expect("the path builds"));
    match published {
        Some(Value::Data(bytes)) => {
            assert_eq!(
                bytes.as_slice(),
                wire.as_slice(),
                "the committed primary matches"
            );
        }
        Some(_) => panic!("the committed primary holds a non-data value"),
        None => panic!("the committed state carries no primary key"),
    }
    wire
}

/// the counter readback the replay prints
///
/// The state's `/counter` value reports only at the entries whose replay
/// state carries the update, and the earlier states read their step of
/// the way there.
fn readback(state: &Kvp) -> String {
    let counter = Key::try_from("/counter").expect("the path builds");
    match state.get_value(&counter) {
        Some(Value::Data(bytes)) => format!("/counter = {}", bytes[0]),
        _ => "no counter yet".to_string(),
    }
}
