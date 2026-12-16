// SPDX-License-Identifier: Apache-2.0

//! Benchmarks over the canonical authorization round trip.
//!
//! The two heavy benchmarks measure the ceremony and the authorized
//! append cycle over the standing locks, whose per-iteration setup mints
//! a fresh genesis set because the depth-1 leaf budget of a standing key
//! serves exactly one signature. The remaining benchmarks measure the
//! component paths: the entry wire round trip, the log replay walk, the
//! state apply and read, and the one-time record round trip.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use multi_key::{Multikey, ViewBuilder};
use multi_trait::TryDecodeFrom as _;
use provenance_log::entry::BuildInputs;
use provenance_log::genesis::Genesis;
use provenance_log::key::Key;
use provenance_log::node::{LockAddress, NodeKind, NodeUpdate};
use provenance_log::proof::Purpose;
use provenance_log::provider::PlogProvider;
use provenance_log::value::Value;
use provenance_log::{entry, genesis, transcripts, Kvp, Log, OneTimePairs, Op, SeqNo};
use std::hint::black_box;

/// the recovery tier the setup splits: two of three shares
const THRESHOLD: usize = 2;
const SHARE_COUNT: usize = 3;

/// the counter value the staged update writes
const COUNTER_ONE: u8 = 0x2A;

/// the count of the file nodes the state benchmark fills
const NODE_COUNT: usize = 64;

/// the update op the cycle benches: one create at a top-level path,
/// whose node binds the address of the standing entry-authorization
/// lock
fn staged_op() -> Op {
    let lock = LockAddress::of_lock(&transcripts::ENTRY_AUTHORIZATION_LOCK)
        .expect("the standing lock addresses");
    Op::Update(
        Key::try_from("/counter").expect("the path builds"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Data(vec![COUNTER_ONE])),
            lock: Some(lock),
        },
    )
}

/// everything the append cycle needs to build, append, and replay one
/// authorized entry
struct CycleSetup {
    set: Genesis,
    committed: Kvp,
    proposed: Kvp,
    consumed: OneTimePairs,
    handle: Vec<u8>,
    op: Op,
}

/// the genesis set with its replay report and the staged update
///
/// The setup takes the committed state and the committed one-time record
/// from the genesis replay, and the proposed state stages the op over
/// the committed state.
fn cycle_setup() -> CycleSetup {
    let set =
        genesis::run(THRESHOLD, SHARE_COUNT, &mut rand_010::rng()).expect("the ceremony runs");
    let report = set
        .log
        .verify()
        .next()
        .expect("the walk yields the genesis report")
        .expect("the genesis verifies");
    let committed = report.state.clone();
    let consumed = report.consumed;
    let handle = primary_handle(&set.primary_key);
    let op = staged_op();
    let mut proposed = committed.clone();
    proposed.apply_op(&op).expect("the op stages cleanly");
    CycleSetup {
        set,
        committed,
        proposed,
        consumed,
        handle,
        op,
    }
}

/// the primary key handle the committed state publishes
///
/// The `/keys/primary` value carries the public Multikey wire form the
/// ceremony published, so the derived public key pins it.
fn primary_handle(primary: &Multikey) -> Vec<u8> {
    let public = ViewBuilder::new(primary)
        .conv()
        .build()
        .and_then(|view| view.to_public_key())
        .expect("the public key derives");
    Vec::from(&public)
}

/// build one authorized update entry over the staged setup, and return
/// the entry with the ceremony's log
fn build_entry(setup: CycleSetup) -> (entry::Entry, Log) {
    let CycleSetup {
        set,
        committed,
        proposed,
        consumed,
        handle,
        op,
    } = setup;
    let provider = PlogProvider::new(Purpose::EventAuthorization, vec![set.primary_key])
        .with_seed(&consumed)
        .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        authorization_lock: (*transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_prover: transcripts::entry_authorization_prover(&handle),
        publications: Vec::new(),
        genesis: false,
    };
    let built = entry::Builder::new()
        .with_vlad(&set.vlad)
        .with_seqno(&SeqNo::new(1))
        .with_prev(&set.log.head)
        .with_op(&op)
        .try_build(&committed, &proposed, &provider, &inputs)
        .expect("the update entry builds and signs");
    (built, set.log)
}

/// the two-entry log the replay benchmark walks: the genesis entry and
/// one appended authorized update
fn two_entry_log() -> Log {
    let (entry, mut log) = build_entry(cycle_setup());
    log.try_append(&entry).expect("the update entry appends");
    log
}

fn bench_genesis(c: &mut Criterion) {
    c.bench_function("genesis ceremony", |b| {
        b.iter(|| {
            let set = genesis::run(THRESHOLD, SHARE_COUNT, &mut rand_010::rng())
                .expect("the ceremony runs");
            black_box(set);
        });
    });
}

fn bench_authorized_append(c: &mut Criterion) {
    c.bench_function("authorized append cycle", |b| {
        b.iter_batched(
            cycle_setup,
            |setup| {
                let (entry, mut log) = build_entry(setup);
                log.try_append(&entry).expect("the update entry appends");
                for item in log.verify() {
                    black_box(item.expect("the two-entry log verifies"));
                }
            },
            BatchSize::PerIteration,
        );
    });
}

fn bench_entry_wire(c: &mut Criterion) {
    let (entry, _) = build_entry(cycle_setup());
    let wire = entry.encode_canonical();

    c.bench_function("entry encode", |b| {
        b.iter(|| black_box(entry.encode_canonical()));
    });

    c.bench_function("entry decode", |b| {
        b.iter(|| {
            let (decoded, rest) = entry::Entry::try_decode_from(&wire).expect("the entry decodes");
            black_box(rest);
            black_box(decoded);
        });
    });
}

fn bench_log_verify(c: &mut Criterion) {
    let log = two_entry_log();

    c.bench_function("log replay walk", |b| {
        b.iter(|| {
            for item in log.verify() {
                black_box(item.expect("the walk verifies"));
            }
        });
    });
}

fn bench_kvp(c: &mut Criterion) {
    let mut state = Kvp::new();
    let lock = LockAddress::of_lock(&transcripts::ENTRY_AUTHORIZATION_LOCK)
        .expect("the standing lock addresses");
    let folder = Op::Update(
        Key::try_from("/nodes").expect("the path builds"),
        NodeUpdate {
            kind: Some(NodeKind::Folder),
            value: None,
            lock: Some(lock.clone()),
        },
    );
    state.apply_op(&folder).expect("the op applies");
    for index in 0..NODE_COUNT {
        let path = format!("/nodes/{index}");
        let op = Op::Update(
            Key::try_from(path.as_str()).expect("the path builds"),
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Data(vec![
                    u8::try_from(index).expect("the count is one byte")
                ])),
                lock: Some(lock.clone()),
            },
        );
        state.apply_op(&op).expect("the op applies");
    }
    let read = Key::try_from("/nodes/17").expect("the path builds");
    let tail = Op::Update(
        Key::try_from("/nodes/tail").expect("the path builds"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(Value::Str("one".to_string())),
            lock: Some(lock),
        },
    );
    let material = vec![0x51_u8; 44];

    c.bench_function("kvp read", |b| {
        b.iter(|| black_box(state.get_value(&read)));
    });

    c.bench_function("kvp apply op", |b| {
        b.iter(|| {
            let mut staged = state.clone();
            staged.apply_op(&tail).expect("the op applies");
            black_box(staged);
        });
    });

    c.bench_function("kvp undo op", |b| {
        b.iter(|| {
            let mut staged = state.clone();
            staged.apply_op(&tail).expect("the op applies");
            staged
                .undo_entry()
                .expect("the undo returns the prior state");
            black_box(staged);
        });
    });

    c.bench_function("one-time record insert", |b| {
        b.iter(|| {
            let mut record = OneTimePairs::new();
            for position in 0..8u64 {
                record.insert(&material, position);
            }
            black_box(record);
        });
    });
}

fn bench_one_time_record(c: &mut Criterion) {
    let mut record = OneTimePairs::new();
    let material = vec![0x51_u8; 44];
    for position in 0..8u64 {
        record.insert(&material, position);
    }

    c.bench_function("one-time record export", |b| {
        b.iter(|| black_box(record.export()));
    });

    c.bench_function("one-time record parse", |b| {
        let wire = record.export();
        b.iter(|| black_box(OneTimePairs::parse(&wire).expect("the record parses")));
    });
}

criterion_group!(
    benches,
    bench_genesis,
    bench_authorized_append,
    bench_entry_wire,
    bench_log_verify,
    bench_kvp,
    bench_one_time_record,
);
criterion_main!(benches);
