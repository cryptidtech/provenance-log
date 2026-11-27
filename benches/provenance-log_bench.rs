// SPDX-License-Identifier: Apache-2.0
//! Performance benchmarks for bs-provenance-log

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use multi_trait::{EncodeIntoBuffer, Null as _};
use provenance_log::entry;
use provenance_log::{log, Key, Log, Op, SeqNo, Value};
use std::hint::black_box;

#[path = "../tests/common/mod.rs"]
mod common;

use common::SUITE;
use common::{build_genesis, create_test_key, create_test_vlad};

fn create_test_entry() -> (multi_proof::Multiproof, provenance_log::Entry) {
    let ephemeral = create_test_key();
    let vlad = create_test_vlad(&ephemeral);

    let ops = [
        Op::Update("/test".try_into().unwrap(), Value::Str("value".into())),
        Op::Update(Key::try_from("/vlad/key").unwrap(), {
            let view = multi_key::ViewBuilder::new(&ephemeral)
                .conv()
                .build()
                .unwrap();
            Value::Data(Vec::from(view.to_public_key().unwrap()))
        }),
        Op::Update(Key::try_from("/keys/primary").unwrap(), {
            let view = multi_key::ViewBuilder::new(&ephemeral)
                .conv()
                .build()
                .unwrap();
            Value::Data(Vec::from(view.to_public_key().unwrap()))
        }),
    ];
    build_genesis(&vlad, &ops, &ephemeral, SUITE, "bench")
}

fn create_test_log() -> Log {
    let (first_lock, entry) = create_test_entry();
    let vlad = entry.vlad();
    log::Builder::new()
        .with_vlad(&vlad)
        .with_first_lock(&first_lock)
        .append_entry(&entry)
        .try_build()
        .unwrap()
}

fn bench_entry_creation(c: &mut Criterion) {
    let (first_lock, _) = create_test_entry();
    let ephemeral = create_test_key();
    let vlad = create_test_vlad(&ephemeral);
    let op = Op::Update("/test".try_into().unwrap(), Value::Str("value".into()));
    let op_vlad = Op::Update(Key::try_from("/vlad/key").unwrap(), {
        let view = multi_key::ViewBuilder::new(&ephemeral)
            .conv()
            .build()
            .unwrap();
        Value::Data(Vec::from(view.to_public_key().unwrap()))
    });
    let op_primary = Op::Update(Key::try_from("/keys/primary").unwrap(), {
        let view = multi_key::ViewBuilder::new(&ephemeral)
            .conv()
            .build()
            .unwrap();
        Value::Data(Vec::from(view.to_public_key().unwrap()))
    });

    // every entry carries its containers, so build the same entry shape
    // create_test_entry does
    c.bench_function("entry creation", |b| {
        b.iter(|| {
            entry::Builder::default()
                .with_vlad(black_box(&vlad))
                .with_seqno(black_box(SeqNo::FIRST))
                .with_locks(black_box(std::slice::from_ref(&first_lock)))
                .with_unlock(black_box(&multi_proof::Multiproof::null()))
                .with_ops(black_box(&[
                    op_vlad.clone(),
                    op_primary.clone(),
                    op.clone(),
                ]))
                .try_build(|_| Ok(std::collections::BTreeMap::new()))
                .unwrap()
        });
    });
}

fn bench_entry_address_computation(c: &mut Criterion) {
    let (_, entry) = create_test_entry();

    c.bench_function("address computation (cached)", |b| {
        b.iter(|| black_box(entry.address()));
    });
}

fn bench_entry_address_first_computation(c: &mut Criterion) {
    c.bench_function("address computation (first time)", |b| {
        b.iter_batched(
            || create_test_entry().1,
            |entry| black_box(entry.address()),
            BatchSize::SmallInput,
        );
    });
}

fn bench_entry_serialization(c: &mut Criterion) {
    let (_, entry) = create_test_entry();

    c.bench_function("entry serialization", |b| {
        b.iter(|| {
            let mut v = Vec::new();
            black_box(&entry).encode_into_buffer(&mut v);
        });
    });
}

fn bench_log_serialization(c: &mut Criterion) {
    let log = create_test_log();

    c.bench_function("log serialization", |b| {
        b.iter(|| {
            let mut v = Vec::new();
            black_box(&log).encode_into_buffer(&mut v);
        });
    });
}

criterion_group!(
    benches,
    bench_entry_creation,
    bench_entry_address_computation,
    bench_entry_address_first_computation,
    bench_entry_serialization,
    bench_log_serialization
);
criterion_main!(benches);
