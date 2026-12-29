// SPDX-License-Identifier: Apache-2.0

//! Benchmarks over the canonical authorization round trip.
//!
//! The two heavy benchmarks measure the ceremony and the authorized
//! append cycle over the standing locks, whose per-iteration setup mints
//! a fresh genesis set because the depth-1 leaf budget of a standing key
//! serves exactly one signature. The entry the cycle builds and the
//! entries the verify benches walk rotate the standing primary key,
//! whose fresh successor the primary rule holds every primary-authorized
//! entry to. The remaining benchmarks measure the component paths: the
//! entry wire round trip, the log replay walk, the state apply and
//! read, and the one-time record round trip. The verify scale group
//! walks a primary-rotating chain of one thousand and ten thousand
//! entries, whose setup mints a fresh key per entry for the same leaf
//! budget, and measures the full verify pass of the log.

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use multi_cid::Cid;
use multi_codec::Codec;
use multi_key::{Multikey, ViewBuilder};
use multi_trait::{Null as _, TryDecodeFrom as _};
use provenance_log::entry::BuildInputs;
use provenance_log::genesis::Genesis;
use provenance_log::key::Key;
use provenance_log::log::Builder as LogBuilder;
use provenance_log::proof::Purpose;
use provenance_log::provider::PlogProvider;
use provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK;
use provenance_log::value::Value;
use provenance_log::{Kvp, Log, OneTimePairs, Op, SeqNo, entry, genesis};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// the recovery tier the setup splits: two of three shares
const THRESHOLD: usize = 2;
const SHARE_COUNT: usize = 3;

/// the CID of the VLAD the entry rule pins, computed from one VLAD
///
/// The later entries the benches append carry this CID in their slot:
/// `CIDv1` over the vlad sigil, whose digest rides the commit-digest
/// codec of the build, BLAKE3 in the standard build and SHA2-512 under
/// `fips`.
///
/// # Panics
///
/// Panics when the rule CID of a well formed VLAD rejects: the setup
/// treats the ceremony vlad as sound.
fn rule_vlad_cid(vlad: &multi_vlad::Vlad) -> Cid {
    #[cfg(feature = "fips")]
    let codec = Codec::Sha2512;
    #[cfg(not(feature = "fips"))]
    let codec = Codec::Blake3;
    vlad.cid(codec).expect("the rule VLAD CID mints")
}

/// the count of the paths the state benchmark fills
const NODE_COUNT: usize = 64;

/// the entry count of the small chain the verify benchmark walks
const CHAIN_ONE_K: usize = 1_000;

/// the entry count of the large chain the verify benchmark walks
const CHAIN_TEN_K: usize = 10_000;

/// the standing published path of the primary key the chain rotates
const PRIMARY_PATH: &str = "/keys/primary";

/// everything the append cycle needs to build, append, and replay one
/// authorized entry
struct CycleSetup {
    set: Genesis,
    committed: Kvp,
    fresh: Multikey,
}

/// the genesis set with its replay state and the staged rotation
///
/// The setup takes the committed state from the genesis replay, and the
/// fresh key whose possession proof the cycle's entry rides.
fn cycle_setup() -> CycleSetup {
    let set =
        genesis::run(THRESHOLD, SHARE_COUNT, &mut rand_010::rng()).expect("the ceremony runs");
    let committed = set
        .log
        .verify()
        .next()
        .expect("the walk yields the genesis report")
        .expect("the genesis verifies")
        .state;
    let fresh = chain_key();
    CycleSetup {
        set,
        committed,
        fresh,
    }
}

/// the public-key wire form one chain key derives
///
/// # Panics
///
/// Panics when the public view dispatch fails, which the benches treat
/// as a fixture defect.
#[must_use]
fn chain_public(key: &Multikey) -> Vec<u8> {
    let public = ViewBuilder::new(key)
        .conv()
        .build()
        .expect("the public key view dispatches")
        .to_public_key()
        .expect("the public key derives");
    Vec::from(&public)
}

/// mints one depth-one merkle key of the build's genesis suite
///
/// The chain's primary keys ride the rotation rule, which holds the
/// fresh successor to the public codec of the ceremony suite the build
/// mints its standing keys over: the BLAKE3-512 row in the standard
/// build, the SHA2-512 row under `fips`.
///
/// # Panics
///
/// Panics when the key builder or the key mint reject, which the
/// benches treat as a fixture defect.
#[must_use]
fn chain_key() -> Multikey {
    #[cfg(not(feature = "fips"))]
    let codec = Codec::LamportMerkleBlake3512Priv;
    #[cfg(feature = "fips")]
    let codec = Codec::LamportMerkleSha2512Priv;
    multi_key::Builder::new_from_random_bytes_with_depth(codec, 1, &mut rand_010::rng())
        .expect("the chain key builder stages")
        .try_build()
        .expect("the chain key mints")
}

/// the link pair of one chain step: the head link of the prefix, and
/// the lipmaa link of a lipmaa position, or the null CID elsewhere
fn chain_links(links: &BTreeMap<u64, Cid>, seq: SeqNo) -> (Cid, Cid) {
    let prev = links
        .values()
        .next_back()
        .cloned()
        .unwrap_or_else(Cid::null);
    let lipmaa = if seq.is_lipmaa() {
        links
            .get(&seq.lipmaa().as_u64())
            .cloned()
            .unwrap_or_else(Cid::null)
    } else {
        Cid::null()
    };
    (prev, lipmaa)
}

/// the entry of one primary-rotating step of the chain
///
/// The step builds one entry over the links the prefix fixes, whose op
/// rotates the standing primary key through its possession proof, and
/// whose entry proof the chain's advanced key signs. The possession
/// sign leaves the successor state of the fresh key, which the next
/// step's entry proof rides, and the returned state is the committed
/// state the entry's ops leave.
///
/// # Panics
///
/// Panics when a well formed step rejects: the benches treat the chain
/// flow as sound.
#[must_use]
fn rotating_entry(
    links: &BTreeMap<u64, Cid>,
    set: &Genesis,
    committed: &Kvp,
    authorizer: &Multikey,
    fresh: Multikey,
    seq: SeqNo,
) -> (entry::Entry, Kvp, Multikey) {
    let (prev, lipmaa) = chain_links(links, seq);
    let fresh_public = chain_public(&fresh);
    let ops = vec![Op::Update(
        Key::try_from(PRIMARY_PATH).expect("the path builds"),
        Value::Data(fresh_public.clone()),
    )];
    let mut proposed = committed.clone();
    for op in &ops {
        proposed.apply_op(op).expect("the rotation op stages");
    }
    let bindings = set.genesis_entry.locks().to_vec();
    let next: Arc<Mutex<Option<Multikey>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&next);
    let watched = fresh_public.clone();
    let provider = PlogProvider::new(
        Purpose::EventAuthorization,
        Vec::from([authorizer.clone(), fresh]),
    )
    .persist_with(move |successor: &Multikey| {
        if chain_public(successor) == watched {
            slot.lock()
                .expect("the successor slot locks")
                .replace(successor.clone());
        }
    });
    let inputs = BuildInputs {
        vlad_commit: None,
        bindings: bindings.clone(),
        governing: bindings,
        op_signers: Vec::from([Some(fresh_public)]),
        change_signers: BTreeMap::new(),
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: chain_public(authorizer),
        entry_proof: None,
        genesis: false,
    };
    let entry = entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&set.vlad))
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seq)
        .with_ops(&ops)
        .try_build(committed, &proposed, &provider, &inputs)
        .expect("the rotation entry builds and signs");
    let successor = next
        .lock()
        .expect("the successor slot locks")
        .take()
        .expect("the possession leaves a successor");
    (entry, proposed, successor)
}

/// the log the verify benchmarks walk: the genesis entry plus one
/// primary-rotating entry per count
///
/// The bench inserts the entries through the log builder, whose commit
/// the verify pass alone measures: the append side of a full re-verify
/// the [`Log::try_append`] rules run is not the subject of the scale
/// evidence.
///
/// # Panics
///
/// Panics when a well formed chain step rejects: the benches treat the
/// chain flow as sound.
#[must_use]
fn rotating_chain(count: usize) -> Log {
    let set =
        genesis::run(THRESHOLD, SHARE_COUNT, &mut rand_010::rng()).expect("the ceremony runs");
    let committed = set
        .log
        .verify()
        .next()
        .expect("the walk yields the genesis report")
        .expect("the genesis verifies")
        .state;
    let mut links: BTreeMap<u64, Cid> = BTreeMap::new();
    links.insert(
        set.genesis_entry.seqno().as_u64(),
        set.genesis_entry.address().clone(),
    );
    let mut authorizer = set.primary_key.clone();
    let mut committed = committed;
    let mut head = set.genesis_entry.address().clone();
    let mut builder = LogBuilder::new()
        .with_vlad(&set.vlad)
        .append_entry(&set.genesis_entry);
    for round in 0..count {
        let seq = SeqNo::new(u64::try_from(round + 1).expect("the chain seqno fits u64"));
        let fresh = chain_key();
        let (entry, next_committed, successor) =
            rotating_entry(&links, &set, &committed, &authorizer, fresh, seq);
        links.insert(seq.as_u64(), entry.address().clone());
        head = entry.address().clone();
        builder = builder.append_entry(&entry);
        authorizer = successor;
        committed = next_committed;
    }
    builder
        .with_head(&head)
        .try_build()
        .expect("the chain log builds")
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
                let links: BTreeMap<u64, Cid> = BTreeMap::from([(
                    setup.set.genesis_entry.seqno().as_u64(),
                    setup.set.genesis_entry.address().clone(),
                )]);
                let seq = SeqNo::new(setup.set.genesis_entry.seqno().as_u64() + 1);
                let (entry, _proposed, _successor) = rotating_entry(
                    &links,
                    &setup.set,
                    &setup.committed,
                    &setup.set.primary_key,
                    setup.fresh,
                    seq,
                );
                let mut log = setup.set.log;
                log.try_append(&entry).expect("the rotation entry appends");
                for item in log.verify() {
                    black_box(item.expect("the two-entry log verifies"));
                }
            },
            BatchSize::PerIteration,
        );
    });
}

fn bench_entry_wire(c: &mut Criterion) {
    let setup = cycle_setup();
    let links: BTreeMap<u64, Cid> = BTreeMap::from([(
        setup.set.genesis_entry.seqno().as_u64(),
        setup.set.genesis_entry.address().clone(),
    )]);
    let seq = SeqNo::new(setup.set.genesis_entry.seqno().as_u64() + 1);
    let (entry, _proposed, _successor) = rotating_entry(
        &links,
        &setup.set,
        &setup.committed,
        &setup.set.primary_key,
        setup.fresh,
        seq,
    );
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
    let log = rotating_chain(1);

    c.bench_function("log replay walk", |b| {
        b.iter(|| {
            for item in log.verify() {
                black_box(item.expect("the walk verifies"));
            }
        });
    });
}

/// the verify pass of the primary-rotating chains
///
/// Each bench builds its chain once, whose setup cost rides the bench
/// alone, and measures the full verify walk of its log: the measured
/// work is the replay of the entries alone. The group holds its run to
/// ten samples, one second of warm up, and three seconds of
/// measurement, so a log whose replay cost carries a quadratic term
/// stays inside the evidence battery's time budget.
fn bench_verify_scale(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify scale");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    group.bench_function("verify 1k entries", |b| {
        let log = rotating_chain(CHAIN_ONE_K);
        b.iter(|| {
            for item in log.verify() {
                black_box(item.expect("the 1k chain verifies"));
            }
        });
    });
    group.bench_function("verify 10k entries", |b| {
        let log = rotating_chain(CHAIN_TEN_K);
        b.iter(|| {
            for item in log.verify() {
                black_box(item.expect("the 10k chain verifies"));
            }
        });
    });
    group.finish();
}

fn bench_kvp(c: &mut Criterion) {
    let mut state = Kvp::new();
    for index in 0..NODE_COUNT {
        let path = format!("/nodes/{index}");
        let op = Op::Update(
            Key::try_from(path.as_str()).expect("the path builds"),
            Value::Data(Vec::from([
                u8::try_from(index).expect("the count is one byte")
            ])),
        );
        state.apply_op(&op).expect("the op applies");
    }
    let read = Key::try_from("/nodes/17").expect("the path builds");
    let tail = Op::Update(
        Key::try_from("/nodes/tail").expect("the path builds"),
        Value::Str("one".to_string()),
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
        b.iter(|| black_box(record.export().expect("the record exports")));
    });

    c.bench_function("one-time record parse", |b| {
        let wire = record.export().expect("the record exports");
        b.iter(|| black_box(OneTimePairs::parse(&wire).expect("the record parses")));
    });
}

criterion_group!(
    benches,
    bench_genesis,
    bench_authorized_append,
    bench_entry_wire,
    bench_log_verify,
    bench_verify_scale,
    bench_kvp,
    bench_one_time_record,
);
criterion_main!(benches);
