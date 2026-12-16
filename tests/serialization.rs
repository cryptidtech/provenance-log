// SPDX-License-Identifier: Apache-2.0

//! Integration tests for entry and log serialization
//!
//! The suite covers the entry and log wire round trips, the address
//! determinism and uniqueness, the canonical body and proof-slice
//! encodings, the sigil and encoding constants, the store replay of one
//! entry's ops, the one-time record export, and the varuint frames of
//! the sequence numbers.

mod common;

use common::{
    address_of, append_entry, build_entry, file_op, folder_op, standing_inputs, stateful_key,
    Signer, Site,
};
use multi_hash::Multihash;
use multi_trait::EncodeInto as _;
use multi_util::{CodecInfo as _, EncodingInfo as _};
use provenance_log::entry::{canonical_address, ENTRY_ADDRESS_LEN, ENTRY_PROOF_NAME};
use provenance_log::genesis::Genesis;
use provenance_log::node::NodeKind;
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::types::SeqNo;
use provenance_log::value::Value;
use provenance_log::{Entry, Kvp, Log, OneTimePairs};
use std::collections::BTreeSet;

#[test]
fn the_entry_wire_round_trips_through_the_codec() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let entry = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &[folder_op("/notes", &standing)],
        Vec::new(),
        &mut Signer::new(primary_key),
    );
    let wired = entry.encode_canonical();
    let replayed = Entry::try_from(wired.as_slice()).expect("the entry wire decodes");
    assert_eq!(replayed, entry, "the wire round trip holds");
    // the codec identity is the entry sigil, and the encoding is lower
    // base sixteen
    assert_eq!(Entry::preferred_codec(), provenance_log::entry::SIGIL);
    assert_eq!(Entry::preferred_encoding(), multi_base::Base::Base16Lower);
}

#[test]
fn the_entry_address_digests_its_canonical_bytes() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    let wired = genesis_entry.encode_canonical();
    let address = canonical_address(&wired).expect("the address digests");
    assert_eq!(
        address,
        *genesis_entry.address(),
        "the address digests the wire"
    );
    // the address multihash carries the fixed entry digest length
    assert_eq!(
        Vec::from(&address).len(),
        ENTRY_ADDRESS_LEN,
        "the address rides its framed length",
    );
    // the same wire digests stably, and a different entry digests
    // differently
    let once = canonical_address(&wired).expect("the digest is deterministic");
    assert_eq!(once, address, "the digest is deterministic");
    let other = Site::new().set.genesis_entry;
    assert_ne!(
        genesis_entry.address(),
        other.address(),
        "the second entry digests differently",
    );
}

#[test]
fn the_canonical_wire_starts_its_body_bytes() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    let body = genesis_entry.encode_body();
    let wired = genesis_entry.encode_canonical();
    assert!(wired.starts_with(&body), "the body prefixes the wire");
    assert!(body.len() < wired.len(), "the proofs ride past the body");
    // the slice encoding keeps the same body form
    let sliced = genesis_entry.encode_without_proof(None);
    assert_eq!(sliced, wired, "the no-exclusion slice is canonical");
    // the named exclusion drops exactly the named proof
    let without_entry = genesis_entry.encode_without_proof(Some(ENTRY_PROOF_NAME));
    let decoded = Entry::try_from(without_entry.as_slice()).expect("the slice decodes");
    let names: Vec<&str> = decoded.proof_names().collect();
    assert_eq!(
        names,
        genesis_entry
            .proof_names()
            .filter(|name| *name != ENTRY_PROOF_NAME)
            .collect::<Vec<&str>>(),
        "the exclusion drops the named proof alone",
    );
}

#[test]
fn the_log_wire_round_trips_through_the_codec() {
    let site = Site::new();
    let Genesis { primary_key, .. } = site.set;
    let mut log = site.set.log;
    let mut committed = site.committed;
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let _appended = append_entry(
        &mut log,
        &site.set.vlad,
        &mut committed,
        &[
            folder_op("/notes", &standing),
            file_op("/notes/one", Value::Str(String::from("one")), &standing),
        ],
        Vec::new(),
        &mut Signer::new(primary_key),
    );
    let wired = log.encode_into();
    let replayed = Log::try_from(wired.as_slice()).expect("the log wire decodes");
    assert_eq!(replayed, log, "the log wire round trip holds");
    assert_eq!(replayed.head, log.head, "the head rides the wire");
    assert_eq!(replayed.foot, log.foot, "the foot rides the wire");
}

#[test]
fn the_wire_rejects_a_patched_version_and_a_truncation() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    // the version byte sits behind the two-byte sigil varuint
    let mut patched = genesis_entry.encode_canonical();
    patched[2] = 1;
    let rejected = Entry::try_from(patched.as_slice());
    assert!(rejected.is_err(), "the unsupported version rejects");
    // a truncated wire rejects its framing
    let wire = genesis_entry.encode_canonical();
    let truncated = &wire[..wire.len() - 1];
    let rejected = Entry::try_from(truncated);
    assert!(rejected.is_err(), "the truncated wire rejects");
}

#[test]
fn the_prev_link_frame_recovers_the_multihash() {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        genesis_entry,
        ..
    } = site.set;
    let mut committed = site.committed;
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let entry = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &[folder_op("/notes", &standing)],
        Vec::new(),
        &mut Signer::new(primary_key),
    );
    // the framed prev link of an appended entry names the genesis
    // address, and the multihash decode recovers it
    let prev = Multihash::try_from(entry.prev_bytes()).expect("the prev link recovers");
    assert_eq!(
        prev,
        *genesis_entry.address(),
        "the prev link names the genesis"
    );
}

#[test]
fn the_ops_of_one_entry_replay_the_store() {
    let site = Site::new();
    let Genesis { primary_key, .. } = site.set;
    let mut log = site.set.log;
    let mut committed = site.committed;
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let leaf = address_of(&KEY_PUBLICATION_LOCK);
    let _entry = append_entry(
        &mut log,
        &site.set.vlad,
        &mut committed,
        &[
            folder_op("/store", &standing),
            file_op("/store/leaf", Value::Data(Vec::from([7_u8; 8])), &leaf),
        ],
        Vec::new(),
        &mut Signer::new(primary_key),
    );
    // one replay of every entry's ops over a fresh store reproduces the
    // exact committed node set, so the op wire form is the pair-store
    // carrier
    let mut replayed = Kvp::new();
    for entry in log.iter() {
        replayed
            .apply_entry_ops(entry)
            .expect("the entry ops replay");
    }
    let left: Vec<(&str, NodeKind, Option<&Value>)> = replayed
        .iter()
        .map(|(path, node)| (path.as_str(), node.kind(), node.value()))
        .collect();
    let right: Vec<(&str, NodeKind, Option<&Value>)> = committed
        .iter()
        .map(|(path, node)| (path.as_str(), node.kind(), node.value()))
        .collect();
    assert_eq!(left, right, "the op replay reproduces the store");
    // the pair map of the store covers every applied op
    let paths: BTreeSet<&str> = committed.iter().map(|(path, _)| path.as_str()).collect();
    assert!(
        paths.contains("/store/leaf"),
        "the applied op rides the store"
    );
}

#[test]
fn the_one_time_record_export_round_trips() {
    let mut record = OneTimePairs::new();
    record.insert(b"keys/primary", 1);
    record.insert(b"keys/primary", 4);
    record.insert(b"keys/recovery", 2);
    let export = record.export();
    let replayed = OneTimePairs::parse(&export).expect("the record export parses");
    assert_eq!(replayed, record, "the record round trip holds");
    // the imported record holds the same keys and positions
    assert_eq!(
        replayed.latest(b"keys/primary"),
        Some(4),
        "the highest position carries",
    );
    assert_eq!(
        replayed.positions(b"keys/recovery"),
        Some(&BTreeSet::from([2_u64])),
        "the position set carries",
    );
    assert_eq!(
        replayed.latest(b"keys/absent"),
        None,
        "the absent key reads none"
    );
    // a malformed record rejects its framing
    let broken = &export[..export.len() - 1];
    assert!(
        OneTimePairs::parse(broken).is_err(),
        "the broken record rejects",
    );
}

#[test]
fn the_seqno_frame_encodes_varuint() {
    // the sequence-number byte form is a plain unsigned varuint, so the
    // small counts stay one byte
    let first = SeqNo::FIRST;
    assert_eq!(first.as_u64().encode_into(), Vec::from([0x00_u8]));
    let second = SeqNo::new(1);
    assert_eq!(second.as_u64().encode_into(), Vec::from([0x01_u8]));
    let fourth = SeqNo::new(3);
    assert_eq!(fourth.as_u64().encode_into(), Vec::from([0x03_u8]));
}

#[test]
fn the_body_build_rides_no_proofs_at_all() {
    let site = Site::new();
    let Genesis {
        vlad,
        genesis_entry,
        ..
    } = site.set;
    let mut signer = Signer::new(stateful_key());
    let inputs = standing_inputs(&signer, Vec::new());
    let (entry, _proposed) = build_entry(
        &vlad,
        &site.committed,
        SeqNo::new(1),
        genesis_entry.address(),
        &Multihash::default(),
        &[],
        &inputs,
        &mut signer,
    );
    // the body form of a built entry is the body prefix of its own
    // canonical wire
    let body = entry.encode_body();
    assert!(entry.encode_canonical().starts_with(&body));
    assert!(body.len() < entry.encode_canonical().len());
}
