// SPDX-License-Identifier: Apache-2.0

//! Integration tests for entry and log serialization
//!
//! The suite covers the entry and log wire round trips, the address
//! determinism and uniqueness, the canonical body and proof-slice
//! encodings, the sigil and encoding constants, the store replay of one
//! entry's ops, the one-time record export, the varuint frames of
//! the sequence numbers, the decode of a lock whose container version is
//! not the version of this release, the decode of an entry that
//! carries a lock with an out-of-set instruction, the wire and readable
//! decodes whose proof count sits one past the cap, and the builder
//! whose required runs sit one past the cap.

mod common;

use common::{
    Site, append_site_entry, build_entry, data_op, folder_lock, ml_dsa_key_of, next_seqno,
    public_bytes, push, rule_vlad_cid, value_op,
};
use multi_codec::Codec;
use multi_proof::{Builder, FullSet, PublicValue};
use multi_trait::{EncodeInto as _, EncodeIntoBuffer as _};
use multi_transcript::{Instruction, ValueIndex};
use multi_util::{CodecInfo as _, EncodingInfo as _};
use provenance_log::Key;
use provenance_log::engine::LockInstruction;
use provenance_log::entry::{ENTRY_ADDRESS_DIGEST_LEN, canonical_address};
use provenance_log::error::{EntryError, Error, LogError};
use provenance_log::lock::{LockBinding, ProofName};
use provenance_log::proof::{Family, Multiproof, Purpose};
use provenance_log::types::{SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{BuildInputs, Entry, Log, OneTimePairs, PlogEngine};
use std::collections::BTreeSet;

#[test]
fn the_entry_wire_round_trips_through_the_codec() {
    let mut site = Site::new();
    let bindings = vec![site.root_binding.clone()];
    let entry = append_site_entry(
        &mut site,
        &[value_op("/notes", Value::Str(String::from("note")))],
        bindings,
        Vec::new(),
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
    let genesis_entry = site.log.entries[&site.log.foot].clone();
    let wired = genesis_entry.encode_canonical();
    let address = canonical_address(&wired).expect("the address digests");
    assert_eq!(
        address,
        *genesis_entry.address(),
        "the address digests the wire"
    );
    // the address CID carries the Cidv1 version codec, the
    // provenance-log-entry target codec, and the fixed entry digest
    // length
    assert_eq!(address.codec(), Codec::Cidv1);
    assert_eq!(address.target_codec(), Codec::ProvenanceLogEntry);
    assert_eq!(
        address.hash().as_ref().len(),
        ENTRY_ADDRESS_DIGEST_LEN,
        "the address rides its digest form",
    );
    // the same wire digests stably, and a different entry digests
    // differently
    let once = canonical_address(&wired).expect("the digest is deterministic");
    assert_eq!(once, address, "the digest is deterministic");
    let other_site = Site::new();
    let other = other_site.log.entries[&other_site.log.foot].clone();
    assert_ne!(
        genesis_entry.address(),
        other.address(),
        "the second entry digests differently",
    );
}

#[test]
fn the_canonical_wire_starts_its_body_bytes() {
    let site = Site::new();
    let genesis_entry = &site.log.entries[&site.log.foot];
    let body = genesis_entry.encode_body();
    let wired = genesis_entry.encode_canonical();
    assert!(wired.starts_with(&body), "the body prefixes the wire");
    assert!(body.len() < wired.len(), "the proofs ride past the body");
    // the slice encoding keeps the same body form
    let sliced = genesis_entry.encode_without_proof(None);
    assert_eq!(sliced, wired, "the no-exclusion slice is canonical");
    // the named exclusion drops exactly the named proof
    let without_entry = genesis_entry.encode_without_proof(Some(&ProofName::entry()));
    let decoded = Entry::try_from(without_entry.as_slice()).expect("the slice decodes");
    let names: Vec<&str> = decoded.proof_names().map(ProofName::as_str).collect();
    assert_eq!(
        names,
        genesis_entry
            .proof_names()
            .filter(|name| *name != &ProofName::entry())
            .map(ProofName::as_str)
            .collect::<Vec<&str>>(),
        "the exclusion drops the named proof alone",
    );
}

#[test]
fn the_log_wire_round_trips_through_the_codec() {
    let mut site = Site::new();
    let bindings = vec![site.root_binding.clone()];
    let _appended = append_site_entry(
        &mut site,
        &[
            value_op("/notes", Value::Str(String::from("note"))),
            value_op("/notes/one", Value::Str(String::from("one"))),
        ],
        bindings,
        Vec::new(),
    );
    let log = site.log;
    let wired = log.encode_into();
    let replayed = Log::try_from(wired.as_slice()).expect("the log wire decodes");
    assert_eq!(replayed, log, "the log wire round trip holds");
    assert_eq!(replayed.head, log.head, "the head rides the wire");
    assert_eq!(replayed.foot, log.foot, "the foot rides the wire");
}

#[test]
fn the_wire_rejects_a_patched_version_and_a_truncation() {
    let site = Site::new();
    // the version byte sits behind the two-byte sigil varuint
    let mut patched = site.log.entries[&site.log.foot].encode_canonical();
    patched[2] = 1;
    let rejected = Entry::try_from(patched.as_slice());
    assert!(rejected.is_err(), "the unsupported version rejects");
    // a truncated wire rejects its framing
    let wire = site.log.entries[&site.log.foot].encode_canonical();
    let truncated = &wire[..wire.len() - 1];
    let rejected = Entry::try_from(truncated);
    assert!(rejected.is_err(), "the truncated wire rejects");
}

#[test]
fn the_prev_link_frame_recovers_the_multihash() {
    let mut site = Site::new();
    let genesis_entry = site.log.entries[&site.log.foot].clone();
    let seqno = next_seqno(&site.log);
    let links = common::links_of(&site.log, seqno);
    let governing = vec![site.root_binding.clone()];
    let inputs = common::standing_inputs(&site.signer, governing.clone(), governing);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed.clone(),
        seqno,
        &links.0,
        &links.1,
        &[value_op("/notes", Value::Str(String::from("note")))],
        &inputs,
        &mut site.signer,
    );
    // the CID prev link of an appended entry names the genesis
    // address, and the CID decode recovers it
    assert_eq!(
        entry.prev(),
        genesis_entry.address(),
        "the prev link names the genesis"
    );
}

#[test]
fn the_ops_of_one_entry_replay_the_store() {
    let mut site = Site::new();
    let bindings = vec![site.root_binding.clone()];
    let _entry = append_site_entry(
        &mut site,
        &[
            value_op("/store", Value::Str(String::from("folder"))),
            data_op("/store/leaf", &[7_u8; 8]),
        ],
        bindings,
        Vec::new(),
    );
    let committed = site.committed.clone();
    // one replay of every entry's ops over a fresh store reproduces the
    // exact committed node set, so the op wire form is the pair-store
    // carrier
    let mut replayed = provenance_log::Kvp::new();
    for entry in site.log.iter() {
        replayed
            .apply_entry_ops(entry)
            .expect("the entry ops replay");
    }
    let left: Vec<(String, Value)> = replayed
        .iter()
        .map(|(path, value)| (path.to_string(), value.clone()))
        .collect();
    let right: Vec<(String, Value)> = committed
        .iter()
        .map(|(path, value)| (path.to_string(), value.clone()))
        .collect();
    assert_eq!(left, right, "the op replay reproduces the store");
    // the pair map of the store covers every applied op
    let committed_value = committed
        .get_value(&"/store/leaf".try_into().expect("the path parses"))
        .expect("the applied op rides the store");
    let replayed_value = replayed
        .get_value(&"/store/leaf".try_into().expect("the path parses"))
        .expect("the replay holds the applied op");
    match (committed_value, replayed_value) {
        (Value::Data(committed_bytes), Value::Data(replayed_bytes)) => {
            assert_eq!(replayed_bytes, committed_bytes, "the leaf bytes replay");
            assert_eq!(replayed_bytes.len(), 8, "the leaf rides its bytes");
        }
        _ => panic!("the leaf rides its data"),
    }
}

#[test]
fn the_one_time_record_export_round_trips() {
    let mut record = OneTimePairs::new();
    record.insert(b"keys/primary", 1);
    record.insert(b"keys/primary", 4);
    record.insert(b"keys/recovery", 2);
    let export = record.export().expect("the record exports");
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
    let mut site = Site::new();
    let seqno = next_seqno(&site.log);
    let links = common::links_of(&site.log, seqno);
    let governing = vec![site.root_binding.clone()];
    let inputs = common::standing_inputs(&site.signer, governing.clone(), governing);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed.clone(),
        seqno,
        &links.0,
        &links.1,
        &[],
        &inputs,
        &mut site.signer,
    );
    // the body form of a built entry is the body prefix of its own
    // canonical wire
    let body = entry.encode_body();
    assert!(entry.encode_canonical().starts_with(&body));
    assert!(body.len() < entry.encode_canonical().len());
}

/// a lock of container version 65 does not decode: it fails with
/// `multi_proof::Error::UnknownContainerVersion(65)`
///
/// The container decode accepts only the version of this release, and
/// the version rides one varuint byte behind the container sigil, so
/// the one patched byte rejects the decode.
#[test]
fn a_lock_of_container_version_65_does_not_decode() {
    // the standing shape of one lock of the log: three byte values and
    // one detached check in the verifier transcript
    let lock = Builder::<Purpose, Family, PlogEngine>::engine(
        Purpose::EventAuthorization,
        Family::Signature,
    )
    .public_values(vec![
        PublicValue::Bytes(b"proof".to_vec()),
        PublicValue::Bytes(b"message".to_vec()),
        PublicValue::Bytes(b"public-key".to_vec()),
    ])
    .verifier(vec![
        push(1),
        push(2),
        push(3),
        LockInstruction::CheckDetachedSignature,
    ])
    .try_build()
    .expect("the lock builds");
    let mut wire = lock.encode();
    // the container version rides one varuint byte behind the sigil of
    // the container type
    let version_at = Vec::<u8>::from(Codec::MultiproofEvidence).len();
    assert_eq!(wire[version_at], 66, "the container version byte");
    wire[version_at] = 65;
    let decoded = Multiproof::try_decode_from(&wire);
    assert!(
        matches!(
            decoded,
            Err(multi_proof::Error::UnknownContainerVersion(65))
        ),
        "the patched container version rejects the decode: {decoded:?}",
    );
}

/// an entry that carries a lock with an out-of-set instruction does not
/// decode
///
/// Each carried container rides the entry wire as one length-framed
/// slice, and the entry decode decodes each slice under the lock engine
/// of the log: the verifier `check_ne_verify` guard of tag 21 that the
/// full-table builder accepts at build rejects the container decode, so
/// the whole-entry decode rejects with
/// `Error::Multiproof(..InstructionNotInSet { tag: 21 }..)` through the
/// composition of the container rule and the entry framing.
#[test]
fn an_entry_carrying_an_out_of_set_lock_does_not_decode() {
    let site = Site::new();
    let entry = &site.log.entries[&site.log.foot];
    // the carried container rides the committed body at one frame that
    // opens with its own length: the committed body carries the binding
    // frames, so the search stays inside the body bytes; the genesis
    // list carries the root binding first, so the splice replaces its
    // frame and keeps the standing /keys frame
    let old_container = entry.locks()[0].lock().encode();
    assert_eq!(entry.locks().len(), 2, "the carried container count");
    let wire = entry.encode_canonical();
    // the committed frame of the binding: the count byte, the root
    // path, and the length prefix ride the container in the locks
    // section, so the anchor lands that frame and no other region (the
    // VLAD carries the same container bytes as its message)
    let mut root_anchor = u64::try_from(entry.locks().len())
        .expect("the count fits")
        .encode_into();
    Key::default().encode_into_buffer(&mut root_anchor);
    let anchor = root_anchor
        .iter()
        .copied()
        .chain(
            u64::try_from(old_container.len())
                .expect("the byte length fits")
                .encode_into(),
        )
        .collect::<Vec<u8>>();
    let at = wire
        .windows(anchor.len())
        .position(|window| window == anchor.as_slice())
        .expect("the committed container frame rides the wire")
        + anchor.len();
    let old_prefix = u64::try_from(old_container.len())
        .expect("the byte length fits")
        .encode_into();
    assert_eq!(
        &wire[at - old_prefix.len()..at],
        old_prefix.as_slice(),
        "the frame opens with the length of the container",
    );
    // the replacement carries the out-of-set verifier guard of tag 21:
    // the full-table engine accepts it at build, and the lock engine
    // that the entry decode applies to the slice rejects it
    let bad_lock =
        Builder::<Purpose, Family, FullSet>::new(Purpose::EventAuthorization, Family::Signature)
            .public_values(vec![
                PublicValue::Bytes(b"one".to_vec()),
                PublicValue::Bytes(b"two".to_vec()),
            ])
            .verifier(vec![
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckNeVerify,
            ])
            .try_build()
            .expect("the full-table container builds");
    let bad_container = bad_lock.encode();
    let mut frame = u64::try_from(bad_container.len())
        .expect("the byte length fits")
        .encode_into();
    frame.extend_from_slice(&bad_container);
    let mut patched = Vec::new();
    patched.extend_from_slice(&wire[..at - old_prefix.len()]);
    patched.extend_from_slice(&frame);
    patched.extend_from_slice(&wire[at + old_container.len()..]);
    let decoded = Entry::try_from(patched.as_slice());
    assert!(
        matches!(
            &decoded,
            Err(Error::Multiproof(multi_proof::Error::Transcript(
                multi_transcript::Error::InstructionNotInSet { tag: 21 }
            )))
        ),
        "the carried out-of-set lock rejects the entry decode: {decoded:?}",
    );
}

#[test]
fn the_wire_rejects_a_duplicate_entry_cid() {
    let site = Site::new();
    let log = &site.log;
    let entry_wire = log.entries[&log.foot].encode_canonical();
    // one hand-framed log wire that carries the genesis entry under one
    // link twice: the map of the log carries one entry per CID, so the
    // duplicate link rejects at decode
    let mut wire = Vec::new();
    u64::from(Codec::ProvenanceLogEntry).encode_into_buffer(&mut wire);
    Version::CURRENT.as_u64().encode_into_buffer(&mut wire);
    wire.extend_from_slice(&log.vlad.encode_into());
    log.foot.encode_into_buffer(&mut wire);
    log.head.encode_into_buffer(&mut wire);
    2_u64.encode_into_buffer(&mut wire);
    for _ in 0..2 {
        log.foot.encode_into_buffer(&mut wire);
        wire.extend_from_slice(&entry_wire);
    }
    let rejected = Log::try_from(wire.as_slice());
    // the map of the log carries one entry per CID in the ascending
    // link order of the map, so the repeated link is the link at or
    // below the link before it, whose order rejects at decode
    assert!(
        matches!(rejected, Err(Error::Log(LogError::UnorderedLinks))),
        "the duplicate entry CID rejects: {rejected:?}",
    );
}

#[test]
fn the_wire_rejects_a_proof_count_above_the_cap() {
    let site = Site::new();
    let genesis = site.log.entries[&site.log.foot].clone();
    // the forged wire carries the sound body and a proofs section whose
    // varuint count sits one above the cap: the decoder reads the count
    // before any proof frame, so the junk frame bytes never parse
    let mut forged = genesis.encode_body();
    forged.extend(257u64.encode_into());
    forged.extend([0x07, 0x11, 0x41]);
    let rejected = Entry::try_from(forged.as_slice());
    assert!(
        matches!(
            &rejected,
            Err(Error::Entry(EntryError::TooManyProofs(257, 256)))
        ),
        "the count above the cap rejects the wire: {rejected:?}",
    );
}

#[test]
fn the_readable_entry_rejects_a_proof_count_above_the_cap() {
    let site = Site::new();
    let genesis = site.log.entries[&site.log.foot].clone();
    // the readable proofs map of one sound entry grows one entry past
    // the cap: the readable decode reads the proof count before any
    // name or value rule, so the patched names never parse
    let mut readable = serde_json::to_value(&genesis).expect("the entry serializes");
    let proofs = readable
        .as_object_mut()
        .and_then(|map| map.get_mut("proofs"))
        .and_then(serde_json::Value::as_object_mut)
        .expect("the readable entry carries the proofs map");
    proofs.clear();
    for index in 0..257usize {
        proofs.insert(format!("op/0/lock/{index}"), String::from("zQ").into());
    }
    let text = serde_json::to_string(&readable).expect("the patched entry serializes");
    let rejected = serde_json::from_str::<Entry>(&text);
    assert!(
        matches!(
            &rejected,
            Err(error) if error
                .to_string()
                .contains("entry has 257 proofs, maximum allowed is 256"),
        ),
        "the count above the cap rejects the readable entry: {rejected:?}",
    );
}

#[test]
fn the_builder_rejects_required_runs_above_the_proof_cap() {
    let mut site = Site::new();
    // one branch binding per segment of the deep path: the branch of
    // step `step` sits at /g01/g02/.../g{step}/, whose collection covers
    // the target /g01/g02/.../g16/leaf, so every op of the deep entry
    // requires one run per branch
    let mut path = String::new();
    let mut branches = Vec::new();
    for step in 1..=16u8 {
        let key = ml_dsa_key_of(step);
        let public = public_bytes(&key);
        path = format!("{path}g{step:02}/");
        let branch = LockBinding::new(
            Key::try_from(format!("/{path}")).expect("the branch path parses"),
            folder_lock(&public),
        )
        .expect("the branch binding builds");
        branches.push(branch);
        site.signer.add_key(key);
    }
    // the list carries the root, the branch chain, and the /keys/ seat,
    // whose ascending paths the install lands as the governing list
    let mut list = Vec::from([site.root_binding.clone()]);
    list.extend(branches);
    list.push(site.keys_binding.clone());
    let installed = append_site_entry(&mut site, &[], list.clone(), Vec::new());
    assert_eq!(
        installed.locks().len(),
        18,
        "the install lands the root, the branches, and the seat",
    );
    // sixteen ops at the deep target: each op requires one run per
    // covering branch, so the schedule requires 256 runs plus the entry
    // authorization, one past the cap, and the builder rejects the
    // schedule before any run
    let deep_target = format!("/{path}leaf");
    let seqno = next_seqno(&site.log);
    let links = common::links_of(&site.log, seqno);
    let ops = (0..16usize)
        .map(|index| value_op(&deep_target, Value::Str(format!("deep{index}"))))
        .collect::<Vec<_>>();
    let inputs = BuildInputs {
        vlad_commit: None,
        authorization_lock: site.root_lock.clone(),
        authorization_signer: site.signer.public(),
        bindings: list.clone(),
        governing: list,
        op_signers: vec![None; 16],
        change_signers: std::collections::BTreeMap::new(),
        entry_proof: None,
        genesis: false,
    };
    let mut proposed = site.committed.clone();
    for op in &ops {
        proposed.apply_op(op).expect("the deep op applies");
    }
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let built = provenance_log::entry::Builder::new()
        .with_vlad_cid(&rule_vlad_cid(&site.vlad))
        .with_seqno(&seqno)
        .with_prev(&links.0)
        .with_lipmaa(&links.1)
        .with_ops(&ops)
        .try_build(&site.committed, &proposed, &provider, &inputs);
    drop(provider);
    site.signer.absorb();
    assert!(
        matches!(
            &built,
            Err(Error::Entry(EntryError::TooManyProofs(257, 256)))
        ),
        "the required runs above the cap reject at the build: {built:?}",
    );
}
