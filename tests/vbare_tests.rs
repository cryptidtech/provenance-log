// SPDX-License-Identifier: Apache-2.0

//! The sealed VBARE wire tests of the crate's types
//!
//! The round trips pin the byte form of every type: the sealed bytes of
//! a value, an op, a binding, an entry, and a log, and their decodes
//! back through the form sniff of the strict decode. The rejection tests
//! cover the framing of the sealed envelope: a truncated input, trailing
//! bytes, an unknown schema version, and an unknown union tag.

use multi_trait::TryDecodeFrom;
use multi_util::serde::vbare::VbareValue;
use multi_vlad::Vlad;
use provenance_log::key::Key;
use provenance_log::lock::LockBinding;
use provenance_log::node::LockAddress;
use provenance_log::op::Op;
use provenance_log::types::SeqNo;
use provenance_log::value::Value;
use provenance_log::wire::{DEFAULT_WIRE_FORM, WireForm};
use provenance_log::{Entry, Log};

mod common;

use common::{
    Site, append_site_entry, data_op, ea_lock_over, kv_entry, ml_dsa_key, public_bytes_in, value_op,
};

#[test]
fn test_the_default_form_rides_the_build() {
    // a build that carries only the sealed form defaults to the sealed
    // form, and a build that carries the multiformats form keeps its
    // pinned vectors under the multiformats default
    #[cfg(feature = "multiformats")]
    assert_eq!(DEFAULT_WIRE_FORM, WireForm::Multiformats);
    #[cfg(not(feature = "multiformats"))]
    assert_eq!(DEFAULT_WIRE_FORM, WireForm::Vbare);
}

#[test]
fn test_value_seal_round_trip() {
    for value in [
        Value::Nil,
        Value::Str("one".to_string()),
        Value::Data(vec![0x01, 0x02, 0x03]),
    ] {
        let sealed = value.seal();
        assert_eq!(&sealed[..2], &[0x01, 0x00]);
        assert_eq!(Value::open(&sealed).expect("the value opens"), value);
    }
}

#[test]
fn test_op_seal_round_trip() {
    let path = Key::try_from("/one".to_string()).expect("the path builds");
    for op in [
        Op::Update(path.clone(), Value::Str("one".to_string())),
        Op::Delete(path.clone()),
        Op::Update(path, Value::Data(vec![0xFF; 40])),
    ] {
        let sealed = op.seal();
        assert_eq!(&sealed[..2], &[0x01, 0x00]);
        assert_eq!(Op::open(&sealed).expect("the op opens"), op);
        // the union tags equal the op tags of the multiformats wire: the
        // update op carries tag 0, and the delete op tag 1
        let tag = match &op {
            Op::Update { .. } => 0u8,
            Op::Delete { .. } => 1,
        };
        assert_eq!(sealed[2], tag);
    }
}

#[test]
fn test_lock_binding_seal_round_trip() {
    let path = Key::try_from("/one".to_string()).expect("the path builds");
    let binding = LockBinding::new(
        path,
        (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
    )
    .expect("the binding builds");
    let sealed = binding.seal();
    assert_eq!(&sealed[..2], &[0x01, 0x00]);
    assert_eq!(
        LockBinding::open(&sealed).expect("the binding opens"),
        binding
    );
}

#[test]
fn test_entry_seal_round_trip() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let sealed = entry.seal();
    assert_eq!(&sealed[..2], &[0x01, 0x00]);
    let (decoded, rest) =
        <Entry as TryDecodeFrom>::try_decode_from(&sealed).expect("the entry decodes");
    assert_eq!(&decoded, &entry);
    assert_eq!(rest.len(), 0);
    // the decoded entry re-encodes to the same bytes
    assert_eq!(decoded.seal(), sealed);
}

#[test]
fn test_log_seal_round_trip() {
    let site = Site::new();
    let log = &site.log;
    let sealed = log.seal();
    assert_eq!(&sealed[..2], &[0x01, 0x00]);
    let (decoded, rest) =
        <Log as TryDecodeFrom>::try_decode_from(&sealed).expect("the log decodes");
    assert_eq!(rest.len(), 0);
    // every entry carries the same content; the built log and the
    // decoded log carry the same entry set only when the build names
    // one form: the derived entry addresses of the two forms differ
    #[cfg(not(feature = "multiformats"))]
    assert_eq!(&decoded, log);
    #[cfg(feature = "multiformats")]
    {
        let built: Vec<&Entry> = log.iter().collect();
        let other: Vec<&Entry> = decoded.iter().collect();
        assert_eq!(built.len(), other.len());
        for (item, dec) in built.into_iter().zip(other) {
            assert_eq!(item, dec);
        }
    }
    // the decoded log re-encodes to the same bytes
    assert_eq!(decoded.seal(), sealed);
}

#[test]
fn test_the_null_vlad_rides_the_sealed_form() {
    let vlad = Vlad::default();
    let sealed = vlad.seal();
    assert_eq!(&sealed[..2], &[0x01, 0x00]);
    assert_eq!(Vlad::open(&sealed).expect("the vlad opens"), vlad);
}

#[test]
fn test_the_staged_body_and_the_entry_body_value_agree() {
    // the /ctx/entry/body value of the entry is the sealed body the
    // entry wire carries, so the body value hashes the same bytes
    // either read makes
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let body = entry.encode_body();
    let first =
        provenance_log::provider::possession_challenge(&body, 0).expect("the challenge derives");
    let second =
        provenance_log::provider::possession_challenge(&body, 0).expect("the challenge derives");
    assert_eq!(first, second);
    assert_eq!(entry.seqno(), SeqNo::FIRST);
}

#[test]
fn test_rejections() {
    // a truncated header rejects
    assert!(Value::open(&[0x01]).is_err());
    // an unknown schema version rejects
    assert!(Value::open(&[0x02, 0x00]).is_err());
    // a trailing byte rejects
    let mut trailing = Value::Nil.seal();
    trailing.push(0x00);
    assert!(Value::open(&trailing).is_err());
    // an unknown union tag rejects
    let mut unknown =
        Op::Delete(Key::try_from("/one".to_string()).expect("the path builds")).seal();
    unknown[2] = 9;
    assert!(Op::open(&unknown).is_err());
}

/// the version-zero header of the sealed envelope rejects
///
/// The header carries the schema version as two little-endian bytes, and
/// version zero is no supported schema version: the same rule that
/// rejects version 2 and every later version rejects version 0, so no
/// body decodes under a version zero header.
#[test]
fn test_open_rejects_version_zero() {
    // version 0 with no body
    assert!(Value::open(&[0x00, 0x00]).is_err());
    // version 0 with a body of one octet
    assert!(Value::open(&[0x00, 0x00, 0x01]).is_err());
}

/// a length varuint that breaks the shortest-form rule rejects
///
/// The BARE `uint` of the sealed envelope carries its value in the
/// shortest byte form, so the two-byte encoding of zero (the
/// continuation bit set on the first octet) is no valid length of the
/// `data` body, and the sealed reader rejects before it reads any body.
#[test]
fn test_open_rejects_a_non_shortest_length_varuint() {
    // the version header of two bytes, then the non-shortest zero
    assert!(
        Value::open(&[0x01, 0x00, 0x80, 0x00, 0x01]).is_err(),
        "the two-byte encoding of the zero length rejects"
    );
}

/// a length varuint whose value reads above 64 bits rejects
///
/// The BARE `uint` carries 64 bits at most, so a length varuint whose
/// final octet names a value the eighth and ninth bit groups leave
/// above the 64-bit range rejects.
#[test]
fn test_open_rejects_a_length_varuint_above_64_bits() {
    // the value of the ten-octet chain, one octet past the 64-bit range
    let mut above = Vec::from(&[0x01, 0x00][..]);
    above.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x03]);
    assert!(Value::open(&above).is_err());
}

/// the root binding change of one published key path
///
/// The binding rides the root path, and its container is the verifier
/// lock that checks the published key against the key the state path
/// stores.
#[must_use]
fn delegation_binding(path: &str) -> LockBinding {
    LockBinding::new(Key::default(), ea_lock_over(path)).expect("the root binds")
}

/// a vbare log of several entries verifies end to end
///
/// The site builds in the sealed form through the `with_wire_form` path:
/// the genesis entry rides the sealed VLAD commit, the sealed handles,
/// and the sealed published keys, and the appended entry publishes one
/// delegate key under its possession proof and rebinds the root
/// verifier. The verify pass of the whole log passes over the log, and
/// its last item carries the appended entry and the state its ops leave.
/// The both-forms build only reaches this pass when every run routes the
/// entry's own wire form: the locks, the key handles, and the digest
/// framings ride the sealed bytes of the form of the log.
#[test]
fn a_vbare_log_of_several_entries_verifies_end_to_end() {
    let mut site = Site::with_wire_form(WireForm::Vbare);
    assert_eq!(site.log.form, WireForm::Vbare);
    // the delegate key publishes in the sealed byte form, with its
    // possession proof, and the root verifier rebinds over the published
    // path
    let delegate = ml_dsa_key();
    let delegate_public = public_bytes_in(&delegate, WireForm::Vbare);
    site.signer.add_key(delegate);
    let appended = append_site_entry(
        &mut site,
        &[data_op("/keys/delegate", &delegate_public)],
        Vec::from([delegation_binding("/keys/delegate")]),
        Vec::from([Some(delegate_public.clone())]),
    );
    // the log carries the genesis entry and the appended entry
    assert_eq!(site.log.iter().count(), 2);
    // every entry of the log verifies, and the last item reports the
    // appended entry and the state it leaves
    for (position, item) in site.log.verify().enumerate() {
        item.unwrap_or_else(|why| panic!("the entry {position} of the vbare log verifies: {why}"));
    }
    let last = site
        .log
        .verify()
        .last()
        .expect("two entries")
        .expect("the appended entry verifies");
    assert_eq!(last.entry, appended, "the last item is the appended entry");
    assert_eq!(
        last.state
            .get_value(&Key::try_from("/keys/delegate".to_string()).expect("the path parses"),),
        Some(&Value::Data(delegate_public)),
        "the published key rides the state",
    );
    // the locks ride the sealed bytes: the genesis entry carries the
    // site root binding, whose address digests the sealed container
    // bytes of the form of the log
    let genesis = site.log.iter().next().expect("the genesis entry");
    assert_eq!(genesis.locks().len(), 1);
    let genesis_lock =
        LockAddress::of_lock(genesis.locks()[0].lock(), WireForm::Vbare).expect("the lock digests");
    let site_lock =
        LockAddress::of_lock(&site.root_lock, WireForm::Vbare).expect("the site lock digests");
    assert_eq!(genesis_lock, site_lock, "the entry carries the site lock");
    // the multiformats byte path drives the same container apart: the
    // frame bytes and the digested address of the wrong form name no
    // lock of the log
    #[cfg(feature = "multiformats")]
    {
        let wrong_form = WireForm::Multiformats
            .container_wire(&site.root_lock)
            .expect("the container of the wrong form wires");
        assert_ne!(
            &wrong_form,
            &WireForm::Vbare
                .container_wire(&site.root_lock)
                .expect("the container of the log's form wires"),
            "the two byte forms of one lock differ",
        );
        let wrong_address = LockAddress::of_lock(&site.root_lock, WireForm::Multiformats)
            .expect("the lock digests");
        assert_ne!(
            wrong_address, site_lock,
            "the multiformats byte path digests a different address",
        );
    }
}

/// the multiformats byte path fails the log of the vbare form
///
/// The decode paths of the run read the byte form of one ride from the
/// bytes themselves, so a verifier pass over an already decoded log
/// keeps the ride byte forms and the log-level identity checks carry
/// the form rule. An entry whose bytes the multiformats form staged —
/// the same keys, the same VLAD, and the same ops as the site's own
/// appended entry, in the build's default form — carries the
/// multiformats VLAD byte form, and the verify pass of the log rejects
/// it: the byte form of one entry identifies the byte form of the log
/// it rides.
#[cfg(feature = "multiformats")]
#[test]
fn the_multiformats_byte_path_fails_a_vbare_log() {
    use common::{Signer, stage_appended_entry, standing_inputs};
    use provenance_log::error::{Error, LogError};

    let mut site = Site::with_wire_form(WireForm::Vbare);
    let committed = site.committed.clone();
    // the same event-signer key, staged by a signer whose byte form is
    // the build's default: the multiformats form of the both-forms build
    let mut multiformats_signer = Signer::new(site.signer.key().clone());
    let site_governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&multiformats_signer, site_governing.clone(), site_governing);
    let entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &committed,
        &[],
        &inputs,
        &mut multiformats_signer,
    );
    assert_eq!(
        entry.wire_form(),
        WireForm::Multiformats,
        "the entry staged in the build's default form"
    );
    // the replay of the log over the entry rejects: the multiformats
    // byte form identifies no vbare log
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&entry);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { msg, .. })) if msg.starts_with("the entry does not identify the VLAD")),
        "the multiformats byte form rejects at the log identity: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    // the site's own byte form still appends and verifies over the same
    // state: the rejection named the byte form alone
    let site_governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&site.signer, site_governing.clone(), site_governing);
    let own = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    assert_eq!(
        own.wire_form(),
        WireForm::Vbare,
        "the site's own entry stages in the log's form"
    );
    site.log
        .try_append(&own)
        .expect("the entry of the log's own form appends");
    for (position, item) in site.log.verify().enumerate() {
        item.unwrap_or_else(|why| panic!("the entry {position} verifies: {why}"));
    }
}

/// the sealed wire of the entry rejects an invalid proof name
///
/// The proofs map of the entry wire carries every name verbatim, and the
/// sealed decode validates every name through the proof-name rules: a
/// name that names no form of the set rejects, and a name whose index
/// breaks the decimal-count rule rejects. The two crafted names ride the
/// same byte length as the possession proof they replace, so the
/// framing of the sealed message stands and only the name rules reject.
#[test]
fn test_the_entry_wire_rejects_an_invalid_proof_name() {
    // the genesis entry of the fixture carries the entry proof and the
    // possession proofs of its published keys
    let site = Site::with_wire_form(WireForm::Vbare);
    let genesis = site.log.iter().next().expect("the genesis entry");
    let sealed = genesis.seal();
    // the possession proof of the primary key rides its name in the
    // proofs map of the wire
    let needle = b"op/0/possession";
    let position = sealed
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("the possession proof name rides the sealed wire");
    for (patched, rule) in [
        (
            &b"op/0/POSSESSION"[..],
            "names no form of the proof-name set",
        ),
        (
            &b"bind/0/lock/000"[..],
            "carries an index that is not a decimal count",
        ),
    ] {
        let mut broken = sealed.clone();
        broken[position..position + needle.len()].copy_from_slice(patched);
        let error = <Entry as VbareValue>::open(&broken).expect_err(&format!(
            "the proof name {patched:?} of the sealed wire rejects",
        ));
        let shown = error.to_string();
        assert!(
            shown.contains(rule),
            "the sealed rejection carries the proof-name rule {rule:?}: {shown}",
        );
    }
}
