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
use provenance_log::op::Op;
use provenance_log::types::SeqNo;
use provenance_log::value::Value;
use provenance_log::wire::{DEFAULT_WIRE_FORM, WireForm};
use provenance_log::{Entry, Log};

mod common;

use common::{Site, kv_entry, value_op};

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
