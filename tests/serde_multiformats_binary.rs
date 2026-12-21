// SPDX-License-Identifier: Apache-2.0

//! The binary serde form tests of the multiformats wire
//!
//! The postcard, bare, and CBOR round trips cover the binary form: the
//! value, the op, the binding, the entry, and the log, and the proof
//! purpose and the proof family. The binary member of the value carries
//! the canonical value frame of the multiformats build.

#![allow(clippy::pedantic, clippy::restriction)]

use common::{Site, kv_entry, value_op};
use multi_cid::Cid;
use multi_trait::Null as _;
use provenance_log::key::Key;
use provenance_log::lock::LockBinding;
use provenance_log::op::Op;
use provenance_log::proof::{Family, Purpose};
use provenance_log::value::Value;
use provenance_log::{Entry, Log};

#[test]
fn test_the_cid_link_postcard_carries_the_multiformats_bytes() {
    // the null CID of a genesis link, whose multiformats bytes are one
    // version codec varuint, one target codec varuint, and the
    // multihash bytes
    let cid = Cid::null();
    let multiformats = Vec::<u8>::from(cid.clone());
    assert_eq!(multiformats, Vec::from([0x01_u8, 0x00, 0x00, 0x00]));
    // the binary serde form rides the multiformats bytes under the
    // postcard byte-string length prefix
    let bytes = postcard::to_allocvec(&cid).expect("the cid serializes");
    assert_eq!(bytes, Vec::from([0x04_u8, 0x01, 0x00, 0x00, 0x00]));
    let decoded: Cid = postcard::from_bytes(&bytes).expect("the cid decodes");
    assert_eq!(decoded, cid);
}

mod common;

#[test]
fn test_the_value_round_trips_postcard() {
    for value in [
        Value::Nil,
        Value::Str("one".to_string()),
        Value::Data(vec![0x01, 0x02]),
    ] {
        let bytes = postcard::to_allocvec(&value).expect("the value serializes");
        let decoded: Value = postcard::from_bytes(&bytes).expect("the value deserializes");
        assert_eq!(decoded, value);
        // the postcard round trip is the same as one re-encode
        let again = postcard::to_allocvec(&decoded).expect("the decoded serializes");
        assert_eq!(again, bytes);
    }
}

#[test]
fn test_the_op_round_trips_postcard() {
    let path = Key::try_from("/one".to_string()).expect("the path builds");
    let ops = [
        Op::Update(path.clone(), Value::Str("one".to_string())),
        Op::Delete(path),
    ];
    for op in &ops {
        let bytes = postcard::to_allocvec(op).expect("the op serializes");
        let decoded: Op = postcard::from_bytes(&bytes).expect("the op deserializes");
        assert_eq!(&decoded, op);
    }
}

#[test]
fn test_the_lock_binding_round_trips_postcard() {
    let path = Key::try_from("/one".to_string()).expect("the path builds");
    let binding = LockBinding::new(
        path,
        (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
    )
    .expect("the binding builds");
    let bytes = postcard::to_allocvec(&binding).expect("the binding serializes");
    let decoded: LockBinding = postcard::from_bytes(&bytes).expect("the binding deserializes");
    assert_eq!(decoded, binding);
}

#[test]
fn test_the_entry_round_trips_postcard() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let bytes = postcard::to_allocvec(&entry).expect("the entry serializes");
    let decoded: Entry = postcard::from_bytes(&bytes).expect("the entry deserializes");
    assert_eq!(decoded, entry);
}

#[test]
fn test_the_log_round_trips_postcard() {
    let site = Site::new();
    let log = &site.log;
    let bytes = postcard::to_allocvec(log).expect("the log serializes");
    let decoded: Log = postcard::from_bytes(&bytes).expect("the log deserializes");
    assert_eq!(&decoded, log);
}

#[test]
fn test_the_purpose_and_family_round_trip_postcard() {
    for purpose in [Purpose::EventAuthorization, Purpose::KeyPublication] {
        let bytes = postcard::to_allocvec(&purpose).expect("the purpose serializes");
        let decoded: Purpose = postcard::from_bytes(&bytes).expect("the purpose deserializes");
        assert_eq!(decoded, purpose);
    }
    for family in [Family::Signature, Family::Mpcith] {
        let bytes = postcard::to_allocvec(&family).expect("the family serializes");
        let decoded: Family = postcard::from_bytes(&bytes).expect("the family deserializes");
        assert_eq!(decoded, family);
    }
}

#[test]
fn test_the_entry_and_value_round_trips_bare() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let bytes = serde_bare::to_vec(&entry).expect("the entry serializes");
    let decoded: Entry = serde_bare::from_slice(&bytes).expect("the entry deserializes");
    assert_eq!(decoded, entry);
    let value = Value::Str("one".to_string());
    let bytes = serde_bare::to_vec(&value).expect("the value serializes");
    let decoded: Value = serde_bare::from_slice(&bytes).expect("the value deserializes");
    assert_eq!(decoded, value);
}

#[test]
fn test_the_entry_and_value_round_trips_cbor_two() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let bytes = serde_cbor_2::to_vec(&entry).expect("the entry serializes");
    let decoded: Entry = serde_cbor_2::from_slice(&bytes).expect("the entry deserializes");
    assert_eq!(decoded, entry);
    let value = Value::Data(vec![0x07]);
    let bytes = serde_cbor_2::to_vec(&value).expect("the value serializes");
    let decoded: Value = serde_cbor_2::from_slice(&bytes).expect("the value deserializes");
    assert_eq!(decoded, value);
}
