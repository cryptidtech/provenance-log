// SPDX-License-Identifier: Apache-2.0

//! The serde form tests of the sealed VBARE wire
//!
//! The binary form carries the active wire of the type as one byte
//! string member of the postcard envelope: the sealed message under the
//! `vbare` feature. The readable form carries the named struct of the
//! value, the op, the binding, the entry, and the log.
//!
//! The six guideline formats exercise the two branches of the serde
//! impls: the three readable formats carry the named struct (serde_json,
//! toml, yaml_serde), and the three binary formats carry the frame of
//! the value (postcard, serde_bare, serde_cbor_2). The binary frame body
//! is the same in every wire form, so the round trip of one format
//! pins the same bytes across the builds.

#![allow(clippy::pedantic, clippy::restriction)]

use common::{Site, kv_entry, value_op};
use provenance_log::key::Key;
use provenance_log::lock::LockBinding;
use provenance_log::op::Op;
use provenance_log::value::Value;
use provenance_log::{Entry, Log};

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
fn test_the_entry_binary_round_trips() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let bytes = postcard::to_allocvec(&entry).expect("the entry serializes");
    let decoded: Entry = postcard::from_bytes(&bytes).expect("the entry deserializes");
    assert_eq!(decoded, entry);
}

#[test]
fn test_the_log_binary_round_trips() {
    let site = Site::new();
    let log = &site.log;
    let bytes = postcard::to_allocvec(log).expect("the log serializes");
    let decoded: Log = postcard::from_bytes(&bytes).expect("the log deserializes");
    assert_eq!(&decoded, log);
}

#[test]
fn test_the_entry_round_trips_json() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = serde_json::to_string(&entry).expect("the entry serializes");
    let decoded: Entry = serde_json::from_str(&text).expect("the entry deserializes");
    assert_eq!(decoded, entry);
}

#[test]
fn test_the_log_round_trips_json() {
    let site = Site::new();
    let log = &site.log;
    let text = serde_json::to_string(log).expect("the log serializes");
    let decoded: Log = serde_json::from_str(&text).expect("the log deserializes");
    assert_eq!(&decoded, log);
}

#[test]
fn test_the_value_round_trips_json() {
    for value in [
        Value::Nil,
        Value::Str("one".to_string()),
        Value::Data(vec![0x07]),
    ] {
        let text = serde_json::to_string(&value).expect("the value serializes");
        let decoded: Value = serde_json::from_str(&text).expect("the value deserializes");
        assert_eq!(decoded, value);
    }
}

#[test]
fn test_the_entry_and_value_round_trips_toml() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = toml::to_string(&entry).expect("the entry serializes");
    let decoded: Entry = toml::from_str(&text).expect("the entry deserializes");
    assert_eq!(decoded, entry);
    let value = Value::Data(vec![0x07]);
    let text = toml::to_string(&value).expect("the value serializes");
    let decoded: Value = toml::from_str(&text).expect("the value deserializes");
    assert_eq!(decoded, value);
}

#[test]
fn test_the_entry_and_value_round_trips_yaml() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = yaml_serde::to_string(&entry).expect("the entry serializes");
    let decoded: Entry = yaml_serde::from_str(&text).expect("the entry deserializes");
    assert_eq!(decoded, entry);
    let value = Value::Data(vec![0x07]);
    let text = yaml_serde::to_string(&value).expect("the value serializes");
    let decoded: Value = yaml_serde::from_str(&text).expect("the value deserializes");
    assert_eq!(decoded, value);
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
