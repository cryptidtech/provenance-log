// SPDX-License-Identifier: Apache-2.0

//! The cross-form tests: the multiformats form and the sealed VBARE
//! form in one build
//!
//! Every type of the crate carries both wire forms in this build, so the
//! suite pins the form separations the one-wire-form rule holds: the
//! strict decode reads one form's bytes in the right decoder, the value
//! frame is the same bytes in both forms, and the content of one entry
//! stays the same across a multiformats round trip and a sealed round
//! trip, while the derived addresses differ.

use multi_trait::{EncodeInto, EncodeIntoBuffer as _, TryDecodeFrom};
use multi_util::serde::vbare::VbareValue as _;
use provenance_log::key::Key;
use provenance_log::op::Op;
use provenance_log::value::Value;
use provenance_log::wire::{DEFAULT_WIRE_FORM, WireForm};
use provenance_log::{Entry, Log};

mod common;

use common::{Site, kv_entry, value_op};

/// the byte form the both-forms build names its default
#[test]
fn test_the_default_form_is_the_multiformats_form() {
    assert_eq!(DEFAULT_WIRE_FORM, WireForm::Multiformats);
}

#[test]
fn test_the_value_frame_is_the_same_in_both_forms() {
    // the mf value frame equals the BARE value body byte for byte, so
    // the frame bytes the mf form carries equal the body bytes behind
    // the two sealed-header bytes
    for value in [
        Value::Nil,
        Value::Str("one".to_string()),
        Value::Data(vec![0x01, 0x02]),
    ] {
        let mut frame = Vec::new();
        value.encode_into_buffer(&mut frame);
        let sealed = value.seal();
        assert_eq!(sealed.len(), 2 + frame.len());
        assert_eq!(&sealed[2..], &frame[..]);
    }
}

#[test]
fn test_one_forms_bytes_reject_in_the_other_form() {
    // the mf entry frame opens with the sigil varuint, whose first byte
    // carries the continuation bit set, so it never reads as the sealed
    // header (01 00)
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let mf = EncodeInto::encode_into(&entry);
    assert_ne!(&mf[..2], &[0x01, 0x00]);
    // the sealed bytes carry the header, and the mf bytes carry none
    let sealed = entry.seal();
    assert_eq!(&sealed[..2], &[0x01, 0x00]);
    // the strict decode reads each form's bytes in that form's decoder
    let (mf_decoded, _rest) =
        <Entry as TryDecodeFrom>::try_decode_from(&mf).expect("the mf bytes decode");
    assert_eq!(&mf_decoded, &entry);
    let (sealed_decoded, _rest) =
        <Entry as TryDecodeFrom>::try_decode_from(&sealed).expect("the sealed bytes decode");
    assert_eq!(&sealed_decoded, &entry);
}

/// the op frame test, over both forms
#[test]
fn test_the_op_frames_sniff_their_forms() {
    let path = Key::try_from("/one".to_string()).expect("the path builds");
    for op in [
        Op::Update(path.clone(), Value::Str("one".to_string())),
        Op::Delete(path),
    ] {
        // the mf frame of the delete op opens with the tag byte, then
        // the length envelope of the path, so it carries no sealed
        // header on any path of this version
        let mf = EncodeInto::encode_into(&op);
        if matches!(op, Op::Delete(_)) {
            assert_eq!(mf[0], 1);
            assert_ne!(mf[1], 0, "the path envelope of a non-empty path");
        }
        let (decoded, _rest) =
            <Op as TryDecodeFrom>::try_decode_from(&mf).expect("the mf op decodes");
        assert_eq!(&decoded, &op);
        // the sealed op opens with the schema version header
        let sealed = op.seal();
        assert_eq!(&sealed[..2], &[0x01, 0x00]);
        let (decoded, _rest) =
            <Op as TryDecodeFrom>::try_decode_from(&sealed).expect("the sealed op decodes");
        assert_eq!(&decoded, &op);
    }
}

#[test]
fn test_the_entry_content_stays_the_same_across_the_forms() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    // the mf frame round trips
    let mf = EncodeInto::encode_into(&entry);
    let (mf_decoded, _rest) =
        <Entry as TryDecodeFrom>::try_decode_from(&mf).expect("the mf bytes decode");
    assert_eq!(&mf_decoded, &entry);
    assert_eq!(EncodeInto::encode_into(&mf_decoded), mf);
    // the sealed frame round trips
    let sealed = entry.seal();
    let (sealed_decoded, _rest) =
        <Entry as TryDecodeFrom>::try_decode_from(&sealed).expect("the sealed bytes decode");
    assert_eq!(&sealed_decoded, &entry);
    assert_eq!(sealed_decoded.seal(), sealed);
    // the derived addresses differ: each address digests the canonical
    // bytes of the entry's own form, and the two framings differ
    assert_eq!(mf_decoded.address(), entry.address());
    assert_ne!(sealed_decoded.address(), entry.address());
    // each form re-encodes to itself, and no form re-encodes to the
    // other form's bytes
    assert_ne!(mf, sealed);
    assert_ne!(EncodeInto::encode_into(&sealed_decoded), mf);
}

#[test]
fn test_the_log_content_stays_the_same_across_the_forms() {
    let site = Site::new();
    let log = &site.log;
    // the mf frame round trips
    let mf = EncodeInto::encode_into(log);
    let (mf_decoded, _rest) =
        <Log as TryDecodeFrom>::try_decode_from(&mf).expect("the mf bytes decode");
    assert_eq!(&mf_decoded, log);
    assert_eq!(EncodeInto::encode_into(&mf_decoded), mf);
    // the sealed frame round trips
    let sealed = log.seal();
    let (sealed_decoded, _rest) =
        <Log as TryDecodeFrom>::try_decode_from(&sealed).expect("the sealed bytes decode");
    assert_eq!(sealed_decoded.seal(), sealed);
    assert_ne!(mf, sealed);
    // every entry of the two forms carries the same content, and the
    // derived addresses differ: each entry address digests the
    // canonical bytes of the entry's own form, while the foot and head
    // links ride the log wire as one multihash value in both forms
    let built: Vec<&Entry> = log.iter().collect();
    let decoded: Vec<&Entry> = sealed_decoded.iter().collect();
    assert_eq!(built.len(), decoded.len());
    for (item, other) in built.into_iter().zip(decoded) {
        assert_eq!(item, other);
        assert_ne!(item.address(), other.address());
    }
    assert_eq!(&sealed_decoded.foot, &log.foot);
    assert_eq!(&sealed_decoded.head, &log.head);
}
