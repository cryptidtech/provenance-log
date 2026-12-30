// SPDX-License-Identifier: Apache-2.0

//! The fail-first pins of plan 0005, phase 8
//!
//! Every pin names the rejection the phase's fixes implement, in the
//! error form the fix reports: the strict multikey decode keyed on the
//! canonical bytes (PL-02), the append rules and the chain-anchor
//! cross-checks of the verify (PL-05), the lipmaa range and the fork
//! genesis rule (PL-06), the decode malleability rejections of the
//! frames (PL-10), the entry-count cap at the append (PL-17), and the
//! decode rejection of the `MPCitH` wire form (the family removal). The
//! RED run of this file fails at the base commit, and the fixes of the
//! phase turn every pin green.
//!
//! The wire splices of this file build hostile byte forms out of real
//! fixture wires: the walk follows the canonical field order of the
//! multiformats frames, and each splice writes back a structurally
//! valid frame whose decoded form re-encodes to different bytes.

#[path = "common/mod.rs"]
mod common;

use common::{
    Signer, Site, append_site_entry, bytes_value, custom_lock, custom_verifier, data_op, digest_of,
    genesis_prover_twin, links_of, merkle_lamport_vlad_key, next_seqno, public_bytes, push,
    reference, stage_appended_entry, standing_bindings, standing_inputs, zero_entry,
};
use multi_cid::Cid;
use multi_cid::cid::Builder;
use multi_codec::Codec;
use multi_key::Multikey;
use multi_proof::provider::CryptoProvider as _;
use multi_proof::{Context as _, Stack};
#[cfg(not(feature = "pqc"))]
use multi_sig::{AttrId, Multisig};
use multi_trait::{EncodeInto as _, EncodeIntoBuffer as _, Null as _, TryDecodeFrom};
use multi_transcript::TranscriptRole;
use multi_util::{Varbytes, Varuint};
use multi_vlad::{Builder as VladBuilder, Vlad};
use provenance_log::Log;
use provenance_log::context::EntryContext;
use provenance_log::engine::LockInstruction;
use provenance_log::entry::{BuildInputs, Builder as EntryBuilder, SIGIL};
use provenance_log::error::{EntryError, Error, KeyError, LogError, ProposalError};
use provenance_log::lock::{LockBinding, ProofName};
use provenance_log::log::Builder as LogBuilder;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::{Family, Multiproof, Purpose};
use provenance_log::provider::PlogProvider;
#[cfg(not(feature = "pqc"))]
use provenance_log::provider::ProviderError;
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK, genesis_lock};
use provenance_log::types::{SeqNo, Version};
use provenance_log::wire::vlad_message_bytes;
use provenance_log::{Entry, Key, Op, Value};
use std::collections::BTreeMap;
use std::str::FromStr as _;

/// a site whose log carries one genesis entry over the standing inputs
#[must_use]
fn site_with_one_append() -> Site {
    let mut site = Site::new();
    let bindings = standing_bindings(&site);
    let _ = append_site_entry(&mut site, &[], bindings, Vec::new());
    site
}

/// the appended entry of the site, whose sequence number carries one
#[must_use]
fn appended_entry(site: &Site) -> provenance_log::Entry {
    site.log
        .iter()
        .find(|entry| entry.seqno().as_u64() == 1)
        .expect("the appended entry sits in the site log")
        .clone()
}

/// the multiformats wire of the op payload: the op count, then the ops
fn wire_ops(ops: &[Op]) -> Vec<u8> {
    let mut out = Vec::new();
    (ops.len() as u64).encode_into_buffer(&mut out);
    for op in ops {
        op.encode_into_buffer(&mut out);
    }
    out
}

/// the multiformats entry wire of the body fields alone: the sigil
/// frame, the version, the vlad, the links, the sequence number, the op
/// payload, and an empty binding section and empty proof section
///
/// The field forms mirror `multiformats::entry::encode_body_into` byte
/// for byte, so the wire decodes at the base commit.
#[must_use]
fn wire_entry(vlad: &Vlad, prev: &Cid, lipmaa: &Cid, seqno: u64, ops: &[Op]) -> Vec<u8> {
    let mut wire = Vec::new();
    u64::from(SIGIL).encode_into_buffer(&mut wire);
    Version::CURRENT.as_u64().encode_into_buffer(&mut wire);
    wire.extend(vlad.encode_into());
    prev.encode_into_buffer(&mut wire);
    lipmaa.encode_into_buffer(&mut wire);
    seqno.encode_into_buffer(&mut wire);
    wire.extend(wire_ops(ops));
    0u64.encode_into_buffer(&mut wire);
    0u64.encode_into_buffer(&mut wire);
    wire
}

/// the entry of one suite wire, which the suite treats as decodable
#[must_use]
fn entry_from_wire(wire: &[u8]) -> provenance_log::Entry {
    let (entry, rest) = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(wire)
        .expect("the suite wire decodes at the base commit");
    assert!(rest.is_empty(), "the suite wire reads to the end");
    entry
}

/// the prev-link and sequence-number spans of the entry wire, over the
/// canonical header walk of the frame
///
/// The spans index the open frame, so the splice of one field keeps
/// every later field on its canonical form. The slot walk reads the
/// full VLAD at the genesis entry and the CID of the log VLAD at every
/// later entry, the forms the version-9 slot carries.
#[must_use]
fn entry_header_spans(wire: &[u8]) -> ((usize, usize), (usize, usize)) {
    let (_, rest1) = Codec::try_decode_from(wire).expect("the wire opens with the sigil frame");
    let (_, rest2) = u64::try_decode_from(rest1).expect("the wire carries the version");
    let rest3 = if let Ok((_, rest)) = Vlad::try_decode_from(rest2) {
        // the genesis slot carries the full VLAD
        rest
    } else {
        // the later slot carries the CID of the log VLAD
        let (_, rest) = Cid::try_decode_from(rest2).expect("the wire carries the vlad slot");
        rest
    };
    let (_, rest4) = Cid::try_decode_from(rest3).expect("the wire carries the prev link");
    let (_, rest5) = Cid::try_decode_from(rest4).expect("the wire carries the lipmaa link");
    let (_, rest6) = u64::try_decode_from(rest5).expect("the wire carries the sequence number");
    let prev = (wire.len() - rest3.len(), wire.len() - rest4.len());
    let seqno = (wire.len() - rest5.len(), wire.len() - rest6.len());
    (prev, seqno)
}

/// the wire with one field span replaced
#[must_use]
fn splice(wire: &[u8], span: (usize, usize), field: &[u8]) -> Vec<u8> {
    let mut out = wire[..span.0].to_vec();
    out.extend(field);
    out.extend(&wire[span.1..]);
    out
}

/// the wire whose sequence number carries the field bytes
#[must_use]
fn splice_seqno(wire: &[u8], field: &[u8]) -> Vec<u8> {
    let (_, seqno) = entry_header_spans(wire);
    splice(wire, seqno, field)
}

/// the wire whose prev link carries the null link
#[must_use]
fn splice_prev_to_null(wire: &[u8]) -> Vec<u8> {
    let (prev, _) = entry_header_spans(wire);
    splice(wire, prev, &Cid::null().encode_into())
}

/// the over-long varuint form of one small integer: the form decodes to
/// the value and re-encodes to the minimal form
#[must_use]
fn overlong(value: u64) -> Vec<u8> {
    Vec::from([((value & 0x7f) as u8) | 0x80, 0x00])
}

/// the varuint width of one small integer, the frame arithmetic the
/// slot splices ride
#[must_use]
fn varint_width(value: u64) -> usize {
    let mut probe = Vec::new();
    value.encode_into_buffer(&mut probe);
    probe.len()
}

/// the multiformats log wire of the links and entries, in the order the
/// call carries
///
/// The field forms mirror `multiformats::log::encode_into_buffer` byte
/// for byte, so the wire decodes at the base commit.
#[must_use]
fn wire_log(
    vlad: &Vlad,
    foot: &Cid,
    head: &Cid,
    entries: &[(Cid, &provenance_log::Entry)],
) -> Vec<u8> {
    let mut wire = Vec::new();
    u64::from(SIGIL).encode_into_buffer(&mut wire);
    Version::CURRENT.as_u64().encode_into_buffer(&mut wire);
    wire.extend(vlad.encode_into());
    foot.encode_into_buffer(&mut wire);
    head.encode_into_buffer(&mut wire);
    (entries.len() as u64).encode_into_buffer(&mut wire);
    for (link, entry) in entries {
        link.encode_into_buffer(&mut wire);
        entry.encode_into_buffer(&mut wire);
    }
    wire
}

/// an empty log under the vlad of the site, whose fork positions close
/// to their candidates
#[must_use]
fn empty_log(site: &Site) -> Log {
    provenance_log::log::Builder::new()
        .with_vlad(&site.vlad)
        .try_build()
        .expect("the empty fixture log builds")
}

/// one content-address link of the filler map, whose digest names the
/// index of the call
#[must_use]
fn filler_link(index: u64) -> Cid {
    Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::ProvenanceLogEntry)
        .with_hash(&digest_of(&index.to_le_bytes()))
        .try_build()
        .expect("the filler link is a valid Cidv1 form")
}

// ---------------------------------------------------------------------------
// PL-02: the strict multikey decode, keyed on the canonical bytes
// ---------------------------------------------------------------------------

/// the publication of the canonical key under an aliased extension
/// rejects at the typed ingest of the decode
///
/// The bytes are one real canonical key wire extended with trailing
/// octets: the base drops the extension at the key decode and accepts
/// the alias, so the wire decodes to the same key and re-encodes to
/// other bytes, and the phase fix holds the decode to the complete
/// form, so the extension rejects closed at the key-store ingest.
///
/// # Panics
///
/// Panics when the publication decodes.
#[test]
fn pl02_the_non_canonical_multikey_publication_rejects_at_the_decode() {
    let site = Site::new();
    let canonical = public_bytes(site.signer.key());
    // the aliased form: the canonical key wire, then two loose octets
    // the base key decode drops without a rejection
    let mut blob = canonical.clone();
    blob.extend([0x55u8, 0x66]);
    assert_ne!(
        blob, canonical,
        "the aliased form differs from the canonical form"
    );

    // the publication op of the aliased bytes under the /keys prefix
    let path = Key::try_from("/keys/test").expect("the publication path parses");
    let ops = [Op::Update(path, Value::Data(blob))];
    let wire = wire_entry(&site.vlad, &Cid::null(), &Cid::null(), 5, &ops);
    // the typed ingest holds the value to the key-store rules at the
    // decode: the base accepts the aliased form, the fix rejects it and
    // the gate names the rejection
    let decode = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(&wire);
    let Err(error) = decode else {
        panic!("the aliased key publication rejects at the decode");
    };
    assert!(
        matches!(
            error,
            Error::Proposal(ProposalError::KeysPathNotMultikey { .. })
        ),
        "the decode names the aliased form: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// PL-05: the append rules and the chain-anchor cross-checks
// ---------------------------------------------------------------------------

/// the append of an entry whose content address the log already carries
/// rejects on the duplicate-entry rule
///
/// The base shadows the map value silently, and the commit rewinds the
/// head and the count over the re-appended entry: the anchor rule binds
/// the link to the entries the log carries.
#[test]
fn pl05_the_entry_link_a_reappend_carries_rejects() {
    let mut site = site_with_one_append();
    let one = appended_entry(&site);
    let error = site
        .log
        .try_append(&one)
        .expect_err("the re-append of an entry the log carries rejects");
    assert!(
        matches!(error, Error::Log(LogError::DuplicateEntry(_))),
        "the append names the duplicate link: {error:?}"
    );
}

/// the verify rejects a log whose foot link names no genesis entry
///
/// The foot link is the anchor the chain starts at: a link that names
/// the null form while the log carries a genesis entry rejects before
/// any entry runs.
#[test]
fn pl05_the_verify_rejects_the_foot_link_outside_the_chain() {
    let site = site_with_one_append();
    let mut tampered = site.log;
    tampered.foot = Cid::null();
    let item = tampered
        .verify()
        .next()
        .expect("the tampered log still carries entries");
    let Err(error) = item else {
        panic!("the verify rejects the foot link that names no genesis entry");
    };
    assert!(
        matches!(error, Error::Log(LogError::FootLinkMismatch)),
        "the verify names the foot anchor: {error:?}"
    );
}

/// the verify rejects a log whose head link names no entry at the
/// highest sequence number
///
/// The head link is the anchor the chain ends at: a link that names the
/// null form while the log carries entries rejects before any entry
/// runs.
#[test]
fn pl05_the_verify_rejects_the_head_link_outside_the_chain() {
    let site = site_with_one_append();
    let mut tampered = site.log;
    tampered.head = Cid::null();
    let item = tampered
        .verify()
        .next()
        .expect("the tampered log still carries entries");
    let Err(error) = item else {
        panic!("the verify rejects the head link that names no highest entry");
    };
    assert!(
        matches!(error, Error::Log(LogError::HeadLinkMismatch)),
        "the verify names the head anchor: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// PL-06: the lipmaa range and the fork genesis rule
// ---------------------------------------------------------------------------

/// the spliced fork candidate of the test wires: the appended entry
/// whose prev link carries the null link and whose sequence number
/// carries the replacement, over an empty log
///
/// The splice keeps every other field on the canonical form of the real
/// entry, so the candidate decodes and the fork reaches its candidate
/// rules with the sequence number the test plants. The alleged link of
/// the candidate stays unverified at the fork, so the null prev link
/// passes the prev rule against the empty position.
#[must_use]
fn fork_candidate(one: &provenance_log::Entry, seqno: u64) -> provenance_log::Entry {
    let wire = splice_prev_to_null(&splice_seqno(&one.encode_canonical(), &seqno.encode_into()));
    entry_from_wire(&wire)
}

/// a fork candidate whose sequence number sits above the lipmaa range
/// rejects at the range rule
///
/// The candidate carries the highest sequence number the wire's
/// varuint frame carries: the lipmaa arithmetic of the fork runs in a
/// checked form that rejects the sequence number before any lipmaa
/// computation. The base
/// computes the backlink target in raw arithmetic and panics over such
/// a value.
#[test]
fn pl06_the_fork_candidate_above_the_lipmaa_range_rejects_at_the_range() {
    let site = site_with_one_append();
    let one = appended_entry(&site);
    let candidate = fork_candidate(&one, u64::MAX >> 1);
    let log = empty_log(&site);
    let Err(error) = log.resolve_fork(&[candidate]) else {
        panic!("the candidate above the lipmaa range rejects at the range rule");
    };
    assert!(
        matches!(error, Error::Log(LogError::SeqnoBeyondLipmaa { .. })),
        "the fork names the range rejection: {error:?}"
    );
}

/// a fork candidate at the first position that is no genesis entry
/// rejects on the fork genesis rule
///
/// The candidate carries the null prev link and the sequence number
/// three, so the continuity rule of the first position stays silent and
/// the base resolves the candidate against the empty state; the fix
/// closes the first position to the genesis entry.
#[test]
fn pl06_the_fork_candidate_at_the_first_position_rejects_outside_the_genesis() {
    let site = site_with_one_append();
    let one = appended_entry(&site);
    let candidate = fork_candidate(&one, 3);
    let log = empty_log(&site);
    let Err(error) = log.resolve_fork(&[candidate]) else {
        panic!("the candidate at the first position rejects outside the genesis");
    };
    assert!(
        matches!(error, Error::Log(LogError::ForkNotGenesis { .. })),
        "the fork names the genesis rule: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// PL-10: the decode malleability rejections
// ---------------------------------------------------------------------------

/// the entry frame rejects the bytes after its wire body
///
/// The complete decoding form of the entry reads the frame to the end,
/// so two byte forms of one entry never decode.
#[test]
fn pl10_the_entry_wire_rejects_the_trailing_octets() {
    let site = site_with_one_append();
    let mut wire = appended_entry(&site).encode_canonical();
    wire.push(0x55);
    let decode = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(&wire);
    let Err(error) = decode else {
        panic!("the entry frame rejects the trailing octets");
    };
    assert!(
        matches!(error, Error::Entry(EntryError::TrailingOctets(_))),
        "the entry names the trailing octets: {error:?}"
    );
}

/// the lock container of an entry rejects the bytes inside its envelope
///
/// The varbytes envelope of a binding bounds the Multiproof, and the
/// container decodes completely inside the envelope: a byte after the
/// Multiproof rejects on the container rule.
///
/// # Panics
///
/// Panics when the fixture genesis wire carries an unexpected frame.
#[test]
fn pl10_the_lock_container_of_an_entry_bounds_its_bytes() {
    let site = Site::new();
    let genesis = site
        .log
        .iter()
        .find(|entry| entry.seqno().as_u64() == 0)
        .expect("the genesis entry sits in the site log")
        .clone();
    // the walk to the bindings of the genesis wire: the sigil frame,
    // the version, the vlad, the links, the sequence number, the op
    // payload, and the binding count
    let wire = genesis.encode_canonical();
    let (_, r2) = Codec::try_decode_from(wire.as_slice()).expect("the sigil frame");
    let (_, r3) = u64::try_decode_from(r2).expect("the version");
    let (_, r4) = Vlad::try_decode_from(r3).expect("the vlad");
    let (_, r5) = Cid::try_decode_from(r4).expect("the prev link");
    let (_, r6) = Cid::try_decode_from(r5).expect("the lipmaa link");
    let (_, r7) = u64::try_decode_from(r6).expect("the sequence number");
    let (num_ops, r8) = u64::try_decode_from(r7).expect("the op count");
    let mut cursor = r8;
    for _ in 0..num_ops {
        let (_, rest) =
            <Op as TryDecodeFrom>::try_decode_from(cursor).expect("the fixture op reads");
        cursor = rest;
    }
    let (num_locks, after_locks_count) = u64::try_decode_from(cursor).expect("the binding count");
    // the bindings, with the container envelope of the first one
    let mut cursor = after_locks_count;
    for position in 0..num_locks {
        let (_, rest1) =
            <Key as TryDecodeFrom>::try_decode_from(cursor).expect("the binding path reads");
        let envelope_start = wire.len() - rest1.len();
        let (container, rest2) =
            Varbytes::try_decode_from(rest1).expect("the container envelope reads");
        if position == 0 {
            // the rebuild of the envelope with one byte after the
            // Multiproof inside it: the length covers the extra byte,
            // so the varbytes frame stays valid and the container
            // carries a loose tail
            let content = container.to_inner();
            let mut out = wire[..envelope_start].to_vec();
            ((content.len() as u64) + 1).encode_into_buffer(&mut out);
            out.extend(&content);
            out.push(0x00);
            out.extend(rest2);
            let decode = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(&out);
            let Err(error) = decode else {
                panic!("the entry frame rejects the container tail");
            };
            assert!(
                matches!(error, Error::Entry(EntryError::LockContainerTail(_))),
                "the entry names the container tail: {error:?}"
            );
            return;
        }
        cursor = rest2;
    }
    panic!("the fixture genesis wires no binding");
}

/// the log frame rejects the bytes after its wire body
///
/// The complete decoding form of the log reads the frame to the end, so
/// two byte forms of one log never decode.
#[test]
fn pl10_the_log_wire_rejects_the_trailing_octets() {
    let site = site_with_one_append();
    let mut wire = Vec::new();
    site.log.encode_into_buffer(&mut wire);
    wire.push(0x55);
    let Err(error) = <Log as TryDecodeFrom>::try_decode_from(&wire) else {
        panic!("the log frame rejects the trailing octets");
    };
    assert!(
        matches!(error, Error::Log(LogError::TrailingOctets(_))),
        "the log names the trailing octets: {error:?}"
    );
}

/// the name path rejects the doubled separator
///
/// The name-path rule of the spec holds one name between two
/// separators: the base strips the empty segment and accepts the path,
/// and the decode must reject it closed, because the path would
/// re-encode to a different form.
#[test]
fn pl10_the_name_path_rejects_the_empty_segment() {
    let key = Key::try_from(String::from("/keys//test"));
    let Err(error) = key else {
        panic!("the doubled separator of the name path rejects");
    };
    assert!(
        matches!(error, Error::Key(KeyError::EmptyPathSegment(_))),
        "the key names the empty segment: {error:?}"
    );
}

/// the name path rejects the dot segments
///
/// The name-path rule of the spec carries one name per segment, whose
/// form a `.` or a `..` segment muddles: a path whose segment names
/// itself or the parent would re-resolve a name the state carries
/// against a binding whose target the locks hold, so the parse rejects
/// both dot segments closed.
#[test]
fn pl12_the_name_path_rejects_the_dot_segments() {
    for path in ["/keys/../test", "/keys/./test", "/keys/test/.."] {
        let Err(error) = Key::try_from(String::from(path)) else {
            panic!("the dot segment of the name path rejects: {path}");
        };
        assert!(
            matches!(error, Error::Key(_)),
            "the key rejects the dot segment of {path}: {error:?}"
        );
    }
}

/// the name path rejects the control characters
///
/// The name-path rule of the spec carries one name per segment, whose
/// bytes a control character muddles: the separator class of a control
/// byte and the printable form the path carries disagree, so the parse
/// rejects every path that carries one closed.
#[test]
fn pl12_the_name_path_rejects_the_control_characters() {
    for path in [
        "/keys/test\u{0}",
        "/keys/te\u{9}st",
        "/keys/te\u{1F}st",
        "/keys/te\u{7F}st",
    ] {
        let Err(error) = Key::try_from(String::from(path)) else {
            panic!("the control character of the name path rejects: {path:?}");
        };
        assert!(
            matches!(error, Error::Key(_)),
            "the key rejects the control character of {path:?}: {error:?}"
        );
    }
}

/// the key frame rejects the bytes after its wire body
///
/// The complete decoding form of the name path reads the frame to the
/// end, so two byte forms of one key never decode.
#[test]
fn pl10_the_key_wire_rejects_the_trailing_octets() {
    let mut wire = Vec::new();
    "/keys/test".len().encode_into_buffer(&mut wire);
    wire.extend_from_slice(b"/keys/test");
    wire.push(0x55);
    let Err(error) = Key::try_from(wire.as_slice()) else {
        panic!("the key frame rejects the trailing octets");
    };
    assert!(
        matches!(error, Error::Key(KeyError::TrailingOctets(_))),
        "the key names the trailing octets: {error:?}"
    );
}

/// the log decode requires the ascending link order of the entry map
///
/// The entries of the log ride the wire in the ascending content order
/// of the map: the wire with the entries outside the order rejects, so
/// two byte forms of one log never decode.
#[test]
fn pl10_the_log_decode_requires_the_ascending_link_order() {
    let site = site_with_one_append();
    let genesis = site
        .log
        .iter()
        .find(|entry| entry.seqno().as_u64() == 0)
        .expect("the genesis entry sits in the site log")
        .clone();
    let one = appended_entry(&site);
    let genesis_link = genesis.address().clone();
    let one_link = one.address().clone();
    // the wire outside the ascending order: the addresses of the
    // content ride the keys of the site, so the pairs sort by their
    // links into the descending form, whatever the keys made
    let mut outside = [(one_link.clone(), &one), (genesis_link.clone(), &genesis)];
    outside.sort_by(|a, b| b.0.cmp(&a.0));
    let descending = wire_log(&site.vlad, &genesis_link, &one_link, &outside);
    let Err(error) = <Log as TryDecodeFrom>::try_decode_from(&descending) else {
        panic!("the log decode rejects the links outside the ascending order");
    };
    assert!(
        matches!(error, Error::Log(LogError::UnorderedLinks)),
        "the log names the link order: {error:?}"
    );
}

/// the entry decode requires the canonical re-encoding of the frame
///
/// The entry wire whose sequence number carries the over-long varuint
/// form decodes to an entry whose canonical bytes differ from the wire:
/// the decode must hold the bytes to their canonical form.
#[test]
fn pl10_the_entry_decode_requires_the_canonical_reencode() {
    let site = site_with_one_append();
    let wire = splice_seqno(&appended_entry(&site).encode_canonical(), &overlong(1));
    let Err(error) = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(&wire) else {
        panic!("the entry decode rejects the non-canonical wire");
    };
    assert!(
        matches!(error, Error::Entry(EntryError::NonCanonicalEncoding)),
        "the entry names the canonical form: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// PL-20: the vlad-led slot of the entry frame
// ---------------------------------------------------------------------------

/// the vlad-led slot of the entry frame reports the vlad rejection
///
/// The slot of the entry frame branches on the leading codec: the vlad
/// sigil opens the wire of the genesis vlad, and the version-one lead
/// opens the wire of the CID the entries above the genesis carry, so
/// the two leads name disjoint forms and no CID opens with the vlad
/// sigil. The slot whose lead carries the vlad sigil and whose vlad
/// wire carries no valid form reports the rejection of the vlad
/// decode, which the CID fallthrough shadowed: the fallthrough turned
/// the vlad rejection into the CID rejection of a sigil the CID
/// version never carries.
///
/// # Panics
///
/// Panics when the vlad-led slot of the entry frame decodes, or when
/// the rejection names the CID form.
#[test]
fn pl20_the_vlad_led_slot_of_the_entry_frame_reports_the_vlad_rejection() {
    let site = site_with_one_append();
    let entry = appended_entry(&site);
    let wire = entry.encode_canonical();
    // the slot span: the rule CID the entry carries, between the sigil
    // and the version frames, ahead of the previous link
    let carried = entry
        .vlad_cid()
        .expect("the appended entry carries the rule CID");
    let version_width = varint_width(Version::CURRENT.as_u64());
    let slot_span = (
        varint_width(u64::from(SIGIL)) + version_width,
        varint_width(u64::from(SIGIL)) + version_width + carried.encode_into().len(),
    );
    // the vlad-led slot: the vlad sigil varuint, and bytes the vlad
    // wire carries no form of
    let mut slot = u64::from(Codec::Vlad).encode_into();
    slot.extend_from_slice(&[0x51, 0x52, 0x53, 0x54]);
    let spliced = splice(&wire, slot_span, &slot);
    let Err(error) = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(&spliced) else {
        panic!("the vlad-led slot of the entry frame decodes");
    };
    assert!(
        matches!(error, Error::Multivlad(_)),
        "the vlad-led slot names the vlad rejection: {error:?}",
    );
}

/// the null vlad of the entry slot rejects as the vlad error
///
/// The null VLAD carries a wire form of its own: a slot whose bytes
/// encode the null sentinel still leads with the vlad codec, so the
/// slot decode runs the VLAD path, and the structural rules of the
/// VLAD reject the sentinel as `Error::Multivlad`, never with the CID
/// error of the slot decode.
#[test]
fn pl20_the_null_vlad_of_the_entry_slot_rejects_as_multivlad() {
    let site = site_with_one_append();
    let entry = appended_entry(&site);
    let wire = entry.encode_canonical();
    // the slot span: the rule CID the entry carries, between the sigil
    // and the version frames, ahead of the previous link
    let carried = entry
        .vlad_cid()
        .expect("the appended entry carries the rule CID");
    let version_width = varint_width(Version::CURRENT.as_u64());
    let slot_span = (
        varint_width(u64::from(SIGIL)) + version_width,
        varint_width(u64::from(SIGIL)) + version_width + carried.encode_into().len(),
    );
    // the null-vlad slot: the wire bytes of the null sentinel
    let slot: Vec<u8> = Vec::from(&Vlad::null());
    let spliced = splice(&wire, slot_span, &slot);
    let Err(error) = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(&spliced) else {
        panic!("the null-vlad slot of the entry frame decodes");
    };
    assert!(
        matches!(error, Error::Multivlad(_)),
        "the null-vlad slot names the vlad rejection: {error:?}",
    );
}

// ---------------------------------------------------------------------------
// PL-17: the entry-count cap at the append
// ---------------------------------------------------------------------------

/// the append enforces the entry count of the log
///
/// the map of the log carries one filler link per entry of the cap,
/// over one thin entry whose vlad is the null form, and the next
/// append rejects on the count before any replay runs: the base
/// replays the filled log and rejects on its entry rules instead, and
/// the fix names the cap rejection.
#[test]
fn pl17_the_append_enforces_the_entry_count_of_the_log() {
    let mut site = site_with_one_append();
    let one = appended_entry(&site);
    // the thin filler: the map stores one entry per filler link, whose
    // zero fields keep the fixture inside the memory of the suite
    // process, and whose null vlad the build rules keep
    let fillers = zero_entry(&[]);
    let count = provenance_log::limits::MAX_ENTRIES_PER_LOG;
    let span = u64::try_from(count).expect("the entry count cap fits a u64");
    // the fill stops at the cap: the map carries the entries of the
    // site log first, and the fillers ride the links above their count
    let existing = u64::try_from(site.log.entries.len()).expect("the logged count fits a u64");
    for index in existing..span {
        site.log.entries.insert(filler_link(index), fillers.clone());
    }
    assert_eq!(site.log.entries.len(), count, "the fixture fills the map");
    let error = site
        .log
        .try_append(&one)
        .expect_err("the append at the cap rejects");
    assert!(
        matches!(error, Error::Log(LogError::TooManyEntries(..))),
        "the append names the entry count: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// the family removal: the MPCitH wire rejects
// ---------------------------------------------------------------------------

/// the wire id one of the family carries the `MPCitH` wire form at the
/// base, and the family set keeps the form outside: both the wire
/// form and the canonical name form reject
#[test]
fn mp08_the_mpcith_family_rejects_at_every_form() {
    let Err(error) = Family::try_decode_from(&[1u8]) else {
        panic!("the MPCitH wire id rejects at the decode");
    };
    assert!(
        matches!(error, multi_trait::Error::InvalidEncoding { .. }),
        "the family names the wire rejection: {error:?}"
    );
    let Err(error) = Family::from_str("mpcith") else {
        panic!("the MPCitH name rejects at the name form");
    };
    assert_eq!(error.kind(), "family", "the name form names the family");
}

// ---------------------------------------------------------------------------
// PL-11: every binding is a grant, and the grant checks carry their detail
// ---------------------------------------------------------------------------

/// the provider whose every check passes, and whose verdict carries no
/// detail
///
/// The check-answer provider of the grant pins: every check it answers
/// passes, and the verdict names no key, scheme class, or one-time leaf,
/// so a run whose grant check rides the pass carries a detail-less pass.
mod no_detail {
    use multi_proof::{CryptoProvider, MpcithInputs, Verdict};
    use provenance_log::provider::PassDetailled;

    /// the provider whose every check passes
    #[derive(Debug)]
    pub struct NoDetailProvider;

    /// the error of the passing provider, which no method raises
    #[derive(Debug)]
    pub struct NoDetailError;

    impl core::fmt::Display for NoDetailError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "the passing provider does no work")
        }
    }

    impl std::error::Error for NoDetailError {}

    /// the check verdict of the passing provider, always passed
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NoDetailVerdict;

    impl Verdict for NoDetailVerdict {
        fn passed(&self) -> bool {
            true
        }
    }

    impl PassDetailled for NoDetailVerdict {
        fn pass_detail(&self) -> Option<&provenance_log::provider::PassDetail> {
            None
        }
    }

    impl CryptoProvider for NoDetailProvider {
        type Check = NoDetailVerdict;
        type Error = NoDetailError;

        fn hash(&self, data: &[u8], _codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
            Ok(data.to_vec())
        }

        fn sign(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok([0x11, 0x22].to_vec())
        }

        fn encapsulate(
            &self,
            _plaintext: &[u8],
            _public_key: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok([0x33, 0x44].to_vec())
        }

        fn check_decapsulate(
            &self,
            _sealed: &[u8],
            _expected: &[u8],
            _key_handle: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NoDetailVerdict)
        }

        fn check_combined_signature(
            &self,
            _signature: &[u8],
            _expected_msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NoDetailVerdict)
        }

        fn check_detached_signature(
            &self,
            _context: &[u8],
            _signature: &[u8],
            _msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NoDetailVerdict)
        }

        fn check_preimage(
            &self,
            _preimage: &[u8],
            _digest: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NoDetailVerdict)
        }

        fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
            Ok(NoDetailVerdict)
        }

        fn prove_possession(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(b"possession-proof".to_vec())
        }

        fn check_possession(
            &self,
            _context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(NoDetailVerdict)
        }
    }
}

/// the collection of a binding the root grant covers rejects the
/// binding that carries no grant
///
/// The grant rule of the lock rules holds every binding of every
/// collection to a grant, and the binding at `/` sits in every
/// collection, so the collection check alone leaves the other bindings
/// the grant rule never reaches: a lock whose verifier transcript
/// carries no grant check rides the standing root grant into the list,
/// and the entry carries the plain lock the gate proves nothing for.
#[test]
fn pl11_the_collection_of_a_binding_rejects_the_binding_that_carries_no_grant() {
    let mut site = Site::new();
    // the verifier of the lock carries no grant-tag check form: its
    // equality check is a check the grant set names not, so the lock is
    // no grant
    let no_grant = custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/ctx/entry/body"),
            bytes_value(b"sub-run"),
            bytes_value(b"sub-challenge"),
            bytes_value(&public_bytes(site.signer.key_of(0))),
            reference("proof"),
            reference("signer"),
        ],
        vec![push(2), push(1), LockInstruction::CheckEqVerify],
        vec![
            push(2),
            push(1),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    );
    let binding = LockBinding::new(
        Key::try_from("/audit/").expect("the audit path parses"),
        no_grant,
    )
    .expect("the audit binding builds");
    // the list keeps the standing pair, whose unchanged bindings the
    // replay proves nothing for, and orders the new binding between
    // them: the ascending path order the list carries
    let bindings = LockBinding::canonical(vec![
        site.root_binding.clone(),
        binding,
        site.keys_binding.clone(),
    ])
    .expect("the binding triple canonicalizes");
    let inputs = standing_inputs(&site.signer, bindings, standing_bindings(&site));
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    let rejected = site.log.try_append(&staged);
    assert!(
        rejected.is_err(),
        "the entry whose binding carries no grant rejects at the gate: {rejected:?}"
    );
}

/// the run whose grant check rides the pass carries the detail of the
/// check that passed
///
/// The pass of a run names the check that passed, and the check of a
/// grant speaks for the key, the scheme class, and the one-time leaf
/// the run rode: a passed grant check whose verdict names no detail is
/// a permission that speaks for nobody, so the run rejects with the
/// grant detail the check misses.
#[test]
fn pl11_the_run_whose_grant_check_rides_the_pass_carries_its_detail() {
    let site = Site::new();
    let genesis = &site.log.entries[&site.log.foot];
    // the verifier of the lock checks one detached signature, whose
    // plain form records the pass of the run at its count, and the
    // passing provider answers with no detail
    let lock = custom_verifier(
        Purpose::EventAuthorization,
        vec![
            bytes_value(b"proof-bytes"),
            bytes_value(b"message-bytes"),
            bytes_value(b"public-key-bytes"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::CheckDetachedSignature,
        ],
    );
    let committed = site.committed.clone();
    let mut stack = Stack::new();
    let outcome = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        genesis,
        &lock,
        &no_detail::NoDetailProvider,
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    assert!(
        outcome.is_err(),
        "the grant check whose verdict carries no detail rejects: {outcome:?}"
    );
}

// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// PL-03: the leaf index of an XMSS signature names the leaf its bytes carry
// ---------------------------------------------------------------------------

/// one honest Xmss-SHA2-10-256 signature over one leaf, with the signer
/// that minted it
///
/// The `pqc` profile drops the XMSS rows the pin drives at the key
/// builder and at every purpose list, so the pin rides the builds
/// whose provider serves the row.
///
/// # Panics
///
/// Panics when a well formed step rejects: the suite treats the XMSS
/// flow as sound.
#[cfg(not(feature = "pqc"))]
#[must_use]
fn xmss_signed_wire() -> (PlogProvider, Vec<u8>, Vec<u8>, Vec<u8>) {
    let key =
        multi_key::Builder::new_from_random_bytes(Codec::XmssSha210256Priv, &mut rand_010::rng())
            .expect("the xmss key builder stages")
            .try_build()
            .expect("the xmss key mints");
    let public = public_bytes(&key);
    let signer = PlogProvider::new(Purpose::EventAuthorization, Vec::from([key]))
        .persist_with(|_successor: &Multikey| {});
    let challenge = Vec::from(b"the xmss leaf one signature spends".as_slice());
    let wire = signer
        .sign(&[], &challenge, &public)
        .expect("the xmss signer signs one leaf");
    (signer, wire, challenge, public)
}

/// the leaf a verified XMSS signature spends is the leaf its bytes
/// carry
///
/// The sign consumed leaf 0 of the signer's ring, and the check of the
/// honest wire over the fresh checker records the leaf the signature
/// bytes carry: the detached XMSS form opens at its leaf header, whose
/// first four bytes the ledger reads, and the honest wire records leaf
/// 0 alone.
#[cfg(not(feature = "pqc"))]
#[test]
fn pl03_the_leaf_an_xmss_signature_spends_rides_its_own_bytes() {
    let (signer, wire, challenge, public) = xmss_signed_wire();
    let mut leaf_zero = OneTimePairs::new();
    leaf_zero.insert(&public, 0);
    assert_eq!(
        signer.consumed_snapshot(),
        leaf_zero,
        "the sign of the honest xmss wire spends leaf 0"
    );
    let checker = PlogProvider::new(Purpose::EventAuthorization, Vec::new());
    let passed = checker
        .check_detached_signature(&[], &wire, &challenge, &public)
        .expect("the honest xmss signature checks");
    assert!(passed.passed(), "the honest xmss signature passes");
    assert_eq!(
        checker.consumed_snapshot(),
        leaf_zero,
        "the check of the honest xmss wire records its leaf 0"
    );
}

/// the leaf index the XMSS attribute names may not leave the leaf the
/// signature bytes carry
///
/// The `SigIndex` attribute of an XMSS signature is an unauthenticated
/// attribute: a submitter whose attribute names one leaf away from the
/// leaf the detached bytes carry re-serves a leaf the run's ledger
/// never saw. The walk reads the leaf index from the signature bytes
/// the proof binds, and the attribute whose leaf the bytes do not name
/// rejects, so a tampered ledger can not spend the one-time leaf the
/// signature bytes themselves cover.
#[cfg(not(feature = "pqc"))]
#[test]
fn pl03_the_leaf_index_of_the_xmss_attribute_may_not_leave_its_bytes() {
    let (_signer, wire, challenge, public) = xmss_signed_wire();
    // the tampered form: a decoded object whose leaf index attribute
    // names leaf 1, re-encoded over the same detached bytes
    let (mut ms, rest) = Multisig::try_decode_from(wire.as_slice()).expect("the xmss wire decodes");
    assert!(rest.is_empty(), "the xmss wire carries no trailing octets");
    ms.attributes
        .insert(AttrId::SigIndex, Vec::from(1u32.to_be_bytes()));
    let tampered = Vec::<u8>::from(&ms);
    // the check: the attribute names a leaf the bytes do not carry, and
    // the run rejects the form instead of spending the attribute's leaf
    let checker = PlogProvider::new(Purpose::EventAuthorization, Vec::new());
    let rejected = checker.check_detached_signature(&[], &tampered, &challenge, &public);
    assert!(
        matches!(&rejected, Err(ProviderError::Signature(_))),
        "the attribute whose leaf rides outside the signature bytes rejects: {rejected:?}"
    );
    assert!(
        checker.consumed_snapshot().is_empty(),
        "the rejected signature records no leaf of the run"
    );
    // the honest wire of the same key still checks, and its ledger
    // carries the leaf the bytes carry alone
    let honest = PlogProvider::new(Purpose::EventAuthorization, Vec::new());
    let passed = honest
        .check_detached_signature(&[], &wire, &challenge, &public)
        .expect("the honest xmss signature checks through the same run");
    assert!(passed.passed(), "the honest xmss signature passes");
    let mut record = OneTimePairs::new();
    record.insert(&public, 0);
    assert_eq!(
        honest.consumed_snapshot(),
        record,
        "the honest wire records the leaf its bytes carry alone"
    );
}

// ---------------------------------------------------------------------------
// PL-04: the two leaves of a genesis identity key ride the commit and the pass
// ---------------------------------------------------------------------------

/// one genesis log over the caller's VLAD, whose authorization proof
/// the leaf state of the caller's signer rides
///
/// The log carries one plain value op and the standing bindings none:
/// the build is deliberately permissive, so the rejection the replay
/// reports is the leaf rule's alone.
///
/// # Panics
///
/// Panics when a well formed build step rejects: the suites treat the
/// build side of the fixture as sound.
#[must_use]
fn pl04_genesis_log(
    minted: &multi_vlad::Minted,
    authorization_signer: &Multikey,
    ring: Vec<Multikey>,
) -> Log {
    let ops = vec![data_op(
        "/notes/genesis",
        b"the leaf-rule genesis carries one plain op",
    )];
    let mut proposed = Kvp::new();
    for op in &ops {
        proposed.apply_op(op).expect("the plain op applies");
    }
    let bindings = LockBinding::canonical(vec![
        LockBinding::new(Key::default(), (*ENTRY_AUTHORIZATION_LOCK).clone())
            .expect("the root binds"),
        LockBinding::new(
            Key::try_from("/keys/").expect("the keys path parses"),
            (*KEY_PUBLICATION_LOCK).clone(),
        )
        .expect("the keys binding binds"),
    ])
    .expect("the standing binding pair canonicalizes");
    let builder = PlogProvider::new(Purpose::EventAuthorization, ring)
        .persist_with(|_successor: &Multikey| {});
    let inputs = BuildInputs {
        // the genesis identity commit rides the build: the proof the
        // verification holds the genesis entry to
        vlad_commit: Some(Vec::from(&minted.commit)),
        bindings,
        governing: Vec::new(),
        op_signers: Vec::new(),
        change_signers: BTreeMap::new(),
        authorization_lock: genesis_prover_twin(&public_bytes(authorization_signer)),
        authorization_signer: public_bytes(authorization_signer),
        entry_proof: None,
        genesis: true,
    };
    let entry = EntryBuilder::new()
        .with_vlad(&minted.vlad)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &builder, &inputs)
        .expect("the leaf-rule genesis entry builds");
    LogBuilder::new()
        .with_vlad(&minted.vlad)
        .append_entry(&entry)
        .try_build()
        .expect("the leaf-rule genesis log builds")
}

/// the honest leaf order of one genesis pair
///
/// The combined identity commit rides leaf 0 of the depth-one pool, and
/// the detached genesis proof the ceremony's advanced leaf-1 state
/// signs. The log the pair assembles verifies end to end: the control
/// that keeps the leaf rules from tightening past the honest pair.
#[test]
fn pl04_the_honest_leaf_order_of_a_genesis_pair_verifies() {
    let identity = merkle_lamport_vlad_key();
    let container =
        genesis_lock(&public_bytes(&identity)).expect("the canonical genesis container builds");
    let (minted, leaf_one) = VladBuilder::default()
        .with_signing_key(&identity)
        .with_message(&vlad_message_bytes(&container))
        .try_build_advance()
        .expect("the identity commit builds");
    let log = pl04_genesis_log(&minted, &leaf_one, Vec::from([leaf_one.clone()]));
    let rejection = log.verify().find_map(Result::err);
    assert!(
        rejection.is_none(),
        "the honest leaf order of the genesis pair verifies: {rejection:?}"
    );
}

/// the genesis pass of the entry may not rerun the leaf the identity
/// commit spent
///
/// The detached genesis authorization whose one-time signature rides
/// leaf 0, the leaf the combined identity commit spent, re-uses a leaf
/// the log itself shows spent: the replay seeds the genesis run's
/// ledger with the leaf the commit rode, and the pass whose leaf the
/// seeds carry rejects, so a detached genesis authorization can not
/// ride the leaf the identity commit covered.
#[test]
fn pl04_the_genesis_pass_may_not_rerun_the_leaf_the_identity_commit_spent() {
    let identity = merkle_lamport_vlad_key();
    let container =
        genesis_lock(&public_bytes(&identity)).expect("the canonical genesis container builds");
    // the identity commit rides leaf 0: the honest combined form of the
    // ceremony
    let (minted, _leaf_one) = VladBuilder::default()
        .with_signing_key(&identity)
        .with_message(&vlad_message_bytes(&container))
        .try_build_advance()
        .expect("the identity commit builds");
    // the genesis entry's provider holds the very leaf-0 state the
    // commit signed, so its detached authorization proof rides leaf 0
    let log = pl04_genesis_log(&minted, &identity, Vec::from([identity.clone()]));
    let rejection = log.verify().find_map(Result::err);
    assert!(
        matches!(
            &rejection,
            Some(Error::Log(LogError::VerifyFailed { msg, .. }))
                if msg.contains("the entry-authorization run"),
        ),
        "the genesis pass rerunning the identity-commit leaf rejects: {rejection:?}"
    );
}

/// the identity commit whose leaf leaves the first leaf of the pool
/// rejects
///
/// A leaf-1 re-sign of the container bytes re-wraps as a second VLAD
/// whose identifying bytes the entry can carry, and the detached
/// genesis proof of leaf 0 completes the pair: every cryptographic
/// form of the two leaves verifies, and only the leaf order the
/// ceremony fixes says the pair apart. The mint reads the leaf the
/// combined signature carries and holds the commit to leaf 0, so the
/// leaf-1 re-sign rejects at the build and the re-wrapped identity
/// commit never reaches a log.
#[test]
fn pl04_a_rewrapped_identity_commit_at_the_next_leaf_rejects() {
    let identity = merkle_lamport_vlad_key();
    let container =
        genesis_lock(&public_bytes(&identity)).expect("the canonical genesis container builds");
    // leaf 0 burns over the container bytes, whose exact message the
    // re-sign carries: the second VLAD form differs in its signature
    // alone, whose bytes ride leaf 1
    let (_burn, advanced) = VladBuilder::default()
        .with_signing_key(&identity)
        .with_message(&vlad_message_bytes(&container))
        .try_build_advance()
        .expect("the burned leaf builds");
    // the re-wrap signs its commit over the advanced state, whose leaf
    // the detached genesis proof of the ceremony rides alone
    let Err(error) = VladBuilder::default()
        .with_signing_key(&advanced)
        .with_message(&vlad_message_bytes(&container))
        .try_build_advance()
    else {
        panic!("the re-wrapped identity commit build rejects at the leaf gate");
    };
    assert!(
        matches!(
            error,
            multi_vlad::Error::Vlad(multi_vlad::VladError::LeafIndex(1))
        ),
        "the re-wrapped commit names the leaf gate: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// MP-04 and MP-12: the message binding of a combined check, and the pass
// contract of the runs
// ---------------------------------------------------------------------------

/// one probe log whose follow-up entry authorizes under the caller's
/// root lock
///
/// The swap entry installs the lock at the root under the standing
/// genesis governance, and the follow-up entry carries no op and no
/// change, so the only run its replay executes is the entry-authorization
/// run the installed lock carries: the probe entry's own build is sound,
/// and the rejection its replay reports is the lock run's alone.
///
/// # Panics
///
/// Panics when a well formed probe step rejects: the suites treat the
/// build side of the probe as sound.
#[must_use]
fn mp12_probe_under_root(lock: Multiproof) -> (Log, Entry) {
    let mut site = Site::new();
    let pair = LockBinding::canonical(vec![
        LockBinding::new(Key::default(), lock).expect("the probe root binds"),
        site.keys_binding.clone(),
    ])
    .expect("the probe binding pair canonicalizes");
    let _swap = append_site_entry(&mut site, &[], pair.clone(), Vec::new());
    let inputs = standing_inputs(&site.signer, pair.clone(), pair);
    let staged = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut site.signer,
    );
    (site.log, staged)
}

/// the recovery-only authorization lock, and its one check that reads
/// the recovery key
///
/// The verifier folds the entry under the standing labels, squeezes the
/// challenge, and checks the entry proof against the recovery key whose
/// signature the entry never carries: the plain check fails its
/// signature, the run records the fail and continues, and the lock's
/// transcript ends, so the run completes without one pass.
fn mp12_recovery_only_lock() -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/recovery"),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            LockInstruction::Over,
            LockInstruction::Over,
            push(5),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Pop,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    )
}

/// the run that completes with no pass is no authorization
///
/// The entry under the recovery-only lock is honestly built and signed:
/// its plain grant check fails its signature the way the fallback chain
/// of the standing lock falls through, the run reaches its transcript's
/// end, and no plain check has passed, so the run yields no pass. The
/// replay rejects the entry instead of reading the completed run as a
/// pass: a caller that reads the run's own completion as a success
/// fails open, and the log does not.
#[test]
fn mp12_a_run_that_completes_without_a_pass_is_no_authorization() {
    let (mut log, probe) = mp12_probe_under_root(mp12_recovery_only_lock());
    let rejected = log.try_append(&probe);
    assert!(
        matches!(
            &rejected,
            Err(Error::Log(LogError::VerifyFailed { msg, .. }))
                if msg.contains("ended without a success"),
        ),
        "the run that completes without a pass rejects the entry: {rejected:?}"
    );
}

/// the lock whose verify form follows the failed plain check
///
/// The same recovery-only fold, the failed plain signature check, and
/// afterwards one equality verify form, whose operands are equal, that
/// runs to a pass of its kind: the verify form stops the run on a fail
/// and records no pass on a success, so the run completes with the
/// equality passed and still carries no pass of the authorization.
fn mp12_verify_form_lock() -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/recovery"),
            reference("signer"),
            bytes_value(b"same"),
            bytes_value(b"same"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            LockInstruction::Over,
            LockInstruction::Over,
            push(5),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Pop,
            push(7),
            push(8),
            LockInstruction::CheckEqVerify,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(6),
            LockInstruction::Sign,
        ],
    )
}

/// a verify form after a plain check cannot authorize
///
/// The verify form that follows the failed plain check runs and passes,
/// and the run completes without a failure: the equality of the forms
/// is no cryptographic grant, the pass the plain check failed never
/// lands, and the authorization rides no check. The log rejects the
/// entry, so the verify forms alone can never authorize one.
#[test]
fn mp12_a_verify_form_after_a_plain_check_cannot_authorize() {
    let (mut log, probe) = mp12_probe_under_root(mp12_verify_form_lock());
    let rejected = log.try_append(&probe);
    assert!(
        matches!(
            &rejected,
            Err(Error::Log(LogError::VerifyFailed { msg, .. }))
                if msg.contains("ended without a success"),
        ),
        "the verify form after a plain check cannot authorize the entry: {rejected:?}"
    );
}

/// the message a combined signature embeds binds the check to the
/// message
///
/// The provider's combined check reads the message the signature
/// embeds and holds it to the message the caller expected, because the
/// checks take no context argument over the wire: the binding duty is
/// the embedded-message equality alone. The identity commit of the
/// fixture checks over its own container bytes, and the same
/// signature's bytes fail the check over a foreign message, with no
/// error reported and no leaf the failed check recorded.
#[test]
fn mp04_a_combined_signature_over_a_foreign_message_rejects() {
    let identity = merkle_lamport_vlad_key();
    let container =
        genesis_lock(&public_bytes(&identity)).expect("the canonical genesis container builds");
    let (minted, _spent) = VladBuilder::default()
        .with_signing_key(&identity)
        .with_message(&vlad_message_bytes(&container))
        .try_build_advance()
        .expect("the identity commit builds");
    // the combined signature the commit carries: the bytes that embed
    // the leaf-0 signature over the container message
    let wire = Vec::from(&minted.commit);
    let public = public_bytes(&identity);
    // the honest expected message, whose bytes the signature embeds
    let honest = PlogProvider::new(Purpose::EventAuthorization, Vec::new());
    let passed = honest
        .check_combined_signature(&wire, minted.vlad.message(), &public)
        .expect("the honest combined check reports");
    assert!(
        passed.passed(),
        "the combined signature over its own message passes"
    );
    let mut leaf_zero = OneTimePairs::new();
    leaf_zero.insert(&public, 0);
    assert_eq!(
        honest.consumed_snapshot(),
        leaf_zero,
        "the honest combined check records the leaf its bytes carry"
    );
    // the foreign expected message, whose bytes the signature never
    // carried
    let foreign = Vec::from(b"the message of another commitment".as_slice());
    let checker = PlogProvider::new(Purpose::EventAuthorization, Vec::new());
    let rejected = checker
        .check_combined_signature(&wire, &foreign, &public)
        .expect("the foreign combined check reports without an error");
    assert!(
        !rejected.passed(),
        "the combined signature over a foreign message fails its check"
    );
    assert!(
        checker.consumed_snapshot().is_empty(),
        "the failed combined check records no leaf of the run"
    );
}

// ---------------------------------------------------------------------------
// X3: the null vlad of the log identity, and the probes of the audit
// ---------------------------------------------------------------------------

/// the twin of the next entry whose vlad slot carries the null CID
///
/// The build runs once over the standing inputs: the one-time leaves
/// the twin's proofs spend ride the first positions the log's ledger
/// seeds, like any next entry of the site spends them.
#[must_use]
fn null_slot_twin(
    log: &Log,
    committed: &Kvp,
    inputs: &BuildInputs,
    signer: &mut Signer,
) -> provenance_log::Entry {
    let seqno = next_seqno(log);
    let (prev, lipmaa) = links_of(log, seqno);
    let provider = signer.provider(Purpose::EventAuthorization);
    let entry = EntryBuilder::new()
        .with_vlad_cid(&Cid::null())
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&[])
        .try_build(committed, committed, &provider, inputs)
        .expect("the null-slot twin builds");
    drop(provider);
    signer.absorb();
    entry
}

/// the append of the null-slot entry onto the log the null vlad names
/// rejects (X3)
///
/// The identity of the appended entry compares against the CID the
/// rule mints over the log's own vlad: a log whose vlad carries the
/// null form mints no CID, and no entry identifies it. The plain CID
/// form of the comparison carries no refusal — the null CID compares
/// equal to the null CID — so the null-slot entry rode the fast path
/// of the append, whose chain facts carry no identity of their own,
/// and the log carried the entry without one identity of its own. The
/// comparison of the fast path carries the option form, whose absence
/// no entry CID equals, so the fast path stays closed, and the full
/// walk of the log carries the identity rejection: no entry of the
/// log identifies the null vlad, and the append carries the rejection
/// of the walk.
///
/// # Panics
///
/// Panics when the append accepts the null identity of the log.
#[test]
fn x3_the_append_of_the_null_slot_entry_onto_the_null_vlad_log_rejects() {
    let mut site = site_with_one_append();
    let bindings = standing_bindings(&site);
    let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
    // the twin whose slot carries the null CID: the fields of the next
    // entry, whose slot names no identifier
    let twin = null_slot_twin(&site.log, &site.committed, &inputs, &mut site.signer);
    // the log the null vlad names: the facts of the chain stay, and
    // the next append rides their fast path
    site.log.vlad = Vlad::null();
    let Err(error) = site.log.try_append(&twin) else {
        panic!("the append of the null slot onto the null vlad log accepts");
    };
    let Error::Log(LogError::VerifyFailed { msg, .. }) = &error else {
        panic!("the append rejects with the walk of the log: {error:?}");
    };
    assert!(
        msg.contains("does not identify the vlad of the log")
            || msg.contains("does not identify the VLAD of the log"),
        "the rejection of the walk names the identity of the log: {error:?}",
    );
}

/// the commit-plus-octet frame the spliced commit proof carries: the
/// claim names one octet above the commit, and the octet rides behind
/// the value
#[must_use]
fn commit_tail_frame(commit: &[u8]) -> Vec<u8> {
    let mut frame =
        (u64::try_from(commit.len()).expect("the commit length fits a u64") + 1).encode_into();
    frame.extend_from_slice(commit);
    frame.push(0x00);
    frame
}

/// the genesis identity commit that carries bytes after the commit
/// rejects at the verify
///
/// The commit the genesis entry carries is one combined signature
/// frame, and the proof the genesis identity binds stops at the frame
/// the decode consumed: the verify decodes the named proof, rejects
/// the bytes it carries past the commit, and the walk reports the
/// rejection on the genesis entry. The splice raises the length claim
/// of the commit proof by one octet and carries the octet, so the wire
/// stays self-consistent, the frame decode leaves the octet behind,
/// and the rejection names the genesis entry.
///
/// # Panics
///
/// Panics when the spliced wire decodes the commit and the walk
/// accepts the tail, or when the rejection names another entry.
#[test]
fn probe_the_genesis_commit_that_carries_bytes_rejects_at_the_verify() {
    let identity = merkle_lamport_vlad_key();
    let container =
        genesis_lock(&public_bytes(&identity)).expect("the canonical genesis container builds");
    let (minted, leaf_one) = VladBuilder::default()
        .with_signing_key(&identity)
        .with_message(&vlad_message_bytes(&container))
        .try_build_advance()
        .expect("the identity commit builds");
    let log = pl04_genesis_log(&minted, &leaf_one, Vec::from([leaf_one.clone()]));
    // the commit proof bytes of the genesis entry, and their one
    // occurrence on the canonical wire
    let genesis = log
        .iter()
        .find(|entry| entry.seqno().as_u64() == 0)
        .expect("the genesis entry sits in the log");
    let commit = genesis
        .proof(&ProofName::vlad())
        .expect("the genesis entry carries the identity commit proof")
        .to_vec();
    let wire = genesis.encode_canonical();
    let occurrences = wire
        .windows(commit.len())
        .filter(|window| *window == commit.as_slice())
        .count();
    assert_eq!(occurrences, 1, "the commit rides the wire once");
    let at = wire
        .windows(commit.len())
        .position(|window| window == commit.as_slice())
        .expect("the commit rides the wire");
    // the claim frame of the proof value: the varuint directly before
    // the value names the length the proof carries, whose width the
    // walk of the widths reads off the claim the wire carries
    let claim_width = (1..=8usize)
        .find(|&width| {
            Varuint::<usize>::try_decode_from(&wire[at - width..]).is_ok_and(|(claim, rest)| {
                rest.len() == wire.len() - at && claim.to_inner() == commit.len()
            })
        })
        .expect("the proof value carries its length claim");
    let spliced = splice(
        &wire,
        (at - claim_width, at + commit.len()),
        &commit_tail_frame(&commit),
    );
    // the spliced wire decodes: the claim and the value agree, whose
    // re-encode reproduces the frame, and the address reseals
    let (entry, rest) = <provenance_log::Entry as TryDecodeFrom>::try_decode_from(&spliced)
        .expect("the spliced genesis wire decodes");
    assert!(rest.is_empty(), "the spliced frame reads to the end");
    let rebuilt = LogBuilder::new()
        .with_vlad(&minted.vlad)
        .append_entry(&entry)
        .try_build()
        .expect("the log over the spliced genesis builds");
    let rejected = rebuilt
        .verify()
        .next()
        .expect("the verify walk runs over the genesis entry")
        .expect_err("the genesis whose commit carries bytes rejects");
    assert!(
        matches!(
            &rejected,
            Error::Log(LogError::VerifyFailed { seqno: Some(0), .. })
        ),
        "the commit tail names the genesis rejection: {rejected:?}",
    );
}

/// the log frame that claims an oversized vlad message rejects at the
/// claim
///
/// The message of the vlad frames under one length claim, and the
/// claim the log frame carries bounds the bytes the decode reads: the
/// claim above the cap of the message rejects at the claim, before any
/// byte of the claimed form allocates or decodes. The frame claims the
/// 100 MiB message the cap stands against, whose claim the rejection
/// carries back.
///
/// # Panics
///
/// Panics when the hostile frame decodes, or when the rejection names
/// another rule than the claimed size.
#[test]
fn probe_the_log_frame_that_claims_an_oversized_vlad_message_rejects() {
    let claim = 104_857_600usize;
    // the hostile log wire: the sigil, the version, and the vlad whose
    // message claim exceeds the cap, over the null links of the frame
    let mut wire = Vec::new();
    u64::from(SIGIL).encode_into_buffer(&mut wire);
    Version::CURRENT.as_u64().encode_into_buffer(&mut wire);
    wire.extend(u64::from(Codec::Vlad).encode_into());
    (claim as u64).encode_into_buffer(&mut wire);
    Cid::null().encode_into_buffer(&mut wire);
    Cid::null().encode_into_buffer(&mut wire);
    0u64.encode_into_buffer(&mut wire);
    let Err(error) = <Log as TryDecodeFrom>::try_decode_from(&wire) else {
        panic!("the log frame that claims the oversized message decodes");
    };
    let Error::Multivlad(multi_vlad::Error::Multiutil(multi_util::Error::InputTooLarge {
        claimed,
        max,
    })) = &error
    else {
        panic!("the oversized claim names the claim rejection: {error:?}");
    };
    assert_eq!(*claimed, claim, "the rejection names the claim");
    assert!(*max < claim, "the cap stands under the claim");
}

/// the wrong-codec CID of the verify walk rejects
///
/// The CID the entries above the genesis carry names the vlad of the
/// log under the digest row the rule pins: the version one and the
/// vlad target codec ride every slot CID, and the digest rides the
/// blake3 row of the default build, so a CID whose digest names
/// another row rejects at the identity check the verify walk runs
/// ahead of every entry. The twin carries the vlad sigil and the
/// sha3-512 digest: the walk names the digest row, whatever the
/// digest codec the build pins.
///
/// # Panics
///
/// Panics when the wrong codec passes the identity of the walk.
#[test]
fn probe_the_wrong_codec_cid_rejects_at_the_verify_walk() {
    let mut site = site_with_one_append();
    let bindings = standing_bindings(&site);
    let inputs = standing_inputs(&site.signer, bindings.clone(), bindings);
    let seqno = next_seqno(&site.log);
    let (prev, lipmaa) = links_of(&site.log, seqno);
    // the twin CID: the version one and the vlad target codec, whose
    // digest names the sha3-512 row the rule keeps outside
    let mut hasher =
        multi_hash::Builder::new(Codec::Sha3512).expect("the sha3-512 digest row serves");
    hasher.update([0x5au8; 64]);
    let digest = hasher.try_build().expect("the sha3-512 digest builds");
    let wrong = Builder::new(Codec::Cidv1)
        .with_target_codec(Codec::Vlad)
        .with_hash(&digest)
        .try_build()
        .expect("the twin cid builds");
    let committed = site.committed.clone();
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let twin = EntryBuilder::new()
        .with_vlad_cid(&wrong)
        .with_prev(&prev)
        .with_lipmaa(&lipmaa)
        .with_seqno(&seqno)
        .with_ops(&[])
        .try_build(&committed, &committed, &provider, &inputs)
        .expect("the wrong-slot twin builds");
    drop(provider);
    site.signer.absorb();
    let rejected = site
        .log
        .try_append(&twin)
        .expect_err("the wrong codec rejects at the walk");
    assert!(
        matches!(rejected, Error::Log(LogError::VladCidCodec(_))),
        "the wrong codec names the digest row: {rejected:?}",
    );
}
