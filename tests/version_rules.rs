// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the entry and log version rules
//!
//! The current version is the only supported version: the suite covers
//! the version constants, the entry and log decode rejections of a
//! wire-patched version byte, the version-four, version-five, and
//! version-seven wires that the raised entry version retired, the
//! entry builder's own version gate, and the version fill of the log
//! builder.

mod common;

use common::{Site, value_op};
use multi_trait::EncodeInto as _;
use provenance_log::entry::Builder;
use provenance_log::error::EntryError;
use provenance_log::lock::ProofName;
use provenance_log::types::{SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{Error, Log};

/// one entry build staged at one version, over the standing inputs
#[must_use]
fn build_stage(version: u64) -> Builder {
    Builder::new().with_version(Version::new(version))
}

#[test]
fn the_version_constants_hold_one_supported_version() {
    assert_eq!(Version::CURRENT.as_u64(), 8, "the current version is eight");
    assert!(
        Version::CURRENT.is_supported(),
        "the current version supports",
    );
    for rejected in [
        0_u64, 1, 2, 3, 4, 5, 6, 7, u64::from(u32::MAX),
    ] {
        assert!(
            !Version::new(rejected).is_supported(),
            "the version {rejected} does not support",
        );
    }
}

#[test]
fn the_wire_rejects_a_patched_entry_version() {
    let site = Site::new();
    // the entry wire format is varuint(sigil), varuint(version), so the
    // patch is the third byte
    let wire = site.log.entries[&site.log.foot].encode_canonical();
    for version in [1_u64, 2, 3, 4, 7, 255] {
        let mut patched = wire.clone();
        let encoded = version.encode_into();
        for (at, byte) in encoded.into_iter().enumerate() {
            patched[2 + at] = byte;
        }
        let rejected = provenance_log::Entry::try_from(patched.as_slice());
        assert!(
            rejected.is_err(),
            "the patched version {version} of the entry rejects: {rejected:?}",
        );
    }
}

#[test]
fn the_wire_rejects_a_version_four_entry() {
    // the entry wire version rode four before the hardening break, so a
    // version-four wire decodes not: the raised version leaves no
    // cross-build decode of the retired wire
    let site = Site::new();
    let wire = site.log.entries[&site.log.foot].encode_canonical();
    let mut patched = wire;
    patched[2] = 4;
    let rejected = provenance_log::Entry::try_from(patched.as_slice());
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(4)))),
        "the version-four wire rejects: {rejected:?}",
    );
}

#[test]
fn the_wire_rejects_a_version_five_entry() {
    // the entry wire version rode five before the CID-form links of the
    // hardening break, whose link bytes the plain multihash form of the
    // version-five wire cannot parse at the link position of the wire
    let site = Site::new();
    let wire = site.log.entries[&site.log.foot].encode_canonical();
    let mut patched = wire;
    patched[2] = 5;
    let rejected = provenance_log::Entry::try_from(patched.as_slice());
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(5)))),
        "the version-five wire rejects: {rejected:?}",
    );
}

#[test]
fn the_wire_rejects_a_version_seven_entry() {
    // the entry wire version rode seven before the verified-only VLAD
    // break, so a version-seven wire decodes not: the raised version
    // leaves no cross-build decode of the retired wire
    let site = Site::new();
    let wire = site.log.entries[&site.log.foot].encode_canonical();
    let mut patched = wire;
    patched[2] = 7;
    let rejected = provenance_log::Entry::try_from(patched.as_slice());
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(7)))),
        "the version-seven wire rejects: {rejected:?}",
    );
}

#[test]
fn the_wire_rejects_a_patched_log_version() {
    let site = Site::new();
    // the log wire is sigil, version, vlad, and the patch rides the
    // version byte of the log binary
    let mut patched = site.log.encode_into();
    patched[2] = 2;
    let rejected = Log::try_from(patched.as_slice());
    assert!(
        rejected.is_err(),
        "the patched log version rejects: {rejected:?}",
    );
    // the unchanged wire decodes at the current version
    let wire = site.log.encode_into();
    let decoded = Log::try_from(wire.as_slice()).expect("the log wire decodes");
    assert_eq!(decoded.version, Version::CURRENT);
    assert_eq!(decoded.vlad, site.log.vlad, "the VLAD round-trips");
}

#[test]
fn the_entry_builder_gates_the_stage_version() {
    let site = Site::new();
    let governing = vec![site.root_binding.clone()];
    let inputs = common::standing_inputs(&site.signer, governing.clone(), governing);
    let committed = site.committed.clone();
    // every unsupported version rejects at the build, before any
    // prover run
    for version in [
        0_u64, 1, 2, 3, 4, 5, 6, 7, u64::from(u32::MAX),
    ] {
        let rejected = build_stage(version)
            .with_vlad(&site.vlad)
            .with_seqno(&SeqNo::FIRST)
            .with_ops(&[])
            .try_build(&committed, &committed, &common::NullProvider, &inputs);
        assert!(
            matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(_)))),
            "the staged version {version} rejects: {rejected:?}",
        );
    }
    // the current version builds the same shape over the site fixture
    let built = build_stage(Version::CURRENT.as_u64())
        .with_vlad(&site.vlad)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&[value_op("/notes", Value::Str(String::from("note")))])
        .try_build(&committed, &committed, &common::NullProvider, &inputs);
    match built {
        Ok(entry) => {
            assert_eq!(entry.version(), Version::CURRENT);
            assert!(entry.proof(&ProofName::entry()).is_some());
            assert_eq!(entry.ops().len(), 1, "the op rides");
        }
        Err(rejected) => panic!("the current version builds: {rejected:?}"),
    }
}

#[test]
fn the_log_builder_fills_the_current_version() {
    let site = Site::new();
    // a rebuilt log rides the current version, and no builder method
    // stages an unsupported one
    let rebuilt = provenance_log::log::Builder::new()
        .with_vlad(&site.log.vlad)
        .with_entries(&site.log.entries)
        .try_build()
        .expect("the log rebuilds");
    assert_eq!(rebuilt.version, Version::CURRENT);
}

#[test]
fn one_fixture_version_encodes_one_varuint_byte() {
    // the fixture versions all encode as one byte, so the patch offsets
    // of the wire rejections hold across builds
    for version in [0_u64, 1, 2, 3, 4, 5, 6, 7] {
        let wired = version.encode_into();
        let byte = u8::try_from(version).expect("the fixture version fits one byte");
        assert_eq!(wired.len(), 1, "the version encodes as one byte");
        assert_eq!(wired[0], byte);
    }
    // a larger version needs more bytes in the varuint form, so the
    // patch helpers walk the whole form
    assert_eq!(255_u64.encode_into().len(), 2);
    assert!(u64::from(u32::MAX).encode_into().len() > 2);
}
