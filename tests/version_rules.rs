// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the entry and log version rules
//!
//! The current version is the only supported version: the suite covers
//! the version constants, the entry and log decode rejections of a
//! wire-patched version byte, the entry builder's own version gate, and
//! the version fill of the log builder.

mod common;

use common::{address_of, stateful_key, NullProvider, Signer, Site};
use multi_trait::EncodeInto as _;
use provenance_log::entry::{BuildInputs, ENTRY_PROOF_NAME};
use provenance_log::genesis::Genesis;
use provenance_log::node::{NodeKind, NodeUpdate};
use provenance_log::op::Op;
use provenance_log::transcripts::{
    entry_authorization_prover, ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK,
};
use provenance_log::types::{SeqNo, Version};
use provenance_log::{Entry, Error, Log};

/// one entry build staged at one version, over one empty store
#[must_use]
fn build_stage(version: u64) -> provenance_log::entry::Builder {
    provenance_log::entry::Builder::new().with_version(Version::new(version))
}

#[test]
fn the_version_constants_hold_one_supported_version() {
    assert_eq!(Version::CURRENT.as_u64(), 3, "the current version is three");
    assert!(
        Version::CURRENT.is_supported(),
        "the current version supports",
    );
    for rejected in [0_u64, 1, 2, 4, u64::from(u32::MAX)] {
        assert!(
            !Version::new(rejected).is_supported(),
            "the version {rejected} does not support",
        );
    }
}

#[test]
fn the_wire_rejects_a_patched_entry_version() {
    let site = Site::new();
    let Genesis { genesis_entry, .. } = site.set;
    // the entry wire format is varuint(sigil), varuint(version), so the
    // patch is the third byte
    let wire = genesis_entry.encode_canonical();
    for version in [1_u64, 2, 4, 255] {
        let mut patched = wire.clone();
        let encoded = version.encode_into();
        for (at, byte) in encoded.into_iter().enumerate() {
            patched[2 + at] = byte;
        }
        let rejected = Entry::try_from(patched.as_slice());
        assert!(
            rejected.is_err(),
            "the patched version {version} of the entry rejects: {rejected:?}",
        );
    }
}

#[test]
fn the_wire_rejects_a_patched_log_version() {
    let site = Site::new();
    let Genesis { log, .. } = site.set;
    // the log wire is sigil, version, vlad, and the patch rides the
    // version byte of the log binary
    let mut patched = log.encode_into();
    patched[2] = 2;
    let rejected = Log::try_from(patched.as_slice());
    assert!(
        rejected.is_err(),
        "the patched log version rejects: {rejected:?}",
    );
    // the unchanged wire decodes at the current version
    let decoded = Log::try_from(log.encode_into().as_slice()).expect("the log wire decodes");
    assert_eq!(decoded.version, Version::CURRENT);
}

#[test]
fn the_entry_builder_gates_the_stage_version() {
    let site = Site::new();
    let Genesis {
        vlad, primary_key, ..
    } = site.set;
    let committed = site.committed;
    let signer = Signer::new(stateful_key());
    let inputs = BuildInputs {
        authorization_lock: ENTRY_AUTHORIZATION_LOCK.clone(),
        authorization_prover: entry_authorization_prover(&signer.public()),
        publications: Vec::new(),
        genesis: false,
    };
    // every unsupported version rejects at the build, before any
    // prover run
    for version in [0_u64, 1, 2, 4, u64::from(u32::MAX)] {
        let rejected = build_stage(version)
            .with_vlad(&vlad)
            .with_seqno(&SeqNo::FIRST)
            .with_ops(&[])
            .try_build(&committed, &committed, &NullProvider, &inputs);
        assert!(
            matches!(
                rejected,
                Err(Error::Entry(
                    provenance_log::error::EntryError::InvalidVersion(_)
                ))
            ),
            "the staged version {version} rejects: {rejected:?}",
        );
    }
    // the current version builds the same shape over the store fixture
    let built = build_stage(Version::CURRENT.as_u64())
        .with_vlad(&vlad)
        .with_seqno(&SeqNo::new(1))
        .with_ops(&[Op::Update(
            "/notes".try_into().expect("the path parses"),
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: None,
                lock: Some(address_of(&KEY_PUBLICATION_LOCK)),
            },
        )])
        .try_build(&committed, &committed, &NullProvider, &inputs);
    match built {
        Ok(entry) => {
            assert_eq!(entry.version(), Version::CURRENT);
            assert!(entry.proof(ENTRY_PROOF_NAME).is_some());
            assert_eq!(entry.ops().len(), 1, "the op rides");
        }
        Err(rejected) => panic!("the current version builds: {rejected:?}"),
    }
    let _ = primary_key;
}

#[test]
fn the_log_builder_fills_the_current_version() {
    let site = Site::new();
    let Genesis { log, .. } = site.set;
    // a rebuilt log rides the current version, and no builder method
    // stages an unsupported one
    let rebuilt = provenance_log::log::Builder::new()
        .with_vlad(&log.vlad)
        .with_entries(&log.entries)
        .try_build()
        .expect("the log rebuilds");
    assert_eq!(rebuilt.version, Version::CURRENT);
}

#[test]
fn one_fixture_version_encodes_one_varuint_byte() {
    // the fixture versions all encode as one byte, so the patch offsets
    // of the wire rejections hold across builds
    for version in [0_u64, 1, 2, 4] {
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
