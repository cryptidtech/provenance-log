// SPDX-License-Identifier: Apache-2.0

//! The log identity on the public API: the VLAD is a few hundred
//! octets, every entry names its log through the VLAD address, the
//! genesis entry carries the identity commit the address resolves
//! through, and an entry grafted onto another log's VLAD rejects.

#![allow(clippy::missing_docs_in_private_items)]

mod common;

use common::{Signer, Site, build_entry, standing_inputs};
use multi_cid::Cid;
use multi_codec::Codec;
use multi_trait::EncodeInto as _;
use multi_trait::Null as _;
use multi_util::CodecInfo as _;
use multi_vlad::Vlad;
use provenance_log::entry::{ADDRESS_DIGEST_CODEC, ENTRY_ADDRESS_DIGEST_LEN, vlad_address};
use provenance_log::error::{Error, LogError};
use provenance_log::lock::ProofName;
use provenance_log::types::SeqNo;

/// the signer of one site, over its standing key
fn signer_of(site: &Site) -> Signer {
    Signer::new(site.signer.key().clone())
}

#[test]
fn the_vlad_is_a_few_hundred_octets_and_the_commit_rides_the_genesis_entry() {
    let site = Site::new();
    let vlad_bytes = site.vlad.encode_into();
    assert!(
        vlad_bytes.len() < 1024,
        "the VLAD is a few hundred octets: {}",
        vlad_bytes.len()
    );
    // the commit the VLAD names rides the genesis entry at the vlad name
    let genesis = &site.log.entries[&site.log.foot];
    let commit = genesis
        .vlad_commit()
        .expect("the commit decodes")
        .expect("the genesis entry carries the commit");
    site.vlad
        .check_commit(&commit)
        .expect("the commit binds to the VLAD");
    assert_eq!(
        Vlad::from_commit(&commit, ADDRESS_DIGEST_CODEC).expect("the commit mints the VLAD"),
        site.vlad
    );
    assert!(
        genesis.proof(&ProofName::vlad()).is_some(),
        "the genesis entry carries the vlad proof"
    );
    assert_eq!(site.vlad.commit().codec(), ADDRESS_DIGEST_CODEC);
}

#[test]
fn every_entry_names_the_log_through_the_vlad_address() {
    let mut site = Site::new();
    let address = site.log.vlad_address().expect("the log digests its VLAD");
    assert_eq!(address, vlad_address(&site.vlad).expect("the VLAD digests"));
    assert_eq!(address.codec(), Codec::Cidv1);
    assert_eq!(address.target_codec, Codec::Vlad);
    assert_eq!(address.hash.as_ref().len(), ENTRY_ADDRESS_DIGEST_LEN);
    assert_eq!(
        address.encode_into().len(),
        69,
        "the address weighs 69 octets"
    );
    // the genesis entry and an appended entry carry the same address,
    // and the appended entry carries no commit
    let governing = vec![site.root_binding.clone(), site.keys_binding.clone()];
    let inputs = standing_inputs(&site.signer, governing.clone(), governing);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        SeqNo::new(1),
        &site.log.head,
        &Cid::null(),
        &[],
        &inputs,
        &mut signer_of(&site),
    );
    assert_eq!(entry.vlad(), &address);
    assert_eq!(site.log.entries[&site.log.foot].vlad(), &address);
    assert!(entry.proof(&ProofName::vlad()).is_none());
    assert_eq!(entry.vlad_commit().expect("no commit decodes"), None);
    // the entry appends and the whole log verifies
    site.log
        .try_append(&entry)
        .expect("the entry appends behind the genesis");
    let pass: Result<Vec<_>, Error> = site.log.verify().collect();
    assert_eq!(pass.expect("the log verifies").len(), 2);
}

#[test]
fn a_log_rejects_a_genesis_of_another_vlad() {
    let site = Site::new();
    let other = Site::new();
    assert_ne!(site.vlad, other.vlad);
    // the other site's genesis entry under this VLAD: the identity check
    // rejects the graft before any gate runs
    let grafted = other.log.entries[&other.log.foot].clone();
    let log = provenance_log::log::Builder::new()
        .with_vlad(&site.vlad)
        .append_entry(&grafted)
        .try_build()
        .expect("the grafted log builds");
    let mut items = log.verify();
    match items.next() {
        Some(Err(Error::Log(LogError::VerifyFailed { msg, .. }))) => assert!(
            msg.contains("VLAD"),
            "the grafted genesis rejects its identity: {msg}"
        ),
        other => panic!("the grafted genesis rejects: {other:?}"),
    }
    assert!(items.next().is_none(), "the pass ends on the rejection");
}
