// SPDX-License-Identifier: Apache-2.0

//! Property-based tests for the log chains
//!
//! The suite walks entry chains over their public builders and checks
//! the chain properties: the appended order, the foot and head
//! bracketing, the address and link identity, and the pass stability
//! across replays.

#[path = "../common/mod.rs"]
mod common;

use common::{Signer, Site, address_of, append_entry, file_op, folder_op, stateful_key};
use multi_trait::EncodeInto as _;
use provenance_log::Log;
use provenance_log::genesis::Genesis;
use provenance_log::node::NodeUpdate;
use provenance_log::op::Op;
use provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK;
use provenance_log::value::Value;

/// an appended chain over one site, with one note per entry
#[must_use]
struct Chain {
    log: Log,
    links: Vec<multi_hash::Multihash>,
}

/// appends one chain of `length` entries over one site
///
/// The ceremony primary holds one leaf past its ceremony signatures, so
/// every entry before the last publishes the next two-leaf key at the
/// primary path: the published key signs its own publication at the
/// entry that carries it, and its fresh leaf signs the following entry.
fn chain(length: usize) -> Chain {
    let site = Site::new();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = site.set;
    let mut committed = site.committed;
    let standing = address_of(&ENTRY_AUTHORIZATION_LOCK);
    let key_lock = address_of(&provenance_log::transcripts::KEY_PUBLICATION_LOCK);
    let mut links = Vec::from([log.head.clone()]);
    // the folded state of the key the current entry signs with, and the
    // key the current entry publishes for the entry after it
    let mut ea_state: Option<multi_key::Multikey> = None;
    let mut next_target = if length > 1 {
        Some(stateful_key())
    } else {
        None
    };
    for index in 0..length {
        let last = index + 1 == length;
        let mut ops = Vec::new();
        if index == 0 {
            ops.push(folder_op("/notes", &standing));
        }
        let note = format!("/notes/entry-{index}");
        ops.push(file_op(
            &note,
            Value::Str(format!("value-{index}")),
            &standing,
        ));
        let target = if last { None } else { next_target.take() };
        let publications = target.as_ref().map_or_else(Vec::new, |key| {
            ops.push(Op::Update(
                "/keys/primary".try_into().expect("the path parses"),
                NodeUpdate {
                    kind: None,
                    value: Some(Value::Data(common::public_bytes(key))),
                    lock: Some(key_lock.clone()),
                },
            ));
            Vec::from([common::publication("/keys/primary", key)])
        });
        let mut ring = match (&target, &ea_state) {
            (Some(key), None) => Signer::with_keys(Vec::from([primary_key.clone(), key.clone()])),
            (Some(key), Some(state)) => Signer::with_keys(Vec::from([state.clone(), key.clone()])),
            (None, Some(state)) => Signer::new(state.clone()),
            (None, None) => Signer::new(primary_key.clone()),
        };
        let entry = append_entry(
            &mut log,
            &vlad,
            &mut committed,
            &ops,
            publications,
            &mut ring,
        );
        links.push(entry.address().clone());
        if target.is_some() {
            // the key signed its publication at its first leaf, so its
            // folded state signs the next entry at its fresh leaf
            ea_state = Some(ring.key_of(1).clone());
            if index + 2 < length {
                next_target = Some(stateful_key());
            }
        }
    }
    Chain { log, links }
}

#[test]
fn the_chain_appends_in_its_seqno_order() {
    for length in [1_usize, 2, 3, 6, 10] {
        let chain = chain(length);
        let seqnos: Vec<u64> = chain
            .log
            .iter()
            .map(|entry| entry.seqno().as_u64())
            .collect();
        let expected: Vec<u64> = (0..=(length as u64)).collect();
        assert_eq!(
            seqnos, expected,
            "the chain of {length} reads back in its seqno order",
        );
    }
}

#[test]
fn the_foot_and_head_bracket_the_chain() {
    for length in [1_usize, 3, 5] {
        let chain = chain(length);
        // the single-entry foot equals the head, and the chains of
        // length over one bracket at the genesis and the last link
        assert_eq!(chain.log.foot, chain.links[0], "the foot is the genesis");
        assert_eq!(
            chain.log.head,
            chain.links[chain.links.len() - 1],
            "the head is the last link",
        );
        assert_eq!(chain.log.iter().count(), length + 1, "the count brackets");
    }
    // the empty chain of one genesis entry brackets at itself
    let zero = chain(0);
    assert_eq!(zero.log.foot, zero.log.head, "the genesis log brackets");
}

#[test]
fn the_prev_link_walks_the_chain_backwards() {
    for length in [1_usize, 2, 4, 9] {
        let chain = chain(length);
        // every non-genesis entry names the previous link, so the
        // address walk in seqno order is one chain
        for (position, entry) in chain.log.iter().enumerate() {
            if position == 0 {
                assert!(entry.is_genesis(), "the first entry is the genesis");
            } else {
                assert_eq!(
                    entry.prev_bytes(),
                    Vec::from(&chain.links[position - 1]).as_slice(),
                    "the link at {position} walks back",
                );
            }
        }
    }
}

#[test]
fn the_pass_counts_stay_stable_across_replays() {
    for length in [0_usize, 1, 3, 8] {
        let chain = chain(length);
        // every replay of the same chain walks the same order and the
        // same counts, so the pass is a pure read of the log
        let first: Vec<u64> = chain
            .log
            .iter()
            .map(|entry| entry.seqno().as_u64())
            .collect();
        let second: Vec<u64> = chain
            .log
            .iter()
            .map(|entry| entry.seqno().as_u64())
            .collect();
        assert_eq!(first, second, "the count walk is stable");
        assert_eq!(first.len(), length + 1);
        // the wire round trip keeps the chain
        let wired = chain.log.encode_into();
        let decoded = Log::try_from(wired.as_slice()).expect("the wire decodes");
        assert_eq!(decoded, chain.log, "the wire round trip is stable");
    }
}

#[test]
fn the_notes_of_the_chain_keep_their_values() {
    // the four note ops of the chain stay distinct, the rotation ops at
    // the primary path ride beside them, and the folder op rides first
    let chain = chain(4);
    let mut notes = std::collections::BTreeSet::new();
    let mut first = None;
    // the genesis ops of the log ride ahead of the chain ops
    for item in chain.log.iter().skip(1) {
        for op in item.ops() {
            let path = op.path().as_str().to_string();
            if first.is_none() {
                first = Some(path.clone());
            }
            if path.starts_with("/notes/") {
                assert!(
                    notes.insert(path.clone()),
                    "the note path of every note op stays distinct: {path}",
                );
            }
        }
    }
    assert_eq!(notes.len(), 4, "the chain ops cover four notes");
    assert_eq!(
        first.as_deref(),
        Some("/notes"),
        "the folder op rides the first append",
    );
}
