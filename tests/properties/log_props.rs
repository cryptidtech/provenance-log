// SPDX-License-Identifier: Apache-2.0

//! Property-based tests for the log chains
//!
//! The suite walks entry chains over their public builders and checks
//! the chain properties: the appended order, the foot and head
//! bracketing, the address and link identity, the replay stability
//! across passes, and the name-value store the chain leaves behind.

#[path = "../common/mod.rs"]
mod common;

use common::{Site, append_site_entry, value_op};
use multi_hash::Multihash;
use multi_trait::EncodeInto as _;
use provenance_log::pairs::Kvp;
use provenance_log::value::Value;
use provenance_log::{Key, Log};

/// one appended chain over one site, with its landed store
#[must_use]
struct Chain {
    /// the assembled log
    log: Log,
    /// the store the genesis entry and the chain ops leave
    committed: Kvp,
    /// the addresses in chain order, the genesis head first
    links: Vec<Multihash>,
}

/// inserts the string form of one note into the distinct-note set
fn noted_insert(seen: &mut std::collections::BTreeSet<String>, value: &Value) -> bool {
    let Value::Str(text) = value else {
        return false;
    };
    seen.insert(text.clone())
}

/// appends one chain of `length` entries over one site
///
/// Every entry writes one distinct note at its name and re-declares the
/// standing root binding, so the chain rides the append flow the crate
/// serves, and the store ends with every note at its name.
fn chain(length: usize) -> Chain {
    let mut site = Site::new();
    let mut links = Vec::from([site.log.head.clone()]);
    let binding = site.root_binding.clone();
    for index in 0..length {
        let note = value_op(
            &format!("/notes/entry-{index}"),
            Value::Str(format!("value-{index}")),
        );
        let entry = append_site_entry(&mut site, &[note], Vec::from([binding.clone()]), Vec::new());
        links.push(entry.address().clone());
    }
    Chain {
        log: site.log,
        committed: site.committed.clone(),
        links,
    }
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
    // the chain of length zero brackets at itself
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
fn the_replays_report_the_same_counts() {
    for length in [0_usize, 1, 3, 8] {
        let chain = chain(length);
        // every replay of the same chain walks the same order and the
        // same check counts, so the replay is a pure read of the log
        let counts = |log: &Log| -> Vec<u32> {
            log.verify()
                .map(|item| item.expect("the chain replays").count.as_u32())
                .collect()
        };
        let first = counts(&chain.log);
        let second = counts(&chain.log);
        assert_eq!(first, second, "the count walk is stable");
        assert_eq!(first.len(), length + 1);
        // the wire round trip keeps the chain
        let wired = chain.log.encode_into();
        let decoded = Log::try_from(wired.as_slice()).expect("the wire decodes");
        assert_eq!(decoded, chain.log, "the wire round trip is stable");
    }
}

#[test]
fn the_notes_of_the_chain_hold_their_values() {
    // the note ops of the chain stay distinct, and every note lands at
    // its name with its value
    let chain = chain(4);
    let mut seen = std::collections::BTreeSet::new();
    for index in 0..4 {
        let name =
            Key::try_from(format!("/notes/entry-{index}").as_str()).expect("the note name parses");
        let noted = chain
            .committed
            .get_value(&name)
            .expect("the note lands at its name");
        let expected = Value::Str(format!("value-{index}"));
        let inserted = noted_insert(&mut seen, noted);
        assert!(
            inserted,
            "the note value of every note stays distinct at {name}",
        );
        assert_eq!(noted, &expected, "the note at {name} keeps its value");
    }
    assert_eq!(seen.len(), 4, "the chain ops cover four notes");
    // the genesis keys of the site stay beside the notes
    let primary = Key::try_from("/keys/primary").expect("the key name parses");
    assert!(
        chain.committed.get_value(&primary).is_some(),
        "the genesis primary key stays",
    );
}
