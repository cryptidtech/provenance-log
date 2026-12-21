// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the key-value store rules
//!
//! The suite covers the put and delete rules of the name-value pairs,
//! the reserved names with their subtrees, the standing root, the
//! context prefix, the ctx-sharing prefix that sits outside the rule,
//! the value kinds, the delete-then-put replacement, the batch undo of
//! one applied and one failed entry, and the store reads.

#[path = "common/mod.rs"]
mod common;

use common::{delete_op, kv_entry, raw_entry, value_op};
use provenance_log::error::KvpError;
use provenance_log::pairs::Kvp;
use provenance_log::value::Value;

/// the data value of one stored name
fn data_value(hint: u8) -> Value {
    Value::Data(vec![hint; 8])
}

#[test]
fn a_put_writes_and_replaces_the_value_at_one_leaf() {
    let mut store = Kvp::new();
    store
        .apply_op(&value_op("/store", data_value(1)))
        .expect("the put applies");
    assert_eq!(
        store.get_value(&"/store".try_into().expect("the path parses")),
        Some(&data_value(1)),
        "the put stored the value",
    );
    // the replace takes the prior value into the undo of the op
    store
        .apply_op(&value_op("/store", data_value(9)))
        .expect("the replace applies");
    assert_eq!(
        store.get_value(&"/store".try_into().expect("the path parses")),
        Some(&data_value(9)),
        "the replace stored the new value",
    );
    assert_eq!(store.undo_len(), 2, "the two ops pushed two batches");
}

#[test]
fn a_folder_path_takes_no_op() {
    let mut store = Kvp::new();
    store
        .apply_op(&value_op("/store", data_value(1)))
        .expect("the leaf put applies");
    // a path with the trailing separator names a folder, which takes no
    // put and no delete (the standing root is a reserved name, and its
    // rejection rides the reserved list)
    for op in [value_op("/store/", data_value(1)), delete_op("/store/")] {
        let rejected = store.apply_op(&op);
        assert!(
            matches!(&rejected, Err(KvpError::FolderOp { path }) if path == op.path().as_str()),
            "the folder op rejects: {rejected:?}",
        );
    }
    // the name at the leaf stayed stored
    assert!(store.undo_len() == 1, "the rejected ops pushed no batches");
}

#[test]
fn the_reserved_nodes_reject_every_op() {
    for reserved in [
        "/version",
        "/vlad",
        "/prev",
        "/lipmaa",
        "/seqno",
        "/ops",
        "/ops/zero",
        "/locks",
        "/locks/00",
        "/proofs",
        "/proofs/entry",
    ] {
        let mut store = Kvp::new();
        let update = value_op(reserved, data_value(1));
        let rejected = store.apply_op(&update);
        assert!(
            matches!(&rejected, Err(KvpError::ReservedNodeOp { path }) if path == reserved),
            "the reserved update on {reserved} rejects: {rejected:?}",
        );
        let remove = delete_op(reserved);
        let rejected = store.apply_op(&remove);
        assert!(
            matches!(&rejected, Err(KvpError::ReservedNodeOp { path }) if path == reserved),
            "the reserved delete of {reserved} rejects: {rejected:?}",
        );
    }
    // the standing root carries the reserved rule on the delete, and
    // the folder rule on the put: the trailing separator of the root
    // names the folder the store reads first
    let mut store = Kvp::new();
    let update = value_op("/", data_value(1));
    let rejected = store.apply_op(&update);
    assert!(
        matches!(&rejected, Err(KvpError::FolderOp { path }) if path == "/"),
        "the root put rejects: {rejected:?}",
    );
    let remove = delete_op("/");
    let rejected = store.apply_op(&remove);
    assert!(
        matches!(&rejected, Err(KvpError::ReservedNodeOp { path }) if path == "/"),
        "the root delete rejects: {rejected:?}",
    );
}

#[test]
fn the_ctx_prefix_rejects_puts_and_deletes_find_nothing() {
    for reserved in ["/ctx", "/ctx/entry/body", "/ctx/proposed/keys/primary"] {
        let mut store = Kvp::new();
        let update = value_op(reserved, data_value(1));
        let rejected = store.apply_op(&update);
        assert!(
            matches!(&rejected, Err(KvpError::UnderCtx { path }) if path == reserved),
            "the context put on {reserved} rejects: {rejected:?}",
        );
    }
    // a delete under the context prefix follows the ordinary delete
    // rules, and it finds no value
    let mut store = Kvp::new();
    let remove = delete_op("/ctx/entry/body");
    let rejected = store.apply_op(&remove);
    assert!(
        matches!(&rejected, Err(KvpError::MissingPath { path }) if path == "/ctx/entry/body"),
        "the missing delete under the context rejects: {rejected:?}",
    );
    // a plain path that only shares a prefix with the context name sits
    // outside the rule
    let mut store = Kvp::new();
    let sibling = value_op("/ctxother", data_value(2));
    store
        .apply_op(&sibling)
        .expect("the prefix-sharing path outside the context applies");
}

#[test]
fn a_delete_takes_the_value_and_a_missing_path_rejects() {
    let mut store = Kvp::new();
    store
        .apply_op(&value_op("/store", data_value(1)))
        .expect("the put applies");
    let remove = delete_op("/store");
    store.apply_op(&remove).expect("the delete applies");
    assert!(
        store
            .get_value(&"/store".try_into().expect("the path parses"))
            .is_none(),
        "the value left the store",
    );
    // the same remove again rejects as a missing path
    let rejected = store.apply_op(&remove);
    assert!(
        matches!(&rejected, Err(KvpError::MissingPath { path }) if path == "/store"),
        "the missing delete rejects: {rejected:?}",
    );
}

#[test]
fn a_delete_then_put_changes_the_value() {
    let mut store = Kvp::new();
    store
        .apply_op(&value_op("/store", data_value(1)))
        .expect("the put applies");
    // the value leaves the store, and the put at the same path makes a
    // new value, so one entry changes the value through two ops
    let remove = delete_op("/store");
    let create = value_op("/store", Value::Str(String::from("str")));
    store.apply_op(&remove).expect("the delete applies");
    store.apply_op(&create).expect("the put applies");
    assert_eq!(
        store.get_value(&"/store".try_into().expect("the path parses")),
        Some(&Value::Str(String::from("str"))),
        "the re-created value holds",
    );
}

#[test]
fn the_value_kinds_round_trip_the_store() {
    let mut store = Kvp::new();
    let ops = [
        value_op("/nil", Value::Nil),
        value_op("/str", Value::Str(String::from("text"))),
        value_op("/data", data_value(3)),
    ];
    for op in &ops {
        store.apply_op(op).expect("the kinded put applies");
    }
    assert_eq!(
        store.get_value(&"/nil".try_into().expect("the path parses")),
        Some(&Value::Nil),
    );
    assert_eq!(
        store.get_value(&"/str".try_into().expect("the path parses")),
        Some(&Value::Str(String::from("text"))),
    );
    assert_eq!(
        store.get_value(&"/data".try_into().expect("the path parses")),
        Some(&data_value(3)),
    );
}

#[test]
fn the_batch_undo_rewinds_one_entry() {
    let first = kv_entry(&[value_op("/store", data_value(1))]);
    let mut store = Kvp::new();
    store.apply_entry_ops(&first).expect("the entry applies");
    // the batch of one entry covers every op, and the rewind restores
    // the exact prior state
    let before = store.clone();
    let second = kv_entry(&[
        value_op("/store", data_value(7)),
        value_op("/branch", data_value(2)),
        delete_op("/store"),
    ]);
    let batches = store.undo_len();
    store.apply_entry_ops(&second).expect("the second applies");
    assert_eq!(store.undo_len(), batches + 1, "the entry pushed one batch");
    let rewound = store.undo_entry().expect("the rewind runs");
    assert!(rewound.is_some(), "the rewind took one batch");
    assert_eq!(store, before, "the rewind restored the prior state");
}

#[test]
fn a_failed_entry_keeps_its_applied_prefix_for_one_rewind() {
    let mut store = Kvp::new();
    // the entry puts one value and deletes a missing path: the puts
    // before the failed delete stay applied, and the partial batch is
    // one rewind away from the prior state
    let failed = raw_entry(&[value_op("/one", data_value(1)), delete_op("/nothing")]);
    let before = store.clone();
    let rejected = store.apply_entry_ops(&failed);
    assert!(
        matches!(&rejected, Err(KvpError::MissingPath { path }) if path == "/nothing"),
        "the failed delete rejects: {rejected:?}",
    );
    assert_eq!(
        store.get_value(&"/one".try_into().expect("the path parses")),
        Some(&data_value(1)),
        "the applied prefix stayed",
    );
    assert_eq!(store.undo_len(), 1, "the failed entry pushed one batch");
    store.undo_entry().expect("the rewind runs");
    assert_eq!(store, before, "the rewind restored the prior state");
}

#[test]
fn an_empty_undo_stack_rewinds_to_nothing() {
    let mut store = Kvp::new();
    assert_eq!(store.undo_len(), 0, "a fresh store holds no batches");
    let rewound = store.undo_entry();
    assert!(
        matches!(rewound, Ok(None)),
        "the empty stack rewinds to none",
    );
    assert!(store.is_empty(), "the store holds no pairs");
}

#[test]
fn the_store_reads_its_pairs_in_ascending_order() {
    let mut store = Kvp::new();
    store
        .apply_op(&value_op("/b", data_value(2)))
        .expect("the b put applies");
    store
        .apply_op(&value_op("/a", data_value(1)))
        .expect("the a put applies");
    store
        .apply_op(&value_op("/a/c", data_value(3)))
        .expect("the c put applies");
    let names: Vec<String> = store
        .iter()
        .map(|(path, _)| path.as_str().to_string())
        .collect();
    assert_eq!(
        names,
        vec![String::from("/a"), String::from("/a/c"), String::from("/b")],
        "the pairs read in ascending path order",
    );
    let value = store
        .get_value(&"/a/c".try_into().expect("the path parses"))
        .expect("the pair value reads");
    assert_eq!(value, &data_value(3), "the pair value reads back");
    assert!(!store.is_empty(), "the store holds pairs");
    assert_eq!(store.iter().count(), 3, "the store iterates its pairs");
}
