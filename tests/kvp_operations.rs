// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the key-value store rules
//!
//! The suite covers the update and delete rules of the plain nodes, the
//! create needs, the reserved nodes, the context prefix, the standing
//! entry node, the kind change through a delete and a create, and the
//! undo batches of one applied entry together with the store reads.

#[path = "common/mod.rs"]
mod common;

use common::{address_of, entry_op, file_op, folder_op, kv_entry};
use provenance_log::error::KvpError;
use provenance_log::node::{LockAddress, NodeKind, NodeUpdate};
use provenance_log::op::Op;
use provenance_log::pairs::Kvp;
use provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK;
use provenance_log::value::Value;
use provenance_log::Key;

/// the standing lock address of the fixture stores
fn standing() -> LockAddress {
    address_of(&ENTRY_AUTHORIZATION_LOCK)
}

/// the key-publication lock address of the fixture stores
fn leaf() -> LockAddress {
    use provenance_log::transcripts::KEY_PUBLICATION_LOCK;
    address_of(&KEY_PUBLICATION_LOCK)
}

/// a key value of one file op
fn key_value(hint: u8) -> Value {
    Value::Data(vec![hint; 32])
}

#[test]
fn an_update_changes_only_the_fields_it_carries() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    store
        .apply_op(&file_op("/store/leaf", key_value(1), &leaf()))
        .expect("the file applies");
    // the update on an existing file changes the value alone: the kind
    // and the lock stay stored
    let op = Op::Update(
        "/store/leaf".try_into().expect("the path parses"),
        NodeUpdate {
            kind: None,
            value: Some(key_value(9)),
            lock: None,
        },
    );
    store.apply_op(&op).expect("the value update applies");
    let node = store
        .node(&"/store/leaf".try_into().expect("the path parses"))
        .expect("the node stays");
    assert_eq!(node.value(), Some(&key_value(9)), "the value replaced");
    assert_eq!(node.kind(), NodeKind::File, "the kind kept");
    assert_eq!(node.lock(), Some(&leaf()), "the lock kept");
    let _unused = standing();
}

#[test]
fn a_noop_update_keeps_every_field() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    let noop = Op::Update(
        "/store".try_into().expect("the path parses"),
        NodeUpdate::EMPTY,
    );
    store.apply_op(&noop).expect("the empty update applies");
    assert_eq!(
        store.node_lock(&"/store".try_into().expect("the path parses")),
        Some(&standing()),
        "the empty update keeps the lock",
    );
}

#[test]
fn an_update_never_changes_the_kind() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    let change = Op::Update(
        "/store".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: None,
            lock: None,
        },
    );
    let rejected = store.apply_op(&change);
    assert!(
        matches!(&rejected, Err(KvpError::KindChange { path }) if path == "/store"),
        "the kind change rejects: {rejected:?}",
    );
}

#[test]
fn a_folder_never_takes_a_value() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    let value = Op::Update(
        "/store".try_into().expect("the path parses"),
        NodeUpdate {
            kind: None,
            value: Some(key_value(1)),
            lock: None,
        },
    );
    let rejected = store.apply_op(&value);
    assert!(
        matches!(&rejected, Err(KvpError::FolderWithValue { path }) if path == "/store"),
        "the folder value update rejects: {rejected:?}",
    );
}

#[test]
fn the_root_takes_the_ordinary_existing_node_rules() {
    // the root always exists and is a folder, so its update takes the
    // existing-node rules: the noop applies, and a value rejects
    let mut store = Kvp::new();
    let noop = Op::Update(
        "/".try_into().expect("the root path parses"),
        NodeUpdate::EMPTY,
    );
    store.apply_op(&noop).expect("the root noop applies");
    let valued = Op::Update(
        "/".try_into().expect("the root path parses"),
        NodeUpdate {
            kind: None,
            value: Some(key_value(2)),
            lock: None,
        },
    );
    let rejected = store.apply_op(&valued);
    assert!(
        matches!(&rejected, Err(KvpError::FolderWithValue { path }) if path == "/"),
        "the valued root update rejects: {rejected:?}",
    );
}

#[test]
fn a_delete_takes_a_file_and_an_emptied_folder() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    store
        .apply_op(&file_op("/store/leaf", key_value(1), &leaf()))
        .expect("the file applies");
    let remove_file = Op::Delete("/store/leaf".try_into().expect("the path parses"));
    store
        .apply_op(&remove_file)
        .expect("the file delete applies");
    assert!(
        store
            .node(&"/store/leaf".try_into().expect("the path parses"))
            .is_none(),
        "the file left the store",
    );
    let remove_folder = Op::Delete("/store".try_into().expect("the path parses"));
    store
        .apply_op(&remove_folder)
        .expect("the emptied folder delete applies");
    assert!(
        store
            .node(&"/store".try_into().expect("the path parses"))
            .is_none(),
        "the emptied folder left the store",
    );
}

#[test]
fn a_delete_of_a_folder_with_children_rejects() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    store
        .apply_op(&file_op("/store/leaf", key_value(1), &leaf()))
        .expect("the file applies");
    let remove = Op::Delete("/store".try_into().expect("the path parses"));
    let rejected = store.apply_op(&remove);
    assert!(
        matches!(
            rejected,
            Err(KvpError::NonEmptyFolderDelete { ref path, children: 1 })
                if path == "/store",
        ),
        "the nonempty folder delete rejects: {rejected:?}",
    );
}

#[test]
fn a_delete_of_a_missing_path_rejects() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    let remove = Op::Delete("/store/nothing".try_into().expect("the path parses"));
    let rejected = store.apply_op(&remove);
    assert!(
        matches!(&rejected, Err(KvpError::MissingPath { path }) if path == "/store/nothing"),
        "the missing delete rejects: {rejected:?}",
    );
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
        let update = Op::Update(
            reserved
                .try_into()
                .unwrap_or_else(|_| panic!("the reserved path {reserved} parses as a key path")),
            NodeUpdate::EMPTY,
        );
        let rejected = store.apply_op(&update);
        assert!(
            matches!(&rejected, Err(KvpError::ReservedNodeOp { path }) if path == reserved),
            "the reserved update on {reserved} rejects: {rejected:?}",
        );
        let remove = Op::Delete(
            reserved
                .try_into()
                .unwrap_or_else(|_| panic!("the reserved path {reserved} parses as a key path")),
        );
        let rejected = store.apply_op(&remove);
        assert!(
            matches!(&rejected, Err(KvpError::ReservedNodeOp { path }) if path == reserved),
            "the reserved delete of {reserved} rejects: {rejected:?}",
        );
    }
}

#[test]
fn the_root_and_the_entry_node_resist_a_delete() {
    let mut store = Kvp::new();
    let root = Op::Delete("/".try_into().expect("the root path parses"));
    let rejected = store.apply_op(&root);
    assert!(
        matches!(&rejected, Err(KvpError::ReservedNodeOp { path }) if path == "/"),
        "the root delete rejects: {rejected:?}",
    );
    let entry = Op::Delete("/entry".try_into().expect("the path parses"));
    let rejected = store.apply_op(&entry);
    assert!(
        matches!(&rejected, Err(KvpError::ReservedNodeOp { path }) if path == "/entry"),
        "the entry delete rejects: {rejected:?}",
    );
}

#[test]
fn the_context_prefix_rejects_updates() {
    for reserved in ["/ctx", "/ctx/entry/body", "/ctx/proposed/keys/primary"] {
        let mut store = Kvp::new();
        let update = Op::Update(
            reserved
                .try_into()
                .unwrap_or_else(|_| panic!("the context path {reserved} parses as a key path")),
            NodeUpdate::EMPTY,
        );
        let rejected = store.apply_op(&update);
        assert!(
            matches!(&rejected, Err(KvpError::UnderCtx { path }) if path == reserved),
            "the context update on {reserved} rejects: {rejected:?}",
        );
    }
    // a plain path that only shares a prefix with the context name sits
    // outside the rule
    let mut store = Kvp::new();
    let sibling = folder_op("/ctxother", &standing());
    store
        .apply_op(&sibling)
        .expect("the prefix-sharing path outside the context applies");
    let _unused = leaf();
}

#[test]
fn the_entry_node_takes_the_lock_alone() {
    let standing = standing();
    let mut store = Kvp::new();
    store
        .apply_op(&entry_op(&standing))
        .expect("the entry create takes the lock alone");
    let entry: Key = "/entry".try_into().expect("the path parses");
    let node = store.node(&entry).expect("the entry node sits");
    assert!(!node.is_folder(), "the entry node is a file slot");
    assert_eq!(node.value(), None, "the entry node carries no value");
    assert_eq!(store.node_lock(&entry), Some(&standing));
    // the later updates carry the lock alone: a value or a kind rejects
    let valued = Op::Update(
        entry.clone(),
        NodeUpdate {
            kind: None,
            value: Some(key_value(3)),
            lock: None,
        },
    );
    let rejected = store.apply_op(&valued);
    assert!(
        matches!(&rejected, Err(KvpError::EntryNotLockOnly { path }) if path == "/entry"),
        "the valued entry update rejects: {rejected:?}",
    );
    let kinded = Op::Update(
        entry.clone(),
        NodeUpdate {
            kind: Some(NodeKind::Folder),
            value: None,
            lock: None,
        },
    );
    let rejected = store.apply_op(&kinded);
    assert!(
        matches!(&rejected, Err(KvpError::EntryNotLockOnly { path }) if path == "/entry"),
        "the kinded entry update rejects: {rejected:?}",
    );
    // a lock change on /entry stays legal
    let swapped = Op::Update(
        entry.clone(),
        NodeUpdate {
            kind: None,
            value: None,
            lock: Some(leaf()),
        },
    );
    store
        .apply_op(&swapped)
        .expect("the entry lock change applies");
    assert_eq!(store.node_lock(&entry), Some(&leaf()));
}

#[test]
fn a_create_under_the_wrong_parent_rejects() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    store
        .apply_op(&file_op("/store/leaf", key_value(1), &leaf()))
        .expect("the file applies");
    // a create under a missing parent
    let missing = Op::Update(
        "/store/missing/leaf".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(key_value(4)),
            lock: Some(leaf()),
        },
    );
    let rejected = store.clone().apply_op(&missing);
    assert!(
        matches!(&rejected, Err(KvpError::MissingParent { path }) if path == "/store/missing/leaf"),
        "the create under a missing parent rejects: {rejected:?}",
    );
    // a create under a file parent
    let under_file = Op::Update(
        "/store/leaf/under".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(key_value(4)),
            lock: Some(leaf()),
        },
    );
    let rejected = store.clone().apply_op(&under_file);
    assert!(
        matches!(&rejected, Err(KvpError::ParentNotFolder { path }) if path == "/store/leaf/under"),
        "the create under a file parent rejects: {rejected:?}",
    );
    // a same-kind op on an existing file path is a field replacement: the
    // kind matches, so the op applies
    let existing = Op::Update(
        "/store/leaf".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(key_value(4)),
            lock: Some(leaf()),
        },
    );
    store
        .apply_op(&existing)
        .expect("the same-kind replacement applies");
    let node = store
        .node(&"/store/leaf".try_into().expect("the path parses"))
        .expect("the node sits");
    assert_eq!(node.value(), Some(&key_value(4)), "the replacement took");
}

#[test]
fn a_created_file_and_a_created_node_take_their_needs() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    // a created file needs a value
    let valueless = Op::Update(
        "/store/other".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: None,
            lock: Some(leaf()),
        },
    );
    let rejected = store.clone().apply_op(&valueless);
    assert!(
        matches!(&rejected, Err(KvpError::FileWithoutValue { path }) if path == "/store/other"),
        "the valueless file create rejects: {rejected:?}",
    );
    // a created node needs a lock
    let lockless_create = Op::Update(
        "/store/lockless".try_into().expect("the path parses"),
        NodeUpdate {
            kind: Some(NodeKind::File),
            value: Some(key_value(5)),
            lock: None,
        },
    );
    let rejected = store.clone().apply_op(&lockless_create);
    assert!(
        matches!(&rejected, Err(KvpError::NodeWithoutLock { path }) if path == "/store/lockless"),
        "the lockless create rejects: {rejected:?}",
    );
}

#[test]
fn a_kindless_create_makes_a_folder() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    let create = Op::Update(
        "/store/branch".try_into().expect("the path parses"),
        NodeUpdate {
            kind: None,
            value: None,
            lock: Some(leaf()),
        },
    );
    store
        .apply_op(&create)
        .expect("the kindless create applies");
    let branch: Key = "/store/branch".try_into().expect("the path parses");
    let node = store.node(&branch).expect("the branch sits");
    assert_eq!(
        node.kind(),
        NodeKind::Folder,
        "the kindless create is a folder"
    );
}

#[test]
fn a_delete_then_create_changes_the_kind() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    store
        .apply_op(&file_op("/store/leaf", key_value(1), &leaf()))
        .expect("the file applies");
    // the file leaves the store, and the create at the same path makes a
    // folder, so one entry changes the kind through two ops
    let remove = Op::Delete("/store/leaf".try_into().expect("the path parses"));
    let create = folder_op("/store/leaf", &leaf());
    store.apply_op(&remove).expect("the file delete applies");
    store.apply_op(&create).expect("the folder create applies");
    let node = store
        .node(&"/store/leaf".try_into().expect("the path parses"))
        .expect("the node sits");
    assert_eq!(node.kind(), NodeKind::Folder, "the re-created kind holds");
}

#[test]
fn the_batch_undo_rewinds_one_entry() {
    let first = kv_entry(&[
        folder_op("/store", &standing()),
        file_op("/store/leaf", key_value(1), &leaf()),
    ]);
    let mut store = Kvp::new();
    store.apply_entry_ops(&first).expect("the entry applies");
    // the entry ops of one store-only entry push one batch, and the
    // rewind restores the exact prior state
    let before = store.clone();
    let second = kv_entry(&[
        folder_op("/store", &standing()),
        file_op("/store/leaf", key_value(7), &leaf()),
        folder_op("/store/branch", &standing()),
    ]);
    let batches = store.undo_len();
    store.apply_entry_ops(&second).expect("the second applies");
    assert_eq!(store.undo_len(), batches + 1, "the entry pushed one batch");
    let node = store
        .node(&"/store/leaf".try_into().expect("the path parses"))
        .expect("the node sits");
    assert_eq!(node.value(), Some(&key_value(7)), "the entry applied");
    let rewound = store.undo_entry().expect("the rewind runs");
    assert!(rewound.is_some(), "the rewind took one batch");
    assert_eq!(&store, &before, "the rewind restored the prior state");
}

#[test]
fn an_empty_undo_stack_rewinds_to_nothing() {
    let mut store = Kvp::new();
    assert_eq!(store.undo_len(), 0, "a fresh store holds no batches");
    let rewound = store.undo_entry();
    assert!(
        matches!(rewound, Ok(None)),
        "the empty stack rewinds to none"
    );
    assert!(
        !store.is_empty(),
        "the standing root stays after the rewind"
    );
}

#[test]
fn the_store_reads_its_nodes_folders_and_root() {
    let mut store = Kvp::new();
    store
        .apply_op(&folder_op("/store", &standing()))
        .expect("the folder applies");
    store
        .apply_op(&file_op("/store/leaf", key_value(1), &leaf()))
        .expect("the file applies");
    let store_path: Key = "/store".try_into().expect("the path parses");
    let children = store.get_children(&store_path).expect("the folder reads");
    let names: Vec<String> = children
        .iter()
        .map(|child| child.as_str().to_string())
        .collect();
    assert_eq!(names, vec!["/store/leaf"], "the children order");
    let root = store.root().expect("the root reads");
    let root_names: Vec<String> = root
        .iter()
        .map(|child| child.as_str().to_string())
        .collect();
    assert_eq!(root_names, vec!["/store"], "the root order");
    let value = store
        .get_value(&"/store/leaf".try_into().expect("the path parses"))
        .expect("the file value reads");
    assert_eq!(value, &key_value(1), "the file value reads back");
    assert!(!store.is_empty(), "the store holds nodes");
    assert_eq!(
        store.iter().count(),
        3,
        "the store iterates its three nodes"
    );
}
