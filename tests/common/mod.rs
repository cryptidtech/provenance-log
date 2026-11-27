// SPDX-License-Identifier: Apache-2.0
//! Shared fixtures of the integration suites
//!
//! The fixtures carry the same duties every log's containers carry: the
//! entries' unlock containers are explicit prover multiproofs signed by the
//! author the log's key ops publish, and the governing lock containers are
//! verifier multiproofs the seal helper builds over a staged entry's
//! position. Every entry under test goes through the staged-then-rebuilt
//! flow: the position composes over a placeholder unlock, the unlock signs
//! the derived freshness, and the entry rebuilds around the real unlock.
//! The staged composition and the replay composition agree because the
//! position's content bytes exclude the unlock region.

#![allow(
    clippy::missing_docs_in_private_items,
    clippy::too_many_arguments,
    dead_code
)]

use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{EncodedMultikey, Multikey, ViewBuilder};
use multi_proof::{Multiproof, PositionContext};
use multi_trait::Null as _;
use multi_vlad::{verifier_container, vlad, Vlad};
use provenance_log::proposal_position;
use provenance_log::{container, entry, log, Entry, Error, Key, Op, Value};
use std::collections::BTreeMap;

/// The scheme suite the integration suites sign with
///
/// The ml-dsa-65 suite is fixed seed, post-quantum, and reusable, so the
/// suites' flows share it without the one-time guard.
pub const SUITE: &str = "ml-dsa-65-v1";

/// Creates the fixed test multikey
pub fn create_test_key() -> Multikey {
    test_key(0xC8)
}

/// Creates a fixed ml-dsa-65 multikey from a seed byte
///
/// ML-DSA expands the 32-byte seed deterministically, so a seed byte builds
/// the same keypair in every run.
pub fn test_key(seed: u8) -> Multikey {
    multi_key::Builder::new(Codec::MlDsa65Priv)
        .with_key_bytes(&[seed; 32])
        .try_build()
        .unwrap()
}

/// Creates a test VLAD signed by `key`
pub fn create_test_vlad(key: &Multikey) -> Vlad {
    create_test_vlad_with_hint(key, b"")
}

/// Creates a test VLAD whose container frames the fixture bytes and the hint
pub fn create_test_vlad_with_hint(key: &Multikey, hint: &[u8]) -> Vlad {
    let payload = {
        let mut bytes: Vec<u8> = b"provenance-log/fixture".to_vec();
        bytes.extend_from_slice(hint);
        bytes
    };
    vlad::Builder::default()
        .with_signing_key(key)
        .with_message(&verifier_container(&payload))
        .try_build()
        .unwrap()
}

/// Creates an update op with a public key
pub fn get_key_update_op(k: &str, key: &Multikey) -> Op {
    let kcv = ViewBuilder::new(key).conv().build().unwrap();
    let pk = kcv.to_public_key().unwrap();
    Op::Update(k.try_into().unwrap(), Value::Data(pk.into()))
}

/// Creates a hash update op
pub fn get_hash_update_op(k: &str, preimage: &str) -> Op {
    use multi_hash::mh;
    let mut hash_builder = mh::Builder::new(Codec::Sha3512)
        .expect("SHA3-512 is a hashing codec, a builder for it should always be created");
    hash_builder.update(preimage.as_bytes());
    let mh = hash_builder.try_build().unwrap();
    Op::Update(k.try_into().unwrap(), Value::Data(mh.into()))
}

/// Builds a proof-generation closure that signs the entry bytes with `key`
pub fn sign_with(
    key: Multikey,
) -> impl FnMut(&mut Entry) -> Result<BTreeMap<String, Vec<u8>>, Error> {
    move |entry| {
        let entry_bytes: Vec<u8> = entry.clone().into();
        let sv = ViewBuilder::new(&key).sign().build().unwrap();
        let ms = sv.sign(&entry_bytes, false, None).unwrap();
        let sig: Vec<u8> = ms.into();
        Ok(BTreeMap::from([("primary".to_string(), sig)]))
    }
}

/// One staged entry of the suites' flows
///
/// The staged build composes the entry's position over the null unlock and
/// carries no lock containers unless the caller passes them.
fn stage_entry(
    vlad: &Vlad,
    seqno: u64,
    prev: Option<&Multihash>,
    ops: &[Op],
    locks: &[Multiproof],
) -> Entry {
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::new(seqno))
        .with_unlock(&Multiproof::null())
        .with_ops(ops)
        .with_locks(locks);
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder.try_build(|_| Ok(BTreeMap::new())).unwrap()
}

use provenance_log::types::SeqNo;

/// Builds an entry whose unlock container is signed by `secret` over the
/// entry's own position
///
/// The helper stages the entry, composes its position, seals the unlock
/// over that position, and rebuilds the entry around the seal.
pub fn build_entry(
    vlad: &Vlad,
    seqno: u64,
    prev: Option<&Multihash>,
    genesis_link: &Multihash,
    ops: &[Op],
    locks: &[Multiproof],
    secret: &Multikey,
    suite: &str,
) -> Entry {
    let staged = stage_entry(vlad, seqno, prev, ops, locks);
    let position = proposal_position(&staged, vlad, genesis_link)
        .unwrap()
        .position();
    let unlock = container::build_unlock(secret, suite, &position).unwrap();
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::new(seqno))
        .with_ops(ops)
        .with_locks(locks);
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap()
}

/// Builds a genesis entry and the first lock that governs it
///
/// The helper stages the genesis entry over a null unlock and the null
/// genesis link, seals the canonical first lock over the staged position,
/// and rebuilds the entry around an unlock the author signs. The returned
/// pair feeds the log builders.
pub fn build_genesis(
    vlad: &Vlad,
    ops: &[Op],
    secret: &Multikey,
    suite: &str,
    comment: &str,
) -> (Multiproof, Entry) {
    let genesis_link = Multihash::default();
    let staged = stage_entry(vlad, 0, None, ops, &[]);
    let position = proposal_position(&staged, vlad, &genesis_link)
        .unwrap()
        .position();
    let first_lock = container::first_lock(suite, &position, comment).unwrap();
    let unlock = container::build_unlock(secret, suite, &position).unwrap();
    let entry = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    (first_lock, entry)
}

/// Builds a log from the container flows' genesis and its first lock
pub fn log_from_genesis(vlad: &Vlad, first_lock: &Multiproof, entry: &Entry) -> log::Log {
    log::Builder::new()
        .with_vlad(vlad)
        .with_first_lock(first_lock)
        .append_entry(entry)
        .try_build()
        .unwrap()
}

/// The position context of a staged proposal
///
/// The companion seals of the log's delegation flows need one position
/// context of the same shape the staged-then-rebuilt flow composes: the
/// pending entry's locks and unlock never ride the position, so a staged
/// composition over the null unlock and the caller's locks is the exact
/// composition the entry's own pairing runs bind.
pub fn proposed_position(
    vlad: &Vlad,
    seqno: u64,
    prev: Option<&Multihash>,
    genesis_link: &Multihash,
    ops: &[Op],
    locks: &[Multiproof],
) -> PositionContext {
    let staged = stage_entry(vlad, seqno, prev, ops, locks);
    proposal_position(&staged, vlad, genesis_link)
        .unwrap()
        .position()
}

/// Seals one path-scoped companion of a log's root lock
///
/// The companion carries the lock program that serves one state key path,
/// and its context attribute names the branch root the companion governs.
/// A carried companion pairs every entry whose unlock the companion's
/// program checks, and the gate classifies every lock whose context names
/// a path past the root as the path-scoped companion of the root set.
pub fn companion_lock(
    path: &str,
    suite: &str,
    position: &PositionContext,
    comment: &str,
) -> Multiproof {
    let path_key: Key = path.try_into().unwrap();
    container::seal_lock(
        &container::state_key_program(&path_key),
        suite,
        position,
        Some(path),
        Some(comment),
    )
    .unwrap()
}

/// Builds an entry whose unlock is the path-attributed authorization of
/// `path` over the entry's own position
///
/// The helper stages the entry, composes its position, seals the
/// authorization pop the author signs over that position and the path the
/// entry's canonical target names, and rebuilds the entry around the pop.
pub fn build_entry_with_authorization(
    vlad: &Vlad,
    seqno: u64,
    prev: Option<&Multihash>,
    genesis_link: &Multihash,
    ops: &[Op],
    locks: &[Multiproof],
    secret: &Multikey,
    suite: &str,
    path: &str,
) -> Entry {
    let staged = stage_entry(vlad, seqno, prev, ops, locks);
    let position = proposal_position(&staged, vlad, genesis_link)
        .unwrap()
        .position();
    let unlock = container::path_authorization_pop(secret, suite, &position, path).unwrap();
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::new(seqno))
        .with_ops(ops)
        .with_locks(locks);
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder
        .with_unlock(&unlock.proof)
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap()
}

/// A legacy alias of the fixed test key for the suites that read the wire
pub fn legacy_test_key() -> Multikey {
    EncodedMultikey::try_from(
        "fba2480260874657374206b6579010120cbd87095dc5863fcec46a66a1d4040a73cb329f92615e165096bd50541ee71c0",
    )
    .unwrap()
    .to_inner()
}

/// The key update op at an arbitrary path (alias of the same helper)
pub fn key_update_op(k: &str, key: &Multikey) -> Op {
    get_key_update_op(k, key)
}

/// Reads one key-value pair from the store
///
/// The integration suites read through the pair iterator; the helper keeps
/// the value assertions on one readable form.
pub fn kvp_get<'a>(kvp: &'a provenance_log::Kvp<'_>, key: &str) -> Option<&'a Value> {
    let wanted: Key = key.try_into().unwrap();
    kvp.iter()
        .find(|(path, _)| **path == wanted)
        .map(|(_, value)| value)
}
