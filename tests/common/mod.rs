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
use multi_key::Multikey;
use multi_proof::{Multiproof, PositionContext, SuppliedValues};
use multi_trait::Null as _;
use multi_vlad::{vlad, Vlad};
use provenance_log::proposal_position;
use provenance_log::{container, entry, Entry, Key, Op, Value};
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
    create_test_vlad_with_hint(key, "")
}

/// Creates a test VLAD whose first-lock container carries the hint as the
/// lock comment
///
/// The vlad mint signs the fixture's canonical root-lock container: a
/// throwaway seqno-0 position composes over the null vlad, the canonical
/// root lock seals over it with the hint as its comment, and the vlad
/// carries the container as its identity commit message. The container the
/// pairing runs for the log's first entry is the container the vlad
/// signed, byte for byte.
pub fn create_test_vlad_with_hint(key: &Multikey, hint: &str) -> Vlad {
    let staged = stage_entry(&Vlad::null(), 0, None, &[], &[]);
    let update = proposal_position(&staged, &Vlad::null(), &Multihash::default()).unwrap();
    let lock = container::seal_lock(
        &container::canonical_verifier_program(),
        SUITE,
        &update.position(),
        None,
        Some(&format!("provenance-log/fixture {hint}")),
    )
    .unwrap();
    vlad::Builder::default()
        .with_signing_key(key)
        .with_message(&Vec::from(lock))
        .try_build()
        .unwrap()
}

/// The entry's own authorization material at the canonically resolved name
///
/// The proofs-map name carries the trailing slash the resolved
/// `/proofs/entry/` path serves: the pairing's push steps and the entry's
/// proofs map resolve the same id.
pub fn entry_proofs(material: &[u8]) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([(String::from("entry/"), Vec::from(material))])
}

/// Creates an update op with a public key
pub fn get_key_update_op(k: &str, key: &Multikey) -> Op {
    let kcv = multi_key::ViewBuilder::new(key).conv().build().unwrap();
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

/// Builds an entry whose unlock container pairs its governing lock
///
/// The helper stages the entry, composes its position, mints the unlock
/// container and its authorization material over the entry's governing
/// lock, and rebuilds the entry around the mint: the unlock field carries
/// the framed prover program and the proofs map carries the material at
/// the `/proofs/entry/` name.
pub fn build_entry(
    vlad: &Vlad,
    seqno: u64,
    prev: Option<&Multihash>,
    genesis_link: &Multihash,
    ops: &[Op],
    locks: &[Multiproof],
    secret: &Multikey,
) -> Entry {
    let staged = stage_entry(vlad, seqno, prev, ops, locks);
    let update = proposal_position(&staged, vlad, genesis_link).unwrap();
    let unlock =
        container::build_unlock(secret, &locks[0], &update, &SuppliedValues::new()).unwrap();
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::new(seqno))
        .with_ops(ops)
        .with_locks(locks);
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder
        .with_unlock(&unlock.unlock)
        .try_build(|_| Ok(entry_proofs(&unlock.material)))
        .unwrap()
}

/// Builds a genesis entry from the container its vlad signs
///
/// The first lock is the verifier container the vlad's own mint signed:
/// the seeding of the log builder reads the same message back. The helper
/// stages the genesis entry over the null genesis link, composes its
/// position, mints the unlock and its authorization material over the
/// first lock, and rebuilds the entry around the mint.
pub fn build_genesis(vlad: &Vlad, ops: &[Op], secret: &Multikey) -> (Multiproof, Entry) {
    let first_lock = container::first_lock(vlad).unwrap();
    let staged = stage_entry(vlad, 0, None, ops, std::slice::from_ref(&first_lock));
    let update = proposal_position(&staged, vlad, &Multihash::default()).unwrap();
    let unlock =
        container::build_unlock(secret, &first_lock, &update, &SuppliedValues::new()).unwrap();
    let entry = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&unlock.unlock)
        .try_build(|_| Ok(entry_proofs(&unlock.material)))
        .unwrap();
    (first_lock, entry)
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

/// Seals one path-scoped companion of the log's root lock
///
/// The companion carries the lock program that serves one state key path,
/// and its context attribute names the branch root the companion governs.
/// A carried companion pairs every entry whose unlock the companion's
/// program checks, and the gate classifies every lock whose context names
/// a path past the root as the path-scoped companion of the root set.
pub fn companion_lock(key: &str, position: &PositionContext, comment: &str) -> Multiproof {
    let path_key: Key = key.try_into().unwrap();
    container::seal_lock(
        &container::state_key_program(&path_key),
        SUITE,
        position,
        Some(key),
        Some(comment),
    )
    .unwrap()
}

/// Builds an entry whose unlock pairs through the branch's deeper lock
///
/// The helper stages the entry, composes its position, and mints the
/// unlock container and its authorization material over the entry's last
/// governing lock: a delegated flow's companions ride after the log's
/// root lock, so the last lock is the branch container whose program
/// resolves the branch's key. The replay's first-verifying-lock rule
/// serves both worlds: a root signer's mint pairs through the root lock
/// and a branch signer's mint pairs through the companion.
pub fn build_entry_with_authorization(
    vlad: &Vlad,
    seqno: u64,
    prev: Option<&Multihash>,
    genesis_link: &Multihash,
    ops: &[Op],
    locks: &[Multiproof],
    secret: &Multikey,
) -> Entry {
    let governing = &locks[locks.len() - 1];
    let staged = stage_entry(vlad, seqno, prev, ops, locks);
    let update = proposal_position(&staged, vlad, genesis_link).unwrap();
    let unlock =
        container::build_unlock(secret, governing, &update, &SuppliedValues::new()).unwrap();
    let mut builder = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::new(seqno))
        .with_ops(ops)
        .with_locks(locks);
    if let Some(prev) = prev {
        builder = builder.with_prev(prev);
    }
    builder
        .with_unlock(&unlock.unlock)
        .try_build(|_| Ok(entry_proofs(&unlock.material)))
        .unwrap()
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
