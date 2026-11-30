// SPDX-License-Identifier: Apache-2.0

//! The canonical genesis ceremony of the container-era genesis class
//!
//! The ceremony mints the whole genesis set as one construction: the
//! standing keys, the ephemeral two-leaf pair, the genesis container, the
//! VLAD identity commit, the genesis entry, and the log the set publishes.
//! Every step builds in memory, and every failure drops the caller back
//! with an error alone — an aborted ceremony publishes nothing, and the
//! minted secrets drop out of scope with the call, so no partial genesis
//! set and no key material of an aborted ceremony survives.
//!
//! The steps, in the construction's own order:
//!
//! 1. Mint the standing keys: the two-leaf primary pair and the two-leaf
//!    recovery pair, both of the suite the ceremony carries.
//! 2. Mint the ephemeral depth-1 pair of the genesis binding. Its two
//!    leaves are leaf 0 and leaf 1 of the construction.
//! 3. Compose the throwaway genesis position record over a null VLAD, and
//!    seal the canonical genesis verifier container over it: the container
//!    is the VLAD's message, so the seal runs before the VLAD exists, and
//!    the position values the container's pairing programs bind ride the
//!    entry's own fields and stay identical in the real record, because
//!    the record's content rule frames the ops region alone.
//! 4. Mint the VLAD: leaf 0 signs the container's canonical verifier
//!    bytes combined, the VLAD carries the combined commit, and the
//!    advanced intermediate state drops with the binding's scope.
//! 5. Stage the real genesis entry over the real VLAD, compose its
//!    canonical position record, and prove possession of each standing
//!    key: one key-publication proof of possession per standing key path,
//!    over the record the path names. The recovery proof consumes leaf 0,
//!    and the advanced full state splits into the t-of-n shares right
//!    after it, so every share signs at leaf 1.
//! 6. Seal the standing root lock the genesis entry presents over the
//!    real record: the canonical standing program whose block pins the
//!    genesis entry's own position set and the two anchor keys.
//! 7. Compose the unlock carrier, stage the carrier view whose `/entry/`
//!    self-link value the mint traces, and run the producer builder over
//!    the genesis container against the real producing context: the mint
//!    traces the container's absorb list over the mirror, squeezes the
//!    `genesis` challenge, and leaf 1 signs the traced message detached.
//!    The ephemeral state drops after the second signature.
//! 8. Assemble the genesis entry: the ops, the standing root lock, the
//!    genesis unlock, and the proofs map with the two key-publication
//!    containers and the `/proofs/entry/` material.
//! 9. Validate the assembled entry through the structural gate and the
//!    first-lock run, and carry the publication evidence's one-time
//!    consumption in the record the log's acceptance seeds: the
//!    publication the ceremony performs is the site's adoption of the
//!    genesis set, and the record pins the leaves the key-publication
//!    evidence consumed, while every replay re-verifies the binding's
//!    leaves fresh over an empty run state.
//! 10. Publish atomically: the returned structure carries the assembled
//!     log, the VLAD, the first lock, the genesis entry, the advanced
//!     primary key, and the recovery shares as one unit.
//!
//! # Leaf budget
//!
//! Every stateful key of the construction holds a two-leaf budget. The
//! ephemeral pair spends both leaves inside the ceremony: leaf 0 on the
//! VLAD's combined identity commit, leaf 1 on the detached genesis
//! authorization, and the advanced state drops after the second
//! signature. The primary pair spends leaf 0 on its publication proof,
//! leaving leaf 1 the next signature's leaf, and the recovery pair spends
//! leaf 0 on its publication proof before the split, so the split carries
//! leaf 1 to every share and the tier's one threshold signature per split
//! spends that leaf; a further signature of the tier comes from a
//! rotation, not from a second spend of the same leaf.

use crate::entry::{self, Entry};
use crate::error::{Error, GenesisError};
use crate::log::pair_maps;
use crate::pairs::Kvp;
use crate::proposal::{gate, ProposalInputs};
use crate::types::Version;
use crate::{container, Key, Log, Op, SeqNo, Value};
use multi_codec::Codec;
use multi_hash::Multihash;
use multi_key::{Multikey, ViewBuilder};
use multi_proof::{
    create_key_publication_pop, CreatedPop, Multiproof, ScriptContext, SignStateGuard,
    SuppliedValues, UpdateContext,
};
use multi_trait::Null as _;
use multi_vlad::{vlad, Vlad};
use rand_core::CryptoRng;
use std::collections::BTreeMap;

/// the scheme suite the ceremony's own signatures sign with
///
/// The stateful Lamport-Merkle suite the standing keys, the ephemeral
/// pair, the genesis container, and the standing root locks carry: every
/// ceremony signature consumes a one-time leaf of its own key.
pub const SUITE: &str = "lamport-merkle-blake3-256-v1";

/// the proof names the ceremony's key-publication evidence rides at
///
/// The genesis program absorbs the two names' `/proofs/` paths, so the
/// pops bind into the genesis challenge the leaf-1 material verifies.
const CEREMONY_PROOF_NAMES: [&str; 2] = ["primary", "recovery"];

/// the published key path of the log's active single-signer key
const PRIMARY_PATH: &str = "/keys/primary";

/// the published key path of the log's threshold recovery key
const RECOVERY_PATH: &str = "/keys/recovery";

/// the merkle-Lamport digest size in bytes the ceremony suite names
const LAMPORT_DIGEST_BYTES: usize = 32;

/// the merkle-Lamport digest bits the suite names: the signature wires
/// one digest element per digest bit
const LAMPORT_DIGEST_BITS: usize = LAMPORT_DIGEST_BYTES * 8;

/// the tail of one merkle-Lamport signature share: the share's own
/// identifier, the share threshold, and one digest element per bit
const SHARE_TAIL_BYTES: usize = LAMPORT_DIGEST_BITS * LAMPORT_DIGEST_BYTES + 2;

/// the maximum tree depth the share consumption record accepts
const MAX_TREE_DEPTH: usize = 3;

/// the published genesis set of one ceremony
///
/// The construction the ceremony returned is complete: the log carries
/// the genesis entry as its only entry, the log's one-time-state record
/// carries the leaves the genesis set's own evidence consumed, and the
/// returned keys are the states the caller persists before any later
/// signature of the same key.
#[derive(Clone, Debug)]
pub struct Genesis {
    /// the assembled log: the VLAD, the first lock, and the genesis entry
    pub log: Log,
    /// the VLAD the genesis container minted, the log's own identifier
    pub vlad: Vlad,
    /// the canonical genesis verifier container the VLAD signed, which is
    /// the log's first lock and the first entry's governing pairing
    /// container
    pub first_lock: Multiproof,
    /// the genesis entry: seqno 0, empty links, the standing key ops
    pub genesis_entry: Entry,
    /// the advanced primary secret the ceremony left after its own
    /// publication proof, whose leaf 1 serves the log's next primary
    /// signature
    pub primary_key: Multikey,
    /// the recovery tier's t-of-n shares, each a secret-key share whose
    /// next signature is the leaf the split carried
    pub recovery_shares: Vec<Multikey>,
}

/// run the canonical genesis ceremony
///
/// The construction mints the standing keys and the ephemeral pair over
/// the caller's entropy source, seals the canonical genesis container
/// over the throwaway genesis position, mints the VLAD over the
/// container, proves possession of both standing keys, splits the
/// recovery tier into its t-of-n shares, mints the genesis binding's
/// leaf-1 authorization over the traced challenge, assembles the genesis
/// entry, and validates the whole set through the structural gate and
/// the first-lock run before anything returns. The returned set is the
/// one unit a site adopts: the log's site-side acceptance record opens
/// with the publication evidence's consumed one-time leaves, and the
/// two-leaf states of the standing keys carry the leaves their proofs
/// left for the log's later signatures.
///
/// # Arguments
///
/// * `threshold` - the recovery tier's threshold `t`, the share count a
///   recovery entry verifies; the floor is two shares
/// * `share_count` - the recovery tier's share count `n`, at least the
///   threshold
/// * `rng` - the entropy source the key minting draws from
///
/// # Errors
///
/// Reports [`GenesisError::ThresholdTooLow`] for a threshold below two
/// shares, [`GenesisError::ShareCountBelowThreshold`] for a share count
/// below the threshold, and [`GenesisError::CeremonyFailed`] with the
/// failed step's name for every other rejection. An aborted ceremony
/// publishes nothing.
pub fn run<R: CryptoRng>(
    threshold: usize,
    share_count: usize,
    rng: &mut R,
) -> Result<Genesis, Error> {
    if threshold < 2 {
        return Err(GenesisError::ThresholdTooLow { threshold }.into());
    }
    if share_count < threshold {
        return Err(GenesisError::ShareCountBelowThreshold {
            threshold,
            count: share_count,
        }
        .into());
    }

    // the standing keys: the two-leaf stateful pairs whose publication
    // proofs consume leaf 0 and whose leaf 1 serves the later signatures
    let primary = step("key minting", mint_stateful_key(rng))?;
    let recovery = step("key minting", mint_stateful_key(rng))?;
    // the ephemeral pair of the genesis binding: it signs exactly twice
    let ephemeral = step("key minting", mint_stateful_key(rng))?;
    let primary_public = step("key minting", public_key_bytes(&primary))?;
    let recovery_public = step("key minting", public_key_bytes(&recovery))?;
    let ephemeral_public_key = step("key minting", public_key(&ephemeral))?;

    // the entry ops the ceremony fixes: one update op per standing key path
    let ops = vec![
        Op::Update(
            RECOVERY_PATH
                .try_into()
                .expect("the recovery key path parses as a key path"),
            Value::Data(recovery_public.clone()),
        ),
        Op::Update(
            PRIMARY_PATH
                .try_into()
                .expect("the primary key path parses as a key path"),
            Value::Data(primary_public.clone()),
        ),
    ];

    // the throwaway position the container seals over: the container is
    // the VLAD's message, so the seal runs before the VLAD exists, and
    // the pairing's programs bind the real position values, which the
    // throwaway shares with the real record because the record's content
    // rule frames the ops region alone
    let throwaway = step(
        "genesis staging",
        stage_genesis_entry(&Vlad::null(), &ops, &[]),
    )?;
    let seal_record = step(
        "genesis container",
        crate::proposal_position(&throwaway, &Vlad::null(), &Multihash::default()),
    )?;

    // the canonical genesis verifier container: the protocol label, the
    // protocol version, the active sponge mode, and the ephemeral public
    // key as the block, the entry fields, the two publication proof names,
    // and the entry's root lock as the absorb list, the `genesis` squeeze
    // as the challenge, and the two genesis checks over the ephemeral key
    // as the closing verdict
    let proof_names = CEREMONY_PROOF_NAMES
        .iter()
        .map(|name| (*name).to_string())
        .collect::<Vec<_>>();
    let first_lock = step(
        "genesis container",
        container::seal_lock(
            &container::canonical_genesis_program(&ephemeral_public_key, &proof_names, 1),
            SUITE,
            &seal_record.position(),
            None,
            None,
        ),
    )?;

    // the VLAD: leaf 0 signs the container's canonical verifier-container
    // bytes combined, so the combined signature embeds the message bytes.
    // The advanced ephemeral state returns: the pair's leaf 1 signs the
    // detached genesis authorization with it, and after that signature
    // the state drops and the zeroize destroys it — no ephemeral
    // material leaves the ceremony window.
    let (vlad, leaf_one_state) = step(
        "identity commit",
        vlad::Builder::default()
            .with_signing_key(&ephemeral)
            .with_message(&Vec::from(first_lock.clone()))
            .try_build_advance(),
    )?;

    // the real genesis record: the entries compose over the real VLAD
    let staged = step("genesis staging", stage_genesis_entry(&vlad, &ops, &[]))?;
    let update = step(
        "genesis staging",
        crate::proposal_position(&staged, &vlad, &Multihash::default()),
    )?;

    // the publication record of the recovery path: the canonical record
    // targets the first affected path in sorted order, and the recovery
    // path composes its own target record over the same shared fields
    let recovery_record = UpdateContext {
        published_key: recovery_public.clone(),
        published_path: RECOVERY_PATH.to_string(),
        ..update.clone()
    };

    // the key-publication evidence: one pop per standing key path, over
    // the record the path names. The primary's advanced state returns to
    // the caller; the recovery's advanced state splits into the t-of-n
    // shares right after its pop, so every share signs at leaf 1.
    let primary_pop = step(
        "key publication",
        create_key_publication_pop(&primary, SUITE, PRIMARY_PATH.as_bytes(), &update.position()),
    )?;
    let recovery_pop = step(
        "key publication",
        create_key_publication_pop(
            &recovery,
            SUITE,
            RECOVERY_PATH.as_bytes(),
            &recovery_record.position(),
        ),
    )?;
    let recovery_advanced = advanced_state(&recovery_pop)?;
    let primary_advanced = advanced_state(&primary_pop)?;
    let shares = step(
        "recovery split",
        split_recovery_shares(&recovery_advanced, threshold, share_count),
    )?;

    // the standing root lock the genesis entry presents: the canonical
    // program whose block pins the genesis entry's own position set and
    // the two anchor keys, and whose publication names stay empty so no
    // later entry has to carry a proof at a genesis proof name
    let prev_bytes = Vec::from(&staged.prev());
    let lipmaa_bytes = Vec::from(&staged.lipmaa());
    let standing_root = step(
        "standing root",
        container::seal_lock(
            &container::standing_root_program(
                &container::StandingRootPosition {
                    seqno: staged.seqno().as_u64(),
                    prev_link: &prev_bytes,
                    lipmaa_link: &lipmaa_bytes,
                    foot_link: &[],
                },
                &recovery_public,
                &primary_public,
                &[],
                1,
            ),
            SUITE,
            &update.position(),
            None,
            None,
        ),
    )?;

    // the unlock carrier before the mint: the mint recomposes the same
    // bytes deterministically, and the staged view carries the carrier as
    // the unlock field the /entry/ self-link and the /entry/unlock id
    // resolve over
    let carrier = step(
        "genesis unlock",
        container::compose_unlock_carrier(&first_lock, &update, &ephemeral_public_key),
    )?;
    let staged_view = step(
        "genesis staging",
        build_staged_view(&vlad, &ops, &standing_root, &carrier),
    )?;

    // the producing mirror of the genesis pairing: the entry's own field
    // values, the entry's root lock, and the two publication containers,
    // with the /entry/unlock id the mint inserts itself
    let mirror = step(
        "genesis unlock",
        compose_genesis_mirror(&staged_view, &standing_root, &primary_pop, &recovery_pop),
    )?;

    // the mint: the producer builder traces the container's absorb list
    // over the producing context, squeezes the `genesis` challenge, and
    // leaf 1 signs the traced message detached — the identity commit's
    // advanced state is the pair's signing state here. The state drops
    // right after the mint, so the ceremony window closes at the second
    // and last signature of the pair.
    let created = step(
        "genesis unlock",
        container::build_unlock(&leaf_one_state, &first_lock, &update, &mirror),
    )?;
    // the ceremony-window zeroization of the pair's leaf-1 state
    drop(leaf_one_state);

    // the assembled genesis entry: the ops, the standing root lock, the
    // genesis unlock, and the proofs map over the two pops and the
    // detached genesis authorization
    let proofs = BTreeMap::from([
        (String::from("primary"), pop_bytes(&primary_pop)),
        (String::from("recovery"), pop_bytes(&recovery_pop)),
        (String::from("entry/"), created.material),
    ]);
    let genesis_entry = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(std::slice::from_ref(&standing_root))
        .with_unlock(&created.unlock)
        .try_build(|_| Ok(proofs.clone()))
        .map_err(|error| GenesisError::CeremonyFailed {
            step: "genesis assembly",
            msg: error.to_string(),
        })?;

    // the acceptance steps the construction validates through: the
    // structural gate passes first, and the first-lock run checks the
    // combined commitment first and the detached authorization second
    // over the entry's own pair view. The log's one-time record carries
    // the publication evidence's consumption alone: the pairing runs
    // re-verify the genesis binding's leaves fresh in every replay, and
    // the ephemeral pair stays spent — its state dropped — after the
    // ceremony.
    let gate_outcome = gate(
        &genesis_entry,
        &ProposalInputs {
            consumed: &[],
            genesis_link: &Multihash::default(),
        },
    )?;
    step(
        "genesis validation",
        run_first_pairing(&genesis_entry, &first_lock, &update, &vlad),
    )?;

    // the whole set publishes as one unit
    let address = genesis_entry.address();
    Ok(Genesis {
        log: Log {
            version: Version::CURRENT,
            vlad: vlad.clone(),
            first_lock: first_lock.clone(),
            foot: address.clone(),
            head: address.clone(),
            entries: BTreeMap::from([(address, genesis_entry.clone())]),
            consumed_one_time: gate_outcome.consumed_one_time,
        },
        vlad,
        first_lock,
        genesis_entry,
        primary_key: primary_advanced,
        recovery_shares: shares,
    })
}

/// record the one-time leaf one recovery share consumed
///
/// The recovery tier's consumption bookkeeping: the share's signature
/// carries the share's own identifier and the leaf index it signed, and
/// the holder's record carries the pair. A share whose leaf position the
/// record already holds is a share replay, and the record rejects the
/// leaf fail-closed.
///
/// # Arguments
///
/// * `guard` - the holder's own consumption record, whose export the
///   holder persists across the recovery signatures it backs
/// * `share_material` - the canonical Multisig bytes of one signature
///   share, whose tail the call reads the identifier and leaf off
///
/// # Errors
///
/// Reports [`GenesisError::ShareLeafReuse`] for a leaf position the
/// record already holds, [`GenesisError::CeremonyFailed`] for share
/// material whose wire form does not parse, and the transparent
/// multi-proof error of this crate for the remaining record rejections.
pub fn record_recovery_share(
    guard: &mut SignStateGuard,
    share_material: &[u8],
) -> Result<(u8, u64), Error> {
    let (identifier, leaf) = parse_share_material(share_material)?;
    if let Err(error) = guard.record(vec![identifier], leaf) {
        return match error {
            multi_proof::MultiproofError::StatefulLeafReuse(_) => {
                Err(GenesisError::ShareLeafReuse { identifier, leaf }.into())
            }
            other => Err(multi_proof::Error::from(other).into()),
        };
    }
    Ok((identifier, leaf))
}

/// mint one depth-1 stateful key of the ceremony suite
fn mint_stateful_key<R: CryptoRng>(rng: &mut R) -> Result<Multikey, multi_key::Error> {
    multi_key::Builder::new_from_random_bytes_with_depth(Codec::LamportMerkleBlake3256Priv, 1, rng)?
        .try_build()
}

/// the public form of one secret the ceremony minted
fn public_key(secret: &Multikey) -> Result<Multikey, multi_key::Error> {
    ViewBuilder::new(secret).conv().build()?.to_public_key()
}

/// the canonical public-key encoding the key ops and the program blocks pin
fn public_key_bytes(secret: &Multikey) -> Result<Vec<u8>, multi_key::Error> {
    Ok(Vec::from(public_key(secret)?))
}

/// the proof bytes one key-publication pop carries into the proofs map
fn pop_bytes(pop: &CreatedPop) -> Vec<u8> {
    Vec::from(pop.proof.clone())
}

/// the advanced key state one stateful pop left
///
/// A stateful publication proof advances its key through the leaf it
/// consumed, and the caller persists the advanced state before the next
/// signature of the same key. A stateless pop carries no advanced state,
/// and the ceremony's suite is stateful, so a pop without one aborts.
fn advanced_state(pop: &CreatedPop) -> Result<Multikey, GenesisError> {
    pop.advanced_key
        .clone()
        .ok_or_else(|| GenesisError::CeremonyFailed {
            step: "key publication",
            msg: "the publication proof carried no advanced state".to_string(),
        })
}

/// one staged genesis entry over the ceremony's own values
///
/// The staged build composes the entry's position over the null proofs
/// map and the null unlock: the position's content frames the ops region
/// alone, so the staged composition and the final entry's own composition
/// agree over the same values.
fn stage_genesis_entry(vlad: &Vlad, ops: &[Op], locks: &[Multiproof]) -> Result<Entry, Error> {
    entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(ops)
        .with_locks(locks)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
}

/// one staged genesis entry whose unlock field carries the caller's carrier
///
/// The staged build's `/entry/` self-link value composes over the carrier
/// and the empty proofs map: the entry's own `/entry/` value clears the
/// proofs map, so the value the mint traces is exactly the value the
/// verifier pair view serves for the final entry.
fn build_staged_view(
    vlad: &Vlad,
    ops: &[Op],
    standing_root: &Multiproof,
    carrier: &Multiproof,
) -> Result<Entry, Error> {
    entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(ops)
        .with_locks(std::slice::from_ref(standing_root))
        .with_unlock(carrier)
        .try_build(|_| Ok(BTreeMap::new()))
}

/// split the recovery tier into its t-of-n secret-key shares
///
/// The split runs over the advanced full state the publication proof
/// left, so every share's next signature is the leaf the pop left the
/// tree at. The shares are real material in the holders' possession, and
/// the crate holds no full-state copy of the split beyond the call.
fn split_recovery_shares(
    advanced: &Multikey,
    threshold: usize,
    share_count: usize,
) -> Result<Vec<Multikey>, multi_key::Error> {
    ViewBuilder::new(advanced)
        .threshold()
        .build()?
        .split(threshold, share_count)
}

/// the producing mirror of the genesis pairing
///
/// The mirror carries the entry's own field values, the entry's root
/// lock, and the two publication containers, under the ids the canonical
/// genesis program absorbs. The `/entry/unlock` id stays out: the mint
/// inserts the carrier's own bytes under that id itself.
fn compose_genesis_mirror(
    staged_view: &Entry,
    standing_root: &Multiproof,
    primary_pop: &CreatedPop,
    recovery_pop: &CreatedPop,
) -> Result<SuppliedValues, Error> {
    const FIELDS: [&str; 7] = [
        "/entry/",
        "/entry/version",
        "/entry/vlad",
        "/entry/prev",
        "/entry/lipmaa",
        "/entry/seqno",
        "/entry/ops",
    ];
    let mut mirror = SuppliedValues::new();
    for field in FIELDS {
        let key: Key = field
            .try_into()
            .expect("the entry field ids parse as key paths");
        let Some(value) = staged_view.get_value(&key).and_then(|value| match value {
            Value::Data(bytes) => Some(bytes),
            _ => None,
        }) else {
            return Err(GenesisError::CeremonyFailed {
                step: "genesis unlock",
                msg: format!("the staged view carries no {field} value"),
            }
            .into());
        };
        mirror.insert(field.as_bytes().to_vec(), value);
    }
    mirror.insert(b"/locks/0".to_vec(), Vec::from(standing_root.clone()));
    mirror.insert(b"/proofs/primary".to_vec(), pop_bytes(primary_pop));
    mirror.insert(b"/proofs/recovery".to_vec(), pop_bytes(recovery_pop));
    Ok(mirror)
}

/// the first-lock run of the genesis entry
///
/// The run plays the two-stage pairing the log's own replay runs: the
/// entry's prover run records the deposit table the verifier `open`
/// loads, and the container's verifier run absorbs the canonical list
/// over the entry's own pair view, checks the VLAD's combined commitment
/// first, and the detached genesis authorization second. The run is the
/// ceremony's own first-lock validation, and the call keeps no consumption
/// export of it: the pair leaves are the binding's spent leaves, and a
/// replay re-verifies them fresh.
fn run_first_pairing(
    entry: &Entry,
    first_lock: &Multiproof,
    update: &UpdateContext,
    vlad: &Vlad,
) -> Result<(), Error> {
    let kvp = Kvp::default();
    let (current, proposed) = pair_maps(&kvp, entry);
    let mut host = ScriptContext::new(
        current,
        proposed,
        String::from("/"),
        Vec::from(vlad.clone()),
        update.update_content.clone(),
    );
    host.with_vlad_signature(Vec::from(vlad.multisig()));
    let mut guard = SignStateGuard::new();
    container::run_two_stage(
        entry.unlock(),
        first_lock,
        update,
        &mut host,
        Some(&mut guard),
    )?;
    Ok(())
}

/// parse the share identifier and the leaf index of one signature share
///
/// The merkle-Lamport signature share wires the tree depth and the leaf
/// index first, the leaf's digest-table halves and the authentication
/// path next, and the signature share last. The signature share opens
/// with its own identifier and threshold, whose fixed material the call
/// reads off the tail of the share blob.
fn parse_share_material(share_material: &[u8]) -> Result<(u8, u64), GenesisError> {
    if share_material.len() < 2 {
        return Err(GenesisError::CeremonyFailed {
            step: "share consumption",
            msg: "the signature share's wire form carries no depth and leaf index".to_string(),
        });
    }
    let depth = usize::from(share_material[0]);
    let leaf = u64::from(share_material[1]);
    if depth == 0 || depth > MAX_TREE_DEPTH {
        return Err(GenesisError::CeremonyFailed {
            step: "share consumption",
            msg: format!("the signature share's tree depth {depth} is out of range"),
        });
    }
    let leaf_count = 1_usize << depth;
    let expected_len = 2
        + 2 * LAMPORT_DIGEST_BITS * LAMPORT_DIGEST_BYTES
        + depth * LAMPORT_DIGEST_BYTES
        + SHARE_TAIL_BYTES;
    if usize::from(share_material[1]) >= leaf_count || share_material.len() != expected_len {
        return Err(GenesisError::CeremonyFailed {
            step: "share consumption",
            msg: "the signature share's wire form does not parse".to_string(),
        });
    }
    let tail = &share_material[share_material.len() - SHARE_TAIL_BYTES..];
    if tail[0] == 0 || u64::from(tail[1]) < 2 {
        return Err(GenesisError::CeremonyFailed {
            step: "share consumption",
            msg: "the signature share carries no usable share identifier".to_string(),
        });
    }
    Ok((tail[0], leaf))
}

/// wrap one fallible step of the construction in the ceremony's named
/// abort error
fn step<T, E: std::fmt::Display>(name: &'static str, result: Result<T, E>) -> Result<T, Error> {
    result.map_err(|error| {
        GenesisError::CeremonyFailed {
            step: name,
            msg: error.to_string(),
        }
        .into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ProposalError;
    use crate::proposal::ProposalInputs;
    use multi_key::Multikey;
    use multi_sig::{Builder as MsBuilder, ViewBuilder as MsViewBuilder};

    /// the canonical bytes of one standing-key op the ceremony installs
    fn op_bytes(entry: &Entry, path: &str) -> Vec<u8> {
        let wanted: Key = path.try_into().expect("the test path parses as a key path");
        for op in entry.ops() {
            if let Op::Update(key, Value::Data(bytes)) = op {
                if key == &wanted {
                    return bytes.clone();
                }
            }
        }
        panic!("the entry carries no update op for {path}");
    }

    /// one entry field's byte value the entry's own view composes
    fn field_bytes(entry: &Entry, path: &str) -> Vec<u8> {
        let key: Key = path.try_into().expect("the field id parses as a key path");
        let Some(Value::Data(bytes)) = entry.get_value(&key) else {
            panic!("the entry carries no {path} value");
        };
        bytes
    }

    /// the standing root lock container of an entry
    ///
    /// The entry's own root lock: the lock its next entry's pairing runs
    /// over, and the one whose framed program the installation check
    /// compares with the standing root.
    fn standing_root(entry: &Entry) -> Multiproof {
        entry
            .locks
            .first()
            .cloned()
            .expect("the entry carries its standing root lock")
    }

    #[test]
    fn test_the_ceremony_publishes_a_self_verifying_genesis_log() {
        let genesis = run(2, 3, &mut rand_010::rng()).expect("the ceremony runs");

        // the log carries the genesis entry alone, over the null genesis
        // links, and the entry installs the two standing keys
        assert_eq!(genesis.log.entries.len(), 1);
        assert_eq!(genesis.log.head, genesis.genesis_entry.address());
        assert_eq!(genesis.log.foot, genesis.genesis_entry.address());
        assert_eq!(genesis.genesis_entry.seqno(), SeqNo::FIRST);
        assert!(genesis.genesis_entry.prev().is_null());
        assert!(genesis.genesis_entry.lipmaa().is_null());
        Multikey::try_from(op_bytes(&genesis.genesis_entry, RECOVERY_PATH).as_slice())
            .expect("the published recovery key decodes");
        Multikey::try_from(op_bytes(&genesis.genesis_entry, PRIMARY_PATH).as_slice())
            .expect("the published primary key decodes");

        // the whole set verifies through the log's own replay
        for result in genesis.log.verify() {
            let (count, entry, _kvp) = result.expect("the genesis entry verifies");
            assert!(count >= 1, "the pairing runs at least one pairing");
            assert_eq!(entry.address(), genesis.genesis_entry.address());
        }
    }

    #[test]
    fn test_the_ceremony_rejects_a_threshold_below_two_and_a_short_set() {
        let error = run(1, 3, &mut rand_010::rng()).expect_err("a threshold below two rejects");
        assert!(
            matches!(
                error,
                Error::Genesis(GenesisError::ThresholdTooLow { threshold: 1 })
            ),
            "the threshold error: {error:?}"
        );
        let error = run(2, 1, &mut rand_010::rng()).expect_err("a short share set rejects");
        assert!(
            matches!(
                error,
                Error::Genesis(GenesisError::ShareCountBelowThreshold {
                    threshold: 2,
                    count: 1
                })
            ),
            "the share count error: {error:?}"
        );
    }

    #[test]
    fn test_a_competing_genesis_replay_rejects_on_the_site_record() {
        let genesis = run(2, 3, &mut rand_010::rng()).expect("the ceremony runs");

        // the replay: the same signed material over the same traced
        // position, one decoy blob at a fresh name, and a different
        // content address the traced ids never bind
        let replay_ops = genesis.genesis_entry.ops().cloned().collect::<Vec<_>>();
        let mut proofs = genesis.genesis_entry.proofs.clone();
        proofs.insert(
            String::from("decoy"),
            Vec::from(&b"the competing genesis's free-form blob"[..]),
        );
        let decoy = entry::Builder::default()
            .with_vlad(&genesis.vlad)
            .with_seqno(SeqNo::FIRST)
            .with_ops(&replay_ops)
            .with_locks(&genesis.genesis_entry.locks)
            .with_unlock(genesis.genesis_entry.unlock())
            .try_build(|_| Ok(proofs.clone()))
            .expect("the decoy entry stages");
        assert_ne!(
            decoy.address(),
            genesis.genesis_entry.address(),
            "the decoy entry lives at its own content address"
        );

        // the site gate over the adopted record rejects before any
        // pairing: the publication evidence's leaves are already spent
        let error = gate(
            &decoy,
            &ProposalInputs {
                consumed: &genesis.log.consumed_one_time,
                genesis_link: &Multihash::default(),
            },
        )
        .expect_err("the competing genesis replay rejects");
        assert!(
            matches!(
                error,
                Error::Proposal(ProposalError::ReusedOneTimePosition { .. })
            ),
            "the reuse error: {error:?}"
        );

        // the site that appends the original a second time rejects cold:
        // the pending composition binds the log's foot the genesis
        // admission composed over no link, so the carried publication
        // evidence's freshness no longer matches the pending position and
        // the pops reject before the record check reaches them. A fresh
        // no-foot site walks the record route for the same attempt, whose
        // positions this test's preceding gate covers.
        let mut adopted_log = genesis.log.clone();
        let error = adopted_log
            .try_append(&genesis.genesis_entry)
            .expect_err("the re-publication rejects");
        assert!(
            matches!(
                error,
                Error::Proposal(ProposalError::UnverifiedEvidence {
                    ref name,
                    ref msg
                }) if name == "primary" && msg.contains("freshness"),
            ),
            "the re-publication error: {error:?}"
        );
    }

    #[test]
    fn test_the_recovery_tier_signs_combines_and_rejects_share_replays() {
        let genesis = run(2, 3, &mut rand_010::rng()).expect("the ceremony runs");

        // the standing keys the genesis installation published
        let recovery_public: Multikey =
            Multikey::try_from(op_bytes(&genesis.genesis_entry, RECOVERY_PATH).as_slice())
                .expect("the published recovery key decodes");

        // the producing context of the tier's own entry: the standing
        // root's traced squeeze over a recovery position of the log
        let staged_ops = genesis.genesis_entry.ops().cloned().collect::<Vec<_>>();
        let staged =
            stage_genesis_entry(&genesis.vlad, &staged_ops, &[]).expect("the test entry stages");
        let update = crate::proposal_position(&staged, &genesis.vlad, &genesis.log.foot)
            .expect("the test record composes");
        let standing_root = standing_root(&genesis.genesis_entry);
        let mut supplied = SuppliedValues::new();
        supplied.insert(
            b"/keys/recovery".to_vec(),
            op_bytes(&genesis.genesis_entry, RECOVERY_PATH),
        );
        supplied.insert(
            b"/keys/primary".to_vec(),
            op_bytes(&genesis.genesis_entry, PRIMARY_PATH),
        );
        supplied.insert(
            b"/entry/ops".to_vec(),
            field_bytes(&genesis.genesis_entry, "/entry/ops"),
        );
        supplied.insert(b"/locks/0".to_vec(), Vec::from(standing_root.clone()));
        let challenge =
            multi_proof::producing_challenge(&standing_root, &update, &supplied, &recovery_public)
                .expect("the tier's challenge derives");

        // two shares sign the challenge and the holder records the leaves
        let mut guard = SignStateGuard::new();
        let mut acc = MsBuilder::new(Codec::LamportMerkleBlake3256Sig)
            .with_message_bytes(&challenge)
            .try_build()
            .expect("the share accumulator builds");
        let mut materials: Vec<Vec<u8>> = Vec::new();
        for share in genesis.recovery_shares.iter().take(2) {
            let (share_ms, advanced) = ViewBuilder::new(share)
                .sign()
                .build()
                .expect("the share view builds")
                .sign_advance(&challenge, false, None)
                .expect("the share signs");
            // the share's state returns untouched: the share signs at the
            // leaf the split carried, and its own state never advances
            assert_eq!(Vec::from(advanced), Vec::from(share.clone()));
            let material = MsViewBuilder::new(&share_ms)
                .data()
                .build()
                .expect("the share payload views")
                .sig_bytes()
                .expect("the share carries signature bytes")
                .clone();
            let (identifier, leaf) = record_recovery_share(&mut guard, &material)
                .expect("the holder records the share leaf");
            assert_eq!(leaf, 1, "every share signs at the split's leaf");
            assert!(identifier >= 1, "the share carries a nonzero identifier");
            materials.push(material);
            let next = MsViewBuilder::new(&acc)
                .threshold()
                .build()
                .expect("the accumulator's threshold view builds")
                .add_share(&share_ms)
                .expect("the share joins the accumulator");
            acc = next;
        }

        // the threshold set combines into the full codec over the root
        let combined = MsViewBuilder::new(&acc)
            .threshold()
            .build()
            .expect("the accumulator's threshold view builds")
            .combine()
            .expect("the threshold set combines");
        ViewBuilder::new(&recovery_public)
            .verify()
            .build()
            .expect("the verify view builds")
            .verify(&combined, None)
            .expect("the recovered signature verifies under the root");
        // the recovered material strips to the detached form the pairing's
        // proof payload serves
        let sig_bytes = MsViewBuilder::new(&combined)
            .data()
            .build()
            .expect("the combined signature views")
            .sig_bytes()
            .expect("the combined signature carries its bytes")
            .clone();
        assert!(
            !combined.message.is_empty(),
            "the combined form carries its message"
        );
        let _detached = MsBuilder::new(Codec::LamportMerkleBlake3256Sig)
            .with_signature_bytes(&sig_bytes)
            .try_build()
            .expect("the detached form builds");

        // a replayed share material rejects on the holder's own record
        for material in &materials {
            let error = record_recovery_share(&mut guard, material)
                .expect_err("the replayed share rejects");
            assert!(
                matches!(
                    error,
                    Error::Genesis(GenesisError::ShareLeafReuse { identifier, leaf })
                        if identifier >= 1 && leaf == 1
                ),
                "the share replay error: {error:?}"
            );
        }
    }

    #[test]
    fn test_the_primary_leaf_one_reseals_the_standing_root_across_the_rotation() {
        let genesis = run(2, 3, &mut rand_010::rng()).expect("the ceremony runs");

        // the standing keys the genesis installation published
        let recovery_bytes = op_bytes(&genesis.genesis_entry, RECOVERY_PATH);
        let primary_bytes = op_bytes(&genesis.genesis_entry, PRIMARY_PATH);

        // the successor the rotation publishes: a fresh depth-1 pair whose
        // public form replaces the retiring primary's in the state
        let successor_secret = multi_key::Builder::new_from_random_bytes_with_depth(
            Codec::LamportMerkleBlake3256Priv,
            1,
            &mut rand_010::rng(),
        )
        .expect("the successor key mints")
        .try_build()
        .expect("the successor key builds");
        let successor_conv = ViewBuilder::new(&successor_secret)
            .conv()
            .build()
            .expect("the successor's conv view builds");
        let successor_bytes =
            Vec::from(successor_conv.to_public_key().expect("the successor's pub"));
        let ops = vec![Op::Update(
            PRIMARY_PATH
                .try_into()
                .expect("the key path parses as a key path"),
            Value::Data(successor_bytes.clone()),
        )];

        // the rotation record: seqno 1 over the genesis links, over the
        // staged composition the pending locks and unlock never ride
        let genesis_address = genesis.genesis_entry.address();
        let staged = entry::Builder::default()
            .with_vlad(&genesis.vlad)
            .with_seqno(SeqNo::new(1))
            .with_prev(&genesis_address)
            .with_lipmaa(&genesis_address)
            .with_ops(&ops)
            .with_locks(&[])
            .with_unlock(&Multiproof::null())
            .try_build(|_| Ok(BTreeMap::new()))
            .expect("the rotation entry stages");
        let update = crate::proposal_position(&staged, &genesis.vlad, &genesis_address)
            .expect("the rotation record composes");

        // the re-sealed standing root the rotation installs: the same
        // framed instruction list over the rotation entry's own position
        // block, so the installation check's program comparison passes
        let root = container::seal_lock(
            &container::standing_root_program(
                &container::StandingRootPosition {
                    seqno: 1,
                    prev_link: &Vec::from(&genesis_address),
                    lipmaa_link: &Vec::from(&genesis_address),
                    foot_link: &Vec::from(&genesis_address),
                },
                &recovery_bytes,
                &primary_bytes,
                &[],
                1,
            ),
            SUITE,
            &update.position(),
            None,
            None,
        )
        .expect("the standing root re-seals");

        // the parent standing root: the standing root the genesis entry
        // carries, whose pairing validates this rotation and whose traced
        // squeeze the unlock's leaf-1 signature binds
        let parent_root = standing_root(&genesis.genesis_entry);

        // the unlock mint over the parent: the carrier composes with the
        // pairing's own framing, and the staged view carries the carrier as
        // the unlock field the /entry/ self-link resolves over
        let old_primary = genesis.primary_key.clone();
        let old_primary_public = ViewBuilder::new(&old_primary)
            .conv()
            .build()
            .expect("the retiring key's conv view builds")
            .to_public_key()
            .expect("the retiring key's public form derives");
        assert_eq!(Vec::from(&old_primary_public), primary_bytes);
        let carrier = container::compose_unlock_carrier(&parent_root, &update, &old_primary_public)
            .expect("the unlock carrier composes");
        let staged_view = build_staged_view(&genesis.vlad, &ops, &root, &carrier)
            .expect("the rotation view stages");

        // the producing mirror: the pair view's own values — the pending
        // entry's ops, its own re-sealed root as /locks/0, and the two
        // installed keys — with the /entry/unlock id the mint inserts
        let mut supplied = SuppliedValues::new();
        supplied.insert(b"/keys/recovery".to_vec(), recovery_bytes.clone());
        supplied.insert(b"/keys/primary".to_vec(), primary_bytes.clone());
        supplied.insert(
            b"/entry/ops".to_vec(),
            field_bytes(&staged_view, "/entry/ops"),
        );
        supplied.insert(b"/locks/0".to_vec(), Vec::from(root.clone()));
        let created = step(
            "rotation unlock",
            container::build_unlock(&old_primary, &parent_root, &update, &supplied),
        )
        .expect("the rotation unlock mints");
        // the minted unlock recomposes the carrier the staged view rode
        assert_eq!(created.unlock, carrier);

        // the successor's own publication evidence
        let pop = create_key_publication_pop(
            &successor_secret,
            SUITE,
            PRIMARY_PATH.as_bytes(),
            &update.position(),
        )
        .expect("the successor's pop mints");
        let proofs = BTreeMap::from([
            (String::from("primary"), Vec::from(pop.proof.clone())),
            (String::from("entry/"), created.material.clone()),
        ]);
        let rotation = entry::Builder::default()
            .with_vlad(&genesis.vlad)
            .with_seqno(SeqNo::new(1))
            .with_prev(&genesis_address)
            .with_lipmaa(&genesis_address)
            .with_ops(&ops)
            .with_locks(std::slice::from_ref(&root))
            .with_unlock(&created.unlock.clone())
            .try_build(|_| Ok(proofs.clone()))
            .expect("the rotation entry builds");

        // the admission: the gate over the adopted record, then the full
        // replay. The replay's first pair runs the log's first lock, the
        // seed the VLAD signed; the second pair runs the parent standing
        // root over the rotation's own pair view, whose /locks/0 absorb
        // resolves the re-sealed root. The installation check passes the
        // standing program's instruction list.
        let mut log = genesis.log.clone();
        log.try_append(&rotation).expect("the rotation appends");
        assert_eq!(log.head, rotation.address());
        assert_eq!(log.entries.len(), 2);
        let results: Vec<_> = log.verify().collect();
        assert_eq!(results.len(), 2);
        for result in &results {
            result.as_ref().expect("every entry verifies");
        }

        // the rotation's own consumption recorded: the successor's
        // publication leaf, replayed on the re-publication attempt
        let error = log
            .try_append(&rotation)
            .expect_err("the re-publication rejects");
        assert!(
            matches!(
                error,
                Error::Proposal(ProposalError::ReusedOneTimePosition { .. })
            ),
            "the re-publication error: {error:?}"
        );
    }
}
