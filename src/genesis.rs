// SPDX-License-Identifier: Apache-2.0

//! The canonical genesis ceremony of the log
//!
//! The ceremony builds the whole genesis set as one construction over the
//! caller's entropy source: the standing keys, the ephemeral two-leaf
//! identity key, the genesis lock the VLAD carries, the genesis entry with
//! its proofs, and the one-entry log the set publishes. Every step runs in
//! memory, and every failed step aborts the construction: an aborted
//! ceremony publishes nothing, and the minted secrets drop out of scope
//! with the call.
//!
//! The steps, in the order the provenance-log specification fixes:
//!
//! 1. Make the standing keys: the primary key pair, and the recovery
//!    tier's depth-1 merkle-Lamport key that the split turns into its
//!    `t`-of-`n` share set, both of the suite [`crate::genesis::SUITE`]
//!    names.
//! 2. Make the ephemeral depth-1 merkle-Lamport key. It has two leaves,
//!    leaf 0 and leaf 1, and it signs exactly two signatures.
//! 3. Make the genesis lock: the verifier-only canonical genesis
//!    verifier over the ephemeral public key. Its purpose is event
//!    authorization, and its transcript checks the genesis entry proof
//!    over one challenge.
//! 4. Sign the canonical bytes of the genesis lock with leaf 0 of the
//!    ephemeral key, as a combined commit. This is the VLAD, and the
//!    message of the VLAD is the genesis lock.
//! 5. Stage the genesis entry body: the VLAD, the sequence number zero
//!    and the null links, the binding at the root that carries the
//!    standing entry-authorization lock, and the two ops that publish
//!    the public keys at `/keys/primary` and `/keys/recovery`.
//! 6. Build the entry through the build order. The possession proof of
//!    each published key runs first and consumes leaf 0 of its key, and
//!    the prover twin of the genesis lock signs the genesis challenge
//!    with leaf 1 of the ephemeral key, whose proof rides at `entry`.
//! 7. Drop the ephemeral secret after the second signature. The advanced
//!    state drops with the ceremony scope, and nothing of the pair is
//!    ever persisted.
//! 8. Validate the entry through the log replay, which runs the
//!    verifier-only genesis lock as the entry authorization.
//! 9. Publish the VLAD, the genesis entry with its proofs, the advanced
//!    primary state, and the recovery share set as one unit.

use crate::Log;
use crate::entry::{BuildInputs, Builder as EntryBuilder};
use crate::error::{Error, GenesisError};
use crate::key::Key;
use crate::lock::LockBinding;
use crate::op::Op;
use crate::pairs::{Kvp, OneTimePairs};
use crate::proof::{Multiproof, Purpose};
use crate::provider::guard::LeafViolation;
use crate::provider::{PlogProvider, PlogProviders, ProviderFactory, SignStateGuard};
use crate::transcripts::{genesis_lock, genesis_prover_lock};
use crate::types::SeqNo;
use crate::value::Value;
use multi_cid::Cid;
use multi_key::{Multikey, ViewBuilder as KeyViewBuilder};
use multi_sig::{Builder as MultisigBuilder, Multisig, ViewBuilder as MultisigViewBuilder};
use multi_trait::Null as _;
use multi_util::CodecInfo;
use multi_vlad::{Minted, Vlad};
use rand_core::CryptoRng;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// The suite the ceremony mints its keys over
///
/// The standing key pairs, the ephemeral identity pair, and the recovery
/// share set are all merkle-Lamport keys of one suite at tree depth one:
/// every ceremony signature consumes a one-time leaf of its own key. The
/// suite is the BLAKE3-512 row of the registry, whose 64-octet digest the
/// one-time leaves sign over; the `fips` build mints the SHA-2-512 suite
/// instead, whose digest width is the same 64 octets.
#[cfg(not(feature = "fips"))]
pub const SUITE: &str = "lamport-merkle-blake3-512-v1";

/// The suite the `fips` ceremony mints its keys over: the SHA-2-512 row
/// of the registry, whose 64-octet digest the one-time leaves sign over.
#[cfg(feature = "fips")]
pub const SUITE: &str = "lamport-merkle-sha2-512-v1";

/// the published key path of the log's active single-signer key
const PRIMARY_PATH: &str = "/keys/primary";
/// the published key path of the log's threshold recovery key
const RECOVERY_PATH: &str = "/keys/recovery";

/// the codec family the ceremony mints its keys and signatures over:
/// the BLAKE3-512 rows of the multi-codec table in the standard build
///
/// The four forms pair through the registry: the pair codec mints the
/// standing keys, the private-key share codec rides the recovery split,
/// and the signature codecs carry the possession proofs, the combined
/// signature shares, and the combined recovery signature the entry
/// proof carries.
#[cfg(not(feature = "fips"))]
const GENESIS_KEY_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleBlake3512Priv;
/// the public form of [`GENESIS_KEY_CODEC`], the codec the ephemeral
/// slot gate of the genesis model accepts
#[cfg(not(feature = "fips"))]
const GENESIS_PUBLIC_KEY_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleBlake3512Pub;
#[cfg(not(feature = "fips"))]
const GENESIS_SHARE_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleBlake3512PrivShare;
#[cfg(not(feature = "fips"))]
const GENESIS_SIGNATURE_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleBlake3512Sig;
#[cfg(not(feature = "fips"))]
const GENESIS_SHARE_SIGNATURE_CODEC: multi_codec::Codec =
    multi_codec::Codec::LamportMerkleBlake3512SigShare;

/// the codec family the `fips` ceremony mints its keys and signatures
/// over: the SHA-2-512 rows of the multi-codec table
///
/// The pair codec mints the standing keys, the private-key share codec
/// rides the recovery split, and the signature codecs carry the
/// possession proofs, the combined signature shares, and the combined
/// recovery signature the entry proof carries.
#[cfg(feature = "fips")]
const GENESIS_KEY_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleSha2512Priv;
/// the public form of [`GENESIS_KEY_CODEC`], the codec the ephemeral
/// slot gate of the genesis model accepts
#[cfg(feature = "fips")]
const GENESIS_PUBLIC_KEY_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleSha2512Pub;
#[cfg(feature = "fips")]
const GENESIS_SHARE_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleSha2512PrivShare;
#[cfg(feature = "fips")]
const GENESIS_SIGNATURE_CODEC: multi_codec::Codec = multi_codec::Codec::LamportMerkleSha2512Sig;
#[cfg(feature = "fips")]
const GENESIS_SHARE_SIGNATURE_CODEC: multi_codec::Codec =
    multi_codec::Codec::LamportMerkleSha2512SigShare;

/// the merkle-Lamport digest size in bytes the ceremony suite names
///
/// Both suites the two builds mint carry the same digest width: the
/// 64 octets the BLAKE3-512 and the SHA-2-512 digest functions produce,
/// so the one-time leaves sign over the same wire widths in the two
/// builds.
const LAMPORT_DIGEST_BYTES: usize = 64;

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
/// The construction the ceremony returns is complete: the log carries the
/// genesis entry as its only entry, the returned keys are the leaf-1
/// states the callers persist before any later signature of the same key,
/// and the shares are the recovery tier's real material in the holders'
/// possession.
#[derive(Clone, Debug)]
pub struct Genesis {
    /// the assembled log: the VLAD and the genesis entry, which verify
    /// through the verifier-only genesis lock the VLAD carries
    pub log: Log,
    /// the VLAD the genesis ceremony minted, the log's own identifier
    pub vlad: Vlad,
    /// the genesis entry: seqno zero, null links, the root binding whose
    /// lock is the standing entry-authorization lock, and the two
    /// standing keys with their possession proofs
    pub genesis_entry: crate::Entry,
    /// the advanced primary secret the ceremony left after its own
    /// possession proof, whose leaf 1 serves the log's next primary
    /// signature
    pub primary_key: Multikey,
    /// the recovery tier's `t`-of-`n` leaf-1 share set, each a secret-key
    /// share whose next signature is the leaf the split carried
    pub recovery_shares: Vec<Multikey>,
}

/// run the canonical genesis ceremony
///
/// The construction mints the standing keys and the ephemeral pair over
/// the caller's entropy source, holds the ephemeral to its two-leaf
/// preflight, signs the verifier-only genesis lock with leaf 0 of the
/// ephemeral key as the VLAD, builds the genesis entry through the build
/// order — which proves possession of both standing keys with leaf 0 and
/// signs the genesis challenge with leaf 1 of the ephemeral key — over
/// the standing entry-authorization lock at the binding root and the
/// standing key-publication lock at `/keys`, splits the recovery tier
/// into its `t`-of-`n` shares over the caller's entropy source, drops
/// every ephemeral secret, and validates the assembled set through the
/// log replay before anything returns. The returned set is the one unit
/// a site adopts.
///
/// # Arguments
///
/// * `threshold` - the recovery tier's threshold `t`, the minimum share
///   count that a recovery entry verifies, whose floor is two shares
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
    run_with(threshold, share_count, rng, PlogProviders)
}

/// run the canonical genesis ceremony over a caller's provider factory
///
/// The ceremony builds the whole genesis set exactly as [`run`] does,
/// and threads the factory into the one place a run of the log reads it:
/// the validation replay of the assembled log runs over
/// [`crate::log::Log::verify_with`], so every run's provider comes from
/// [`ProviderFactory::for_run`] over the run's purpose and the threaded
/// ledger.
///
/// The factory carries the replay alone: the ceremony's build provider
/// stays the canonical [`PlogProvider`], because the build must hold the
/// minted secret keys of the ceremony and the persister of their
/// successors, which `for_run(purpose, seed)` carries not. A factory
/// whose provider serves the genesis lock's checks the same way the
/// default provider does validates the assembled set; a factory whose
/// provider answers them otherwise rejects it, and an aborted ceremony
/// publishes nothing.
///
/// # Arguments
///
/// * `threshold` - the recovery tier's threshold `t`, the minimum share
///   count that a recovery entry verifies, whose floor is two shares
/// * `share_count` - the recovery tier's share count `n`, at least the
///   threshold
/// * `rng` - the entropy source the key minting draws from
/// * `factory` - the provider factory the validation replay runs
///
/// # Errors
///
/// Reports the same rejections [`run`] reports, with the provider calls
/// the replay makes answered by the factory's provider.
pub fn run_with<F, R>(
    threshold: usize,
    share_count: usize,
    rng: &mut R,
    factory: F,
) -> Result<Genesis, Error>
where
    F: ProviderFactory,
    R: CryptoRng,
{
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

    // the standing keys: the two-leaf stateful pairs whose possession
    // proofs consume leaf 0 and whose leaf 1 serves the later signatures
    let primary = step("key minting", mint_stateful_key(rng))?;
    let recovery = step("key minting", mint_stateful_key(rng))?;
    // the ephemeral pair of the genesis binding: it signs exactly twice,
    // and its preflight holds the tree to the two-leaf shape before the
    // commit spends its first leaf
    let ephemeral = step("key minting", mint_stateful_key(rng))?;
    preflight_ephemeral_key(&ephemeral)?;
    let primary_public = step("key minting", public_key_bytes(&primary))?;
    let recovery_public = step("key minting", public_key_bytes(&recovery))?;
    let ephemeral_public = step("key minting", public_key(&ephemeral))?;

    // the genesis lock: the canonical verifier-only genesis lock over
    // the ephemeral public key, whose message the VLAD commit carries,
    // and the build twin whose prover transcript the ceremony runs
    let genesis_lock = step(
        "genesis container",
        genesis_lock(&primary_handle_bytes(&ephemeral_public)),
    )?;
    step(
        "genesis container",
        check_authorization_container(&genesis_lock),
    )?;

    // the VLAD: leaf 0 signs the canonical lock bytes combined, so
    // the combined commit embeds the genesis lock it carries, and the
    // VLAD carries the lock and the address digest of the commit. The
    // commit rides the genesis entry at the vlad proof name. The
    // advanced ephemeral state returns for leaf 1, and after that last
    // signature the state drops with the ceremony scope and nothing of
    // the pair is ever persisted.
    let (Minted { vlad, commit }, leaf_one) = step(
        "identity commit",
        crate::wire::vlad_builder()
            .with_signing_key(&ephemeral)
            .with_message(&crate::wire::vlad_message_bytes(&genesis_lock))
            .try_build_advance(),
    )?;
    let vlad_address = step("identity commit", crate::entry::vlad_address(&vlad))?;

    // the entry ops the ceremony fixes: the two ops that publish the
    // public keys of the standing keys
    let ops = vec![
        Op::Update(
            ceremony_key(PRIMARY_PATH)?,
            Value::Data(primary_public.clone()),
        ),
        Op::Update(
            ceremony_key(RECOVERY_PATH)?,
            Value::Data(recovery_public.clone()),
        ),
    ];

    // the binding set after the entry: the standing lock carries the
    // entry authorization at the root, and the standing key-publication
    // lock at /keys runs the possession proof of every published key
    let bindings = step(
        "genesis staging",
        LockBinding::canonical(vec![
            LockBinding::new(
                Key::default(),
                (*crate::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
            )?,
            LockBinding::new(
                Key::try_from("/keys/")?,
                crate::transcripts::KEY_PUBLICATION_LOCK.clone(),
            )?,
        ]),
    )?;

    // the proposed state the build prover and the entry itself play
    // over: the committed state is empty, and the ops of the entry
    // publish every name it writes
    let staging = crate::entry::Entry::staged(
        crate::types::Version::CURRENT,
        vlad_address,
        Cid::null(),
        Cid::null(),
        SeqNo::FIRST,
        ops.clone(),
        bindings.clone(),
    );
    let mut proposed = Kvp::new();
    step("genesis staging", proposed.apply_entry_ops(&staging))?;

    // the producing provider of the ceremony: it holds the two standing
    // secrets and the advanced ephemeral secret, so the build proves
    // possession of each standing key with leaf 0 and the genesis proof
    // signs with leaf 1 of the ephemeral key. The persister files every
    // advanced state by its derived public handle, and the ceremony takes
    // only the standing successors out of it: the ephemeral successor
    // drops with the map, and no ephemeral material ever persists.
    let successors: Arc<Mutex<BTreeMap<Vec<u8>, Multikey>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let persister = Arc::clone(&successors);
    let provider = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![primary.clone(), recovery.clone(), leaf_one.clone()],
    )
    .persist_with(move |advanced: &Multikey| {
        if let Ok(public) = public_key(advanced)
            && let Ok(mut map) = persister.lock()
        {
            map.insert(primary_handle_bytes(&public), advanced.clone());
        }
    });

    // the entry, through the build order: the publication runs of the
    // two published keys, and the genesis prover transcript over the
    // entry that carries them last
    let input = BuildInputs {
        bindings,
        governing: Vec::new(),
        op_signers: vec![Some(primary_public.clone()), Some(recovery_public.clone())],
        change_signers: BTreeMap::new(),
        authorization_lock: genesis_prover_lock(&primary_handle_bytes(&ephemeral_public)),
        authorization_signer: primary_handle_bytes(&ephemeral_public),
        entry_proof: None,
        genesis: true,
    };
    let genesis_entry = EntryBuilder::new()
        .with_vlad(&vlad)
        .with_vlad_commit(&commit)
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&ops)
        .try_build(&Kvp::new(), &proposed, &provider, &input)
        .map_err(|error| GenesisError::CeremonyFailed {
            step: "genesis assembly",
            msg: error.to_string(),
        })?;

    // the ceremony window closes: the advanced ephemeral state drops, and
    // the provider with its in-memory states drops with the scope
    drop(provider);
    drop(leaf_one);
    drop(ephemeral);

    // the leaf-1 states the possession proofs left: the primary's state
    // serves the next primary signature, and the recovery's state splits
    // into its shares
    let mut states = match successors.lock() {
        Ok(map) => map,
        Err(_) => {
            return Err(GenesisError::CeremonyFailed {
                step: "key possession",
                msg: "the possession successors of the ceremony do not resolve".to_string(),
            }
            .into());
        }
    };
    let primary_advanced = step(
        "key possession",
        states
            .remove(&primary_public)
            .ok_or_else(|| GenesisError::CeremonyFailed {
                step: "key possession",
                msg: "the possession proof of the primary key left no advanced state".to_string(),
            }),
    )?;
    let recovery_advanced = step(
        "key possession",
        states
            .remove(&recovery_public)
            .ok_or_else(|| GenesisError::CeremonyFailed {
                step: "key possession",
                msg: "the possession proof of the recovery key left no advanced state".to_string(),
            }),
    )?;
    drop(states);
    let shares = step(
        "recovery split",
        split_recovery_shares(&recovery_advanced, threshold, share_count, rng),
    )?;

    // the assembled log, and the validation the construction publishes
    // through: the replay runs the genesis lock the VLAD carries over the
    // genesis entry, from an empty replay state and an empty ledger
    let mut log = step(
        "genesis assembly",
        crate::log::Builder::new()
            .with_vlad(&vlad)
            .append_entry(&genesis_entry)
            .try_build(),
    )?;
    // the site's opening ledger: the walk records the one-time leaves the
    // published proofs spent, so the log the ceremony returns seeds the
    // next entry's runs from a record that already marks them, and a
    // replayed leaf rejects at the first append
    let mut consumed = OneTimePairs::new();
    for item in log.verify_with(factory) {
        let report = step("genesis validation", item)?;
        consumed.merge(&report.consumed);
    }
    log.consumed_one_time = consumed.export();

    Ok(Genesis {
        log,
        vlad,
        genesis_entry,
        primary_key: primary_advanced,
        recovery_shares: shares,
    })
}

/// record the one-time leaf one recovery share consumed
///
/// The recovery tier's consumption bookkeeping for a share holder: the
/// share's signature carries its tree leaf, and the holder's ledger
/// records the leaf against the published recovery key. A signature whose
/// leaf the ledger already holds is a share replay, and the holder
/// rejects it before the threshold entry that carries it runs.
///
/// # Arguments
///
/// * `guard` - the holder's own one-time ledger, whose consumption the
///   holder persists across the recovery signatures it backs
/// * `recovery_public` - the canonical bytes of the published recovery
///   key the shares speak for
/// * `share_material` - the canonical share-signature bytes of one
///   signing share, whose wire form the call reads
///
/// # Errors
///
/// Reports [`GenesisError::ShareLeafReuse`] for a leaf position the
/// ledger already holds, [`GenesisError::CeremonyFailed`] for share
/// material whose wire form does not parse, and for the remaining ledger
/// rejections.
pub fn record_recovery_share(
    guard: &mut SignStateGuard,
    recovery_public: &[u8],
    share_material: &[u8],
) -> Result<(), Error> {
    let (identifier, leaf) = parse_share_material(share_material)?;
    if let Err(error) = guard.record_leaf(recovery_public, leaf) {
        return match error {
            LeafViolation::Reuse(..) => {
                Err(GenesisError::ShareLeafReuse { identifier, leaf }.into())
            }
            other => Err(GenesisError::CeremonyFailed {
                step: "share consumption",
                msg: other.to_string(),
            }
            .into()),
        };
    }
    Ok(())
}

/// sign one recovery share over the entry-authorization challenge
///
/// A holder signs its share's next one-time leaf over the challenge the
/// entry-authorization run squeezed: the one threshold signature the
/// share spends on the entry. The signature consumes the share's next
/// leaf one-way, so the returned advanced state is the only copy the
/// holder may persist, and the holder's ledger, which
/// [`record_recovery_share`] keys by the published recovery key and the
/// leaf, rejects a replayed leaf the signature of a stale share would
/// carry.
///
/// # Arguments
///
/// * `share` - the holder's share material of the ceremony suite, whose
///   private-key share codec the recovery split minted
/// * `entry_message` - the challenge the authorization transcript
///   squeezed, which the signature signs over
///
/// # Errors
///
/// Reports [`GenesisError::CeremonyFailed`] for share material of a
/// codec outside the ceremony suite, and the multi-key sign rejections
/// for a spent share, wrapped as [`GenesisError::CeremonyFailed`].
pub fn recovery_share_sign(
    share: &Multikey,
    entry_message: &[u8],
) -> Result<(Multisig, Zeroizing<Vec<u8>>), Error> {
    if share.codec() != GENESIS_SHARE_CODEC {
        return Err(GenesisError::CeremonyFailed {
            step: "recovery share sign",
            msg: "the share material carries a codec outside the ceremony suite".to_string(),
        }
        .into());
    }
    let view = KeyViewBuilder::new(share).sign().build().map_err(|error| {
        GenesisError::CeremonyFailed {
            step: "recovery share sign",
            msg: error.to_string(),
        }
    })?;
    let (signed, advanced) = view
        .sign_advance(entry_message, true, None)
        .map_err(|error| GenesisError::CeremonyFailed {
            step: "recovery share sign",
            msg: error.to_string(),
        })?;
    Ok((signed, Zeroizing::new(Vec::from(&advanced))))
}

/// combine the recovery shares of one entry into the recovery signature
///
/// The guardians' signature shares ride one accumulator of the ceremony
/// suite's signature codec, whose threshold data carries the accumulated
/// share blobs, and the multi-sig combine joins them into the full
/// merkle-Lamport signature over the leaf the shares signed: the leaf-1
/// signature the recovery check of the entry-authorization lock
/// verifies. The entry build stages the wire form of the combined
/// signature as the `/proofs/entry` proof.
///
/// # Arguments
///
/// * `shares` - the signature shares [`recovery_share_sign`] produced,
///   at least `threshold` of them, all signed over one challenge
/// * `threshold` - the recovery tier's threshold the signature needs
///
/// # Errors
///
/// Reports [`GenesisError::ShareCountBelowThreshold`] for a set shorter
/// than the threshold, and [`GenesisError::CeremonyFailed`] for shares
/// of a foreign codec, for shares that disagree on the entry message, or
/// for share material whose scheme form does not combine.
pub fn combine_recovery_shares(shares: &[Multisig], threshold: usize) -> Result<Multisig, Error> {
    if shares.len() < threshold {
        return Err(GenesisError::ShareCountBelowThreshold {
            threshold,
            count: shares.len(),
        }
        .into());
    }
    // one accumulator over the one entry message the shares all sign
    let entry_message = shares
        .first()
        .ok_or_else(|| GenesisError::CeremonyFailed {
            step: "recovery combine",
            msg: "the combine carries no share".to_string(),
        })?
        .message
        .clone();
    for share in shares {
        if share.codec() != GENESIS_SHARE_SIGNATURE_CODEC {
            return Err(GenesisError::CeremonyFailed {
                step: "recovery combine",
                msg: "a signature share carries a codec outside the ceremony suite".to_string(),
            }
            .into());
        }
        if share.message != entry_message {
            return Err(GenesisError::CeremonyFailed {
                step: "recovery combine",
                msg: "the signature shares sign over more than one entry message".to_string(),
            }
            .into());
        }
    }
    if entry_message.is_empty() {
        return Err(GenesisError::CeremonyFailed {
            step: "recovery combine",
            msg: "the signature shares carry no entry message".to_string(),
        }
        .into());
    }
    let mut combined = step(
        "recovery combine",
        MultisigBuilder::new(GENESIS_SIGNATURE_CODEC)
            .with_message_bytes(&entry_message)
            .try_build(),
    )?;
    for share in shares {
        combined = step(
            "recovery combine",
            MultisigViewBuilder::new(&combined)
                .threshold()
                .build()
                .and_then(|view| view.add_share(share)),
        )?;
    }
    step(
        "recovery combine",
        MultisigViewBuilder::new(&combined)
            .threshold()
            .build()
            .and_then(|view| view.combine()),
    )
}

/// mint one depth-1 stateful key of the ceremony suite
fn mint_stateful_key<R: CryptoRng>(rng: &mut R) -> Result<Multikey, multi_key::Error> {
    multi_key::Builder::new_from_random_bytes_with_depth(GENESIS_KEY_CODEC, 1, rng)?.try_build()
}

/// the public form of one secret the ceremony minted
fn public_key(secret: &Multikey) -> Result<Multikey, multi_key::Error> {
    KeyViewBuilder::new(secret).conv().build()?.to_public_key()
}

/// the preflight of the ephemeral identity key of the ceremony
///
/// The identity key signs exactly two signatures: the combined commit of
/// the VLAD, and the genesis proof of the entry. The preflight holds the
/// key to that shape before the commit spends a leaf: the key must be a
/// depth-one merkle-Lamport tree over the suite whose two leaves no
/// signature consumed yet.
///
/// # Errors
///
/// Reports [`GenesisError::CeremonyFailed`] with the `identity
/// preflight` step for a key whose tree carries another depth, whose
/// leaves a signature already consumed, or whose state the merkle view
/// of the build does not read.
pub(crate) fn preflight_ephemeral_key(key: &Multikey) -> Result<(), GenesisError> {
    const NAME: &str = "identity preflight";
    let view = KeyViewBuilder::new(key)
        .merkle_state()
        .build()
        .map_err(|why| GenesisError::CeremonyFailed {
            step: NAME,
            msg: why.to_string(),
        })?;
    let depth = view.depth().map_err(|why| GenesisError::CeremonyFailed {
        step: NAME,
        msg: why.to_string(),
    })?;
    if depth != 1 {
        return Err(GenesisError::CeremonyFailed {
            step: NAME,
            msg: format!("the ephemeral tree carries the depth {depth}, not one"),
        });
    }
    let next = view
        .next_index()
        .map_err(|why| GenesisError::CeremonyFailed {
            step: NAME,
            msg: why.to_string(),
        })?;
    if next != 0 {
        return Err(GenesisError::CeremonyFailed {
            step: NAME,
            msg: format!("the ephemeral tree already spent its leaves to index {next}"),
        });
    }
    Ok(())
}

/// the slot-key gate of the genesis model
///
/// A published genesis log carries its ephemeral identity key as public
/// value 1 of the genesis lock, and the verification pass holds the
/// decoded slot to the merkle-Lamport suite the ceremony mints: the
/// BLAKE3-512 row of the registry in the standard build, and the
/// SHA2-512 row in the `fips` build. The gate accepts a public key of
/// the suite row at tree depth one alone, like the `pqc` VLAD gate of
/// multi-vlad, and runs in every build.
///
/// # Errors
///
/// Reports [`crate::error::ProposalError::GenesisEphemeralKeyUnsupported`]
/// for a key of another codec or another tree depth.
pub(crate) fn genesis_ephemeral_key_gate(key: &Multikey) -> Result<(), Error> {
    if key.codec() != GENESIS_PUBLIC_KEY_CODEC {
        return Err(crate::error::ProposalError::GenesisEphemeralKeyUnsupported.into());
    }
    let depth = KeyViewBuilder::new(key)
        .merkle_state()
        .build()
        .map_err(|_| crate::error::ProposalError::GenesisEphemeralKeyUnsupported)?
        .depth()
        .map_err(|_| crate::error::ProposalError::GenesisEphemeralKeyUnsupported)?;
    if depth != 1 {
        return Err(crate::error::ProposalError::GenesisEphemeralKeyUnsupported.into());
    }
    Ok(())
}

/// the canonical public-key bytes the ops pin and the provers sign under
///
/// The ops publish these bytes as one data value: the `Multikey` bytes
/// of the derived public key.
fn public_key_bytes(secret: &Multikey) -> Result<Vec<u8>, multi_key::Error> {
    Ok(Vec::from(&public_key(secret)?))
}

/// the handle bytes of one derived public key
///
/// The handle bytes are the `Multikey` bytes, so the provider map and
/// the published keys of the ops name every key the same way.
fn primary_handle_bytes(public: &Multikey) -> Vec<u8> {
    Vec::from(public)
}

/// the key of one ceremony path constant
fn ceremony_key(name: &'static str) -> Result<Key, Error> {
    Key::try_from(name).map_err(|error| {
        GenesisError::CeremonyFailed {
            step: "genesis staging",
            msg: error.to_string(),
        }
        .into()
    })
}

/// the public-value index of the ephemeral slot of the genesis lock
///
/// The verifier-only genesis lock carries the ephemeral identity key as
/// the first value beside public value 0, the hash-codec sigil of the
/// table: the slot the VLAD signature of a published genesis log
/// verifies under, which the verification pass read and the gate holds.
pub(crate) const EPHEMERAL_SLOT: usize = 1;

/// the form rules the genesis container must carry
///
/// The genesis lock plays the entry-authorization role of a genesis
/// entry, and the rule of two signer paths exempts it: the genesis
/// ceremony fixes its form, one signer path, and the VLAD carries the
/// lock. The check holds the lock to the event-authorization purpose the
/// ceremony mints.
///
/// # Errors
///
/// Reports the ceremony rejection for a lock of a foreign purpose.
fn check_authorization_container(lock: &Multiproof) -> Result<(), Error> {
    if lock.purpose() != &Purpose::EventAuthorization {
        return Err(GenesisError::CeremonyFailed {
            step: "genesis container",
            msg: "the genesis lock carries a purpose other than event-authorization".to_string(),
        }
        .into());
    }
    Ok(())
}

/// split the recovery tier into its `t`-of-`n` signature shares
///
/// The split runs over the leaf-1 state the possession proof left, so
/// every share's next signature is the leaf the split carried. The
/// shares are real material in the holders' possession, and the crate
/// holds no split copy of the full state beyond the call. The share mint
/// draws from the caller's entropy source, so a share set the caller
/// regenerates over the same seeded generator carries the same bytes.
fn split_recovery_shares<R: CryptoRng>(
    advanced: &Multikey,
    threshold: usize,
    share_count: usize,
    rng: &mut R,
) -> Result<Vec<Multikey>, multi_key::Error> {
    KeyViewBuilder::new(advanced)
        .threshold()
        .build()?
        .split_with_rng(threshold, share_count, rng)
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
    use super::{
        GENESIS_KEY_CODEC, GENESIS_SHARE_CODEC, GENESIS_SHARE_SIGNATURE_CODEC,
        GENESIS_SIGNATURE_CODEC, Genesis, LAMPORT_DIGEST_BITS, LAMPORT_DIGEST_BYTES, PRIMARY_PATH,
        RECOVERY_PATH, SHARE_TAIL_BYTES, combine_recovery_shares, mint_stateful_key,
        preflight_ephemeral_key, public_key_bytes, record_recovery_share, recovery_share_sign, run,
    };
    use crate::entry::Entry;
    use crate::error::{Error, GenesisError};
    use crate::key::Key;
    use crate::lock::ProofName;
    use crate::op::Op;
    use crate::proof::Purpose;
    use crate::provider::{PassDetailled as _, PlogProvider, SignStateGuard};
    use crate::types::{CheckCount, SeqNo, Version};
    use crate::value::Value;
    use multi_cid::Cid;
    use multi_key::ViewBuilder as KeyViewBuilder;
    use multi_proof::provider::CryptoProvider as _;
    use multi_sig::Multisig;
    use multi_trait::Null as _;
    use multi_util::CodecInfo;
    use multi_vlad::Vlad;

    /// one ceremony run, fresh material per call
    fn ceremony() -> Result<Genesis, Error> {
        run(2, 3, &mut rand_010::rng())
    }

    /// one three-of-five ceremony run, fresh material per call
    fn ceremony_of(threshold: usize, count: usize) -> Result<Genesis, Error> {
        run(threshold, count, &mut rand_010::rng())
    }

    /// the wire length of one share-signature blob of the given depth
    fn share_wire_len(depth: usize) -> usize {
        2 + 2 * LAMPORT_DIGEST_BITS * LAMPORT_DIGEST_BYTES
            + depth * LAMPORT_DIGEST_BYTES
            + SHARE_TAIL_BYTES
    }

    /// the raw share-signature blob of one signed share
    ///
    /// The `Multisig` container wraps the scheme blob in the `SigData`
    /// attribute, and the holder's ledger reads the blob wire alone.
    fn share_material_of(signed: &Multisig) -> Vec<u8> {
        multi_sig::ViewBuilder::new(signed)
            .data()
            .build()
            .expect("the share view dispatches")
            .sig_bytes()
            .expect("the share material reads")
    }

    /// the published bytes of one key op of the genesis entry
    fn published_bytes(entry: &Entry, path: &str) -> Vec<u8> {
        let wanted: Key = path
            .try_into()
            .unwrap_or_else(|_| panic!("the test path {path} parses as a key path"));
        for op in entry.ops() {
            if let Op::Update(key, value) = op
                && key == &wanted
            {
                return match value {
                    Value::Data(bytes) => bytes.clone(),
                    other => panic!("the op of {path} carries {other:?}, not key bytes"),
                };
            }
        }
        panic!("the entry carries no update op for {path}");
    }

    /// the ceremony publishes a self-verifying one-entry log
    #[test]
    fn test_the_ceremony_publishes_a_self_verifying_genesis_log() {
        let genesis = ceremony().expect("the ceremony runs");

        // the log carries the genesis entry alone, over the null genesis
        // links, and publishes the two standing keys
        assert_eq!(genesis.log.entries.len(), 1);
        assert_eq!(genesis.log.head, *genesis.genesis_entry.address());
        assert_eq!(genesis.log.foot, *genesis.genesis_entry.address());
        assert_eq!(genesis.genesis_entry.seqno(), SeqNo::FIRST);
        assert!(genesis.genesis_entry.is_genesis());
        assert_eq!(genesis.genesis_entry.version(), Version::CURRENT);
        let recovery_public = published_bytes(&genesis.genesis_entry, RECOVERY_PATH);
        crate::serde::decode_multikey(recovery_public.as_slice())
            .expect("the published recovery key is a multikey");
        let primary_public = published_bytes(&genesis.genesis_entry, PRIMARY_PATH);
        crate::serde::decode_multikey(primary_public.as_slice())
            .expect("the published primary key is a multikey");

        // the binding set is the genesis lock at the root and the
        // standing key-publication lock at /keys, and the proofs ride at
        // the reserved names: the entry proof at `entry`, and the
        // publication runs of the two published keys at their run names
        assert_eq!(genesis.genesis_entry.locks().len(), 2);
        assert!(
            genesis.genesis_entry.proof(&ProofName::entry()).is_some(),
            "the genesis proof rides at entry"
        );
        assert!(
            genesis
                .genesis_entry
                .proof(&ProofName::op_lock(0, 1))
                .is_some(),
            "the primary publication proof rides at op/0/lock/1"
        );
        assert!(
            genesis
                .genesis_entry
                .proof(&ProofName::op_lock(1, 1))
                .is_some(),
            "the recovery publication proof rides at op/1/lock/1"
        );
        // the two publication proofs, the entry proof, and the identity
        // commit of the VLAD
        assert_eq!(genesis.genesis_entry.proofs().count(), 4);
        assert!(
            genesis.genesis_entry.proof(&ProofName::vlad()).is_some(),
            "the identity commit rides at the vlad name"
        );

        // the one-entry log verifies through the replay
        let items: Vec<_> = genesis.log.verify().collect();
        assert_eq!(items.len(), 1, "the one-entry log reports one item");
        let item = items.into_iter().next().expect("the one item");
        let item = item.expect("the genesis entry verifies");
        assert_eq!(
            item.count,
            CheckCount::new(0),
            "a genesis entry passes with Success(0)"
        );
        assert_eq!(item.entry.address(), genesis.genesis_entry.address());
        let primary_key: Key = "/keys/primary".try_into().expect("the path parses");
        let recovery_key: Key = "/keys/recovery".try_into().expect("the path parses");
        assert_eq!(
            item.state.get_value(&primary_key),
            Some(&Value::Data(primary_public))
        );
        assert_eq!(
            item.state.get_value(&recovery_key),
            Some(&Value::Data(recovery_public))
        );
    }

    /// the ceremony rejects a threshold below two and a short set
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

    /// the split carries the requested share set, and the primary state
    /// the ceremony returns derives the published primary key
    #[test]
    fn test_the_ceremony_returns_the_leaf_one_states() {
        let genesis = ceremony().expect("the ceremony runs");
        assert_eq!(genesis.recovery_shares.len(), 3);
        // the primary state is a fresh merkle-Lamport key: its derived
        // public key equals the published primary key
        let public = public_key_bytes(&genesis.primary_key).expect("the public derives");
        assert_eq!(
            public,
            published_bytes(&genesis.genesis_entry, PRIMARY_PATH)
        );
    }

    /// a genesis entry whose detached proof is the VLAD commit rejects
    ///
    /// The detached genesis authorization may never reuse the VLAD's
    /// leaf: the tampered entry carries the VLAD bytes as its entry
    /// proof, and the genesis run rejects the leaf pair.
    #[test]
    fn test_a_tampered_genesis_detached_proof_rejects() {
        let genesis = ceremony().expect("the ceremony runs");

        // the tampered entry: the identity commit bytes as the entry
        // proof, resealed over the same body so the address matches the
        // wire
        let vlad_bytes = genesis
            .genesis_entry
            .proof(&ProofName::vlad())
            .expect("the genesis entry carries the identity commit")
            .to_vec();
        let mut tampered = Entry::staged(
            Version::CURRENT,
            genesis.genesis_entry.vlad().clone(),
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            genesis.genesis_entry.ops().to_vec(),
            genesis.genesis_entry.locks().to_vec(),
        );
        for (name, bytes) in genesis.genesis_entry.proofs() {
            let replacement = if name.as_str() == "entry" {
                vlad_bytes.clone()
            } else {
                bytes.to_vec()
            };
            tampered.insert_proof(name.clone(), replacement);
        }
        let tampered = tampered.seal().expect("the tampered entry seals");
        let log = crate::log::Builder::new()
            .with_vlad(&genesis.vlad)
            .append_entry(&tampered)
            .try_build()
            .expect("the tampered log builds");
        let rejected: Vec<_> = log.verify().collect();
        assert_eq!(rejected.len(), 1);
        assert!(
            matches!(rejected.into_iter().next(), Some(Err(_))),
            "the leaf-pair genesis run rejects"
        );
    }

    /// the genesis entry of one ceremony, re-staged over another identity
    /// field and another proof map, resealed over its own wire
    fn restaged_genesis(
        genesis: &Genesis,
        vlad: Cid,
        proofs: impl Fn(&ProofName, &[u8]) -> Option<Vec<u8>>,
    ) -> Entry {
        let mut restaged = Entry::staged(
            Version::CURRENT,
            vlad,
            Cid::null(),
            Cid::null(),
            SeqNo::FIRST,
            genesis.genesis_entry.ops().to_vec(),
            genesis.genesis_entry.locks().to_vec(),
        );
        for (name, bytes) in genesis.genesis_entry.proofs() {
            if let Some(replacement) = proofs(name, bytes) {
                restaged.insert_proof(name.clone(), replacement);
            }
        }
        restaged.seal().expect("the restaged entry seals")
    }

    /// the first rejection of the one-entry log over `vlad` and `entry`
    fn first_rejection(vlad: &Vlad, entry: &Entry) -> Error {
        let log = crate::log::Builder::new()
            .with_vlad(vlad)
            .append_entry(entry)
            .try_build()
            .expect("the log builds");
        let mut items = log.verify();
        let rejected = items
            .next()
            .expect("the one-entry log reports one item")
            .expect_err("the genesis rejects");
        assert!(items.next().is_none(), "the pass ends on the rejection");
        rejected
    }

    /// the VLAD of a ceremony is small, every entry carries its address,
    /// and the genesis entry carries the commit the address resolves
    /// through
    #[test]
    fn test_the_vlad_is_small_and_the_genesis_carries_its_commit() {
        let genesis = ceremony().expect("the ceremony runs");
        let vlad_bytes = Vec::<u8>::from(&genesis.vlad);
        assert!(
            vlad_bytes.len() < 1024,
            "the VLAD is a few hundred octets: {}",
            vlad_bytes.len()
        );
        // the identity field is the address of the VLAD, in the address
        // form over the vlad codec
        let address = crate::entry::vlad_address(&genesis.vlad).expect("the VLAD digests");
        assert_eq!(genesis.genesis_entry.vlad(), &address);
        assert_eq!(
            genesis.log.vlad_address().expect("the log digests"),
            address
        );
        assert_eq!(address.target_codec, multi_codec::Codec::Vlad);
        assert_eq!(
            address.hash.as_ref().len(),
            crate::entry::ENTRY_ADDRESS_DIGEST_LEN
        );
        // the commit the genesis entry carries binds to the VLAD, and
        // rebuilds the same VLAD under the address digest codec
        let commit = genesis
            .genesis_entry
            .vlad_commit()
            .expect("the commit decodes")
            .expect("the genesis entry carries the commit");
        genesis
            .vlad
            .check_commit(&commit)
            .expect("the commit binds to the VLAD");
        assert_eq!(
            Vlad::from_commit(&commit, crate::entry::ADDRESS_DIGEST_CODEC)
                .expect("the commit mints the VLAD"),
            genesis.vlad
        );
        assert!(
            Vec::<u8>::from(&commit).len() > 64 * 1024,
            "the Lamport commit rides the genesis entry, not the identifier"
        );
    }

    /// a genesis entry grafted onto another VLAD rejects
    ///
    /// The identity field of the genesis entry names another ceremony's
    /// VLAD while the commit mints this one: the gate rebuilds the VLAD
    /// from the commit and holds the address to it, and the log-level
    /// identity check rejects the graft the other way round.
    #[test]
    fn test_a_genesis_grafted_onto_another_vlad_rejects() {
        let genesis = ceremony().expect("the ceremony runs");
        let other = ceremony().expect("the other ceremony runs");
        let other_address = crate::entry::vlad_address(&other.vlad).expect("the VLAD digests");
        let grafted = restaged_genesis(&genesis, other_address, |_, bytes| Some(bytes.to_vec()));
        // the log of the other VLAD carries the grafted entry's address,
        // and the gate rejects the commit that names this VLAD
        let rejected = first_rejection(&other.vlad, &grafted);
        assert!(
            matches!(
                rejected,
                Error::Proposal(crate::error::ProposalError::VladAddressMismatch)
            ),
            "the grafted genesis rejects at the address: {rejected:?}"
        );
        // the log of this VLAD rejects the grafted entry's identity
        // before any gate runs
        let rejected = first_rejection(&genesis.vlad, &grafted);
        assert!(
            matches!(rejected, Error::Log(crate::error::LogError::VerifyFailed { ref msg, .. }) if msg.contains("VLAD")),
            "the grafted genesis rejects its identity: {rejected:?}"
        );
    }

    /// a genesis entry without its identity commit rejects
    #[test]
    fn test_a_genesis_without_its_commit_rejects() {
        let genesis = ceremony().expect("the ceremony runs");
        let stripped = restaged_genesis(
            &genesis,
            genesis.genesis_entry.vlad().clone(),
            |name, bytes| (name != &ProofName::vlad()).then(|| bytes.to_vec()),
        );
        let rejected = first_rejection(&genesis.vlad, &stripped);
        assert!(
            matches!(
                rejected,
                Error::Proposal(crate::error::ProposalError::MissingVladCommit)
            ),
            "the commit-less genesis rejects: {rejected:?}"
        );
    }

    /// a genesis entry whose commit is another ceremony's rejects
    ///
    /// The foreign commit mints the other VLAD, so the address of the
    /// entry names no VLAD the commit mints.
    #[test]
    fn test_a_genesis_with_a_foreign_commit_rejects() {
        let genesis = ceremony().expect("the ceremony runs");
        let other = ceremony().expect("the other ceremony runs");
        let foreign_commit = other
            .genesis_entry
            .proof(&ProofName::vlad())
            .expect("the other genesis carries its commit")
            .to_vec();
        let swapped = restaged_genesis(
            &genesis,
            genesis.genesis_entry.vlad().clone(),
            |name, bytes| {
                Some(if name == &ProofName::vlad() {
                    foreign_commit.clone()
                } else {
                    bytes.to_vec()
                })
            },
        );
        let rejected = first_rejection(&genesis.vlad, &swapped);
        assert!(
            matches!(
                rejected,
                Error::Proposal(crate::error::ProposalError::VladAddressMismatch)
            ),
            "the foreign commit rejects: {rejected:?}"
        );
        // a commit whose bytes are not a multisig rejects at the typed
        // read, before any VLAD rebuilds
        let garbled = restaged_genesis(
            &genesis,
            genesis.genesis_entry.vlad().clone(),
            |name, bytes| {
                Some(if name == &ProofName::vlad() {
                    vec![0xaa, 0xbb, 0xcc]
                } else {
                    bytes.to_vec()
                })
            },
        );
        let rejected = first_rejection(&genesis.vlad, &garbled);
        assert!(
            matches!(
                rejected,
                Error::Entry(crate::error::EntryError::ProofNotMultisig { ref name }) if name == "vlad"
            ),
            "the garbled commit rejects: {rejected:?}"
        );
    }

    /// a genesis entry whose VLAD address digests under another build's
    /// codec rejects as a profile mismatch, not as a graft
    ///
    /// The identifiers of a log are build-scoped: a `fips` log under the
    /// default build, or a default log under `fips`, names its profile
    /// before any address compare, at the log-level identity check and
    /// at the gate alike.
    #[test]
    fn test_a_genesis_of_another_build_profile_rejects_as_a_profile_mismatch() {
        let genesis = ceremony().expect("the ceremony runs");
        // the other profile's address codec: the one of the two address
        // digest codecs this build does not ride
        let other_codec = if crate::entry::ADDRESS_DIGEST_CODEC == multi_codec::Codec::Blake3 {
            multi_codec::Codec::Sha2512
        } else {
            multi_codec::Codec::Blake3
        };
        let mut builder = multi_hash::Builder::new(other_codec).expect("the other codec hashes");
        builder.update(Vec::<u8>::from(&genesis.vlad));
        if other_codec == multi_codec::Codec::Blake3 {
            builder.output_len(crate::entry::ENTRY_ADDRESS_DIGEST_LEN);
        }
        let foreign_address = multi_cid::cid::Builder::new(multi_codec::Codec::Cidv1)
            .with_target_codec(multi_codec::Codec::Vlad)
            .with_hash(&builder.try_build().expect("the other digest builds"))
            .try_build()
            .expect("the other-profile address builds");
        let foreign = restaged_genesis(&genesis, foreign_address, |_, bytes| Some(bytes.to_vec()));
        // the log-level identity check names the profile first
        let rejected = first_rejection(&genesis.vlad, &foreign);
        assert!(
            matches!(
                rejected,
                Error::Proposal(crate::error::ProposalError::BuildProfileMismatch { carried, expected })
                    if carried == other_codec && expected == crate::entry::ADDRESS_DIGEST_CODEC
            ),
            "the other-profile genesis rejects at the pass: {rejected:?}"
        );
        // and the gate names it before the address compare
        let rejected = match crate::proposal::resolve_runs(&foreign, &[]) {
            Err(rejected) => rejected,
            Ok(_) => panic!("the other-profile genesis rejects at the gate"),
        };
        assert!(
            matches!(
                rejected,
                Error::Proposal(crate::error::ProposalError::BuildProfileMismatch { .. })
            ),
            "the other-profile genesis rejects at the gate: {rejected:?}"
        );
    }

    /// one guardian share signs the challenge and hands the successor
    ///
    /// The share signature rides the ceremony share-signature codec over
    /// the entry message the holder signed, whose wire form the holder's
    /// ledger records once, and the successor state the call returns is
    /// the `Zeroizing` copy the holder alone may persist: the share state
    /// whose next signature is the leaf the split carried past.
    #[test]
    fn test_a_recovery_share_signs_the_challenge_and_hands_the_zeroizing_successor() {
        let genesis = ceremony_of(3, 5).expect("the ceremony runs");
        let recovery_public = published_bytes(&genesis.genesis_entry, RECOVERY_PATH);
        let challenge = [0x42u8; 64];

        let (signed, advanced) =
            recovery_share_sign(&genesis.recovery_shares[0], &challenge).expect("the share signs");
        assert_eq!(
            signed.codec(),
            GENESIS_SHARE_SIGNATURE_CODEC,
            "the signature rides the ceremony share-signature codec"
        );
        assert_eq!(
            signed.message, challenge,
            "the signature signs the challenge"
        );
        let wire = share_material_of(&signed);
        assert_eq!(
            wire.len(),
            share_wire_len(1),
            "the share-signature wire carries the depth-one blob"
        );
        assert_eq!(wire[0], 1, "the share blob names depth one");
        assert_eq!(wire[1], 1, "the share blob names leaf one");

        // the holder's ledger records the leaf the share spent once, and
        // a replayed record rejects: one share signs one leaf once
        let mut guard = SignStateGuard::new();
        record_recovery_share(&mut guard, &recovery_public, &wire).expect("the leaf records");
        let replay = record_recovery_share(&mut guard, &recovery_public, &wire);
        assert!(
            matches!(
                replay,
                Err(Error::Genesis(GenesisError::ShareLeafReuse { leaf: 1, .. }))
            ),
            "the replayed leaf rejects: {replay:?}"
        );

        // the successor state decodes to a share key of the ceremony
        // suite, and its wire form is not the spent share's form
        let successor = crate::serde::decode_multikey(advanced.as_slice())
            .expect("the successor state decodes");
        assert_eq!(
            successor.codec(),
            GENESIS_SHARE_CODEC,
            "the successor carries the ceremony share codec"
        );
        assert_ne!(
            advanced.as_slice(),
            Vec::from(&genesis.recovery_shares[0]).as_slice(),
            "the successor state is not the state the share carried"
        );
    }

    /// two shares of a three-of-five set fail the combine
    #[test]
    fn test_two_shares_of_a_three_of_five_set_fail_to_combine() {
        let genesis = ceremony_of(3, 5).expect("the ceremony runs");
        let challenge = [0x11u8; 64];
        let mut shares = Vec::new();
        for share in genesis.recovery_shares.iter().take(2) {
            let (signed, _successor) = recovery_share_sign(share, &challenge).expect("it signs");
            shares.push(signed);
        }
        let combined = combine_recovery_shares(&shares, 3);
        assert!(
            matches!(
                combined,
                Err(Error::Genesis(GenesisError::ShareCountBelowThreshold {
                    threshold: 3,
                    count: 2
                }))
            ),
            "the short set rejects: {combined:?}"
        );
    }

    /// the cryptographic threshold of the split refuses a set the
    /// declared threshold admits
    ///
    /// The share-count pre-check reads the threshold the caller
    /// declares, and a declared threshold of two over two real shares of
    /// a three-of-five split passes it, two being two. The refusal the
    /// sub-threshold set earns rides the shares themselves, whose
    /// threshold data carries the split's own three: the signature
    /// interpolation refuses a set below the threshold the shares
    /// carry, and the combine reports the rejection as the combine
    /// step's ceremony failure. The declared threshold is a count,
    /// never a license around the split's own cryptographic threshold.
    #[test]
    fn test_the_cryptographic_threshold_refuses_a_set_the_declared_threshold_admits() {
        let genesis = ceremony_of(3, 5).expect("the ceremony runs");
        let challenge = [0x44u8; 64];
        let mut shares = Vec::new();
        for share in genesis.recovery_shares.iter().take(2) {
            let (signed, _successor) = recovery_share_sign(share, &challenge).expect("it signs");
            shares.push(signed);
        }
        // the declared threshold of two admits the short set: the
        // pre-check reads the caller's count alone, and the refusal
        // rides the threshold the shares themselves carry
        let combined = combine_recovery_shares(&shares, 2);
        assert!(
            matches!(
                combined,
                Err(Error::Genesis(GenesisError::CeremonyFailed {
                    step: "recovery combine",
                    ..
                }))
            ),
            "the sub-threshold set rejects: {combined:?}"
        );
    }

    /// three guardian shares combine into the leaf-one recovery signature
    #[test]
    fn test_three_guardian_shares_combine_into_the_leaf_one_recovery_signature() {
        let genesis = ceremony_of(3, 5).expect("the ceremony runs");
        let recovery_public = published_bytes(&genesis.genesis_entry, RECOVERY_PATH);
        let challenge = [0x33u8; 64];
        let mut shares = Vec::new();
        for share in &genesis.recovery_shares {
            let (signed, _successor) = recovery_share_sign(share, &challenge).expect("it signs");
            // one holder ledger per guardian: the holder records the leaf
            // its own share spent, once, over the published recovery key
            let mut guard = SignStateGuard::new();
            record_recovery_share(&mut guard, &recovery_public, &share_material_of(&signed))
                .expect("the guardian records its leaf");
            shares.push(signed);
        }
        let combined = combine_recovery_shares(&shares, 3).expect("the shares combine");
        assert_eq!(
            combined.codec(),
            GENESIS_SIGNATURE_CODEC,
            "the combined form rides the ceremony signature codec"
        );
        assert_eq!(
            combined.message, challenge,
            "the combine carries the challenge"
        );

        // the combined signature verifies over the published recovery key
        // at the leaf the split carried, whose pass detail names the key
        let provider = PlogProvider::new(Purpose::EventAuthorization, Vec::new());
        let check = provider.check_detached_signature(
            &[],
            Vec::from(&combined).as_slice(),
            &challenge,
            &recovery_public,
        );
        let check = check.expect("the combined check runs");
        assert!(check.passed(), "the leaf-one recovery signature verifies");
        let detail = check.pass_detail().expect("the pass carries its detail");
        assert_eq!(detail.key, recovery_public, "the pass speaks for the key");
        assert_eq!(
            detail.leaf,
            Some(1),
            "the recovery signature rides leaf one"
        );
    }

    /// shares that disagree on the entry message fail the combine
    #[test]
    fn test_the_share_combine_rejects_shares_of_more_than_one_entry_message() {
        let genesis = ceremony_of(3, 5).expect("the ceremony runs");
        let first = [0x1au8; 64];
        let second = [0x2bu8; 64];
        let mut shares = Vec::new();
        for (index, message) in [first, first, second].into_iter().enumerate() {
            let (signed, _successor) =
                recovery_share_sign(&genesis.recovery_shares[index], &message).expect("it signs");
            shares.push(signed);
        }
        let combined = combine_recovery_shares(&shares, 3);
        assert!(
            matches!(
                combined,
                Err(Error::Genesis(GenesisError::CeremonyFailed {
                    step: "recovery combine",
                    ..
                }))
            ),
            "the disagreeing shares reject: {combined:?}"
        );
    }

    /// a share signature of a foreign codec fails the combine
    #[test]
    fn test_the_share_combine_rejects_a_foreign_share_signature() {
        let genesis = ceremony_of(3, 5).expect("the ceremony runs");
        let challenge = [0x55u8; 64];
        let mut shares = Vec::new();
        for share in &genesis.recovery_shares {
            let (signed, _successor) = recovery_share_sign(share, &challenge).expect("it signs");
            shares.push(signed);
        }
        let combined = combine_recovery_shares(&shares, 3).expect("the shares combine");
        // the combined full signature rides the ceremony signature codec,
        // which is no share-signature codec, so it rejects as foreign
        let rejected = combine_recovery_shares(std::slice::from_ref(&combined), 1);
        assert!(
            matches!(
                rejected,
                Err(Error::Genesis(GenesisError::CeremonyFailed {
                    step: "recovery combine",
                    ..
                }))
            ),
            "the foreign share rejects: {rejected:?}"
        );
    }

    /// a share material of a codec outside the ceremony suite rejects the
    /// share sign
    #[test]
    fn test_a_share_outside_the_suite_rejects_the_share_sign() {
        let plain = multi_key::Builder::new_from_random_bytes_with_depth(
            multi_codec::Codec::LamportMerkleShake256Priv,
            1,
            &mut rand_010::rng(),
        )
        .expect("the key builder stages")
        .try_build()
        .expect("the foreign key mints");
        let mut guard = SignStateGuard::new();
        let _ = &mut guard;
        let signed = recovery_share_sign(&plain, &[0x77u8; 64]);
        assert!(
            matches!(
                signed,
                Err(Error::Genesis(GenesisError::CeremonyFailed {
                    step: "recovery share sign",
                    ..
                }))
            ),
            "the foreign share material rejects: {signed:?}"
        );
    }

    /// the share the first sign advanced rejects the second sign
    ///
    /// A holder signs its share's next one-time leaf once per entry: the
    /// advanced state the first call returned is the state the holder
    /// persists, and a second call over that state refuses, because the
    /// split's two-leaf tree carries no unused leaf the second signature
    /// could spend. The multi-key sign rejection rides out of the
    /// share-sign step as the structured ceremony failure.
    #[test]
    fn test_the_second_share_sign_rejects_a_spent_share() {
        let genesis = ceremony_of(3, 5).expect("the ceremony runs");
        let challenge = [0x66u8; 64];
        let (signed, advanced) = recovery_share_sign(&genesis.recovery_shares[0], &challenge)
            .expect("the first sign signs");
        // the holder persists only the advanced state, and a replayed
        // sign over that state names the spent share
        let expired =
            multi_key::Multikey::try_from(advanced.as_slice()).expect("the advanced state decodes");
        let replayed = recovery_share_sign(&expired, &challenge);
        assert!(
            matches!(
                replayed,
                Err(Error::Genesis(GenesisError::CeremonyFailed {
                    step: "recovery share sign",
                    ..
                }))
            ),
            "the spent share rejects the second sign: {replayed:?}"
        );
        let Err(Error::Genesis(GenesisError::CeremonyFailed { msg, .. })) = replayed else {
            unreachable!("the preceding match asserts the ceremony failure");
        };
        assert!(
            msg.contains("spent"),
            "the rejection names the spent signing key: {msg}"
        );
        assert_eq!(
            signed.message, challenge,
            "the first signature carries the challenge"
        );
    }

    /// the ledger of the recovery shares records once and replays to a
    /// rejection
    #[test]
    fn test_record_recovery_share_records_once_and_rejects_a_replay() {
        let mut guard = SignStateGuard::new();
        let material = share_material(1, 1, 2, 2);
        record_recovery_share(&mut guard, &[9u8; 66], &material).expect("the share records");
        let replay = record_recovery_share(&mut guard, &[9u8; 66], &material);
        assert!(replay.is_err(), "the recorded leaf rejects a second record");
    }

    /// the share material form rejects a depth and a leaf that the tree
    /// bounds
    #[test]
    fn test_share_material_form() {
        let mut guard = SignStateGuard::new();
        // leaf two sits above the two-leaf tree of depth one
        let above = share_material(1, 2, 2, 2);
        let rejected = record_recovery_share(&mut guard, &[3u8; 66], &above);
        assert!(rejected.is_err(), "the out-of-range leaf rejects");
        // a share without an identifier rejects
        let anonymous = share_material(1, 1, 0, 2);
        let rejected = record_recovery_share(&mut guard, &[3u8; 66], &anonymous);
        assert!(rejected.is_err(), "the identifier-less share rejects");
    }

    /// the preflight accepts the two-leaf fresh tree the ceremony mints,
    /// and rejects a wider tree and a tree whose leaf a signature spent
    #[test]
    fn test_the_preflight_holds_the_ephemeral_to_two_unspent_leaves() {
        // the ceremony shape: the fresh depth-one tree passes
        let fresh = mint_stateful_key(&mut rand_010::rng()).expect("the ceremony shape mints");
        let accepted = preflight_ephemeral_key(&fresh);
        assert!(
            accepted.is_ok(),
            "the fresh two-leaf tree passes: {accepted:?}"
        );

        // a wider tree rejects the preflight at its depth
        let codec = GENESIS_KEY_CODEC;
        let wide =
            multi_key::Builder::new_from_random_bytes_with_depth(codec, 2, &mut rand_010::rng())
                .expect("the wide tree stages")
                .try_build()
                .expect("the wide tree mints");
        let Err(rejected) = preflight_ephemeral_key(&wide) else {
            panic!("the four-leaf tree rejects the preflight");
        };
        assert!(
            rejected
                .to_string()
                .contains("the ephemeral tree carries the depth 2"),
            "the preflight names the wide tree: {rejected}",
        );

        // a tree whose first leaf a signature spent rejects the preflight
        let spent_key =
            multi_key::Builder::new_from_random_bytes_with_depth(codec, 1, &mut rand_010::rng())
                .expect("the spent tree stages")
                .try_build()
                .expect("the spent tree mints");
        let view = KeyViewBuilder::new(&spent_key)
            .sign()
            .build()
            .expect("the sign view dispatches");
        let (_consumed, advanced) = view
            .sign_advance(&[7u8; 32], true, None)
            .expect("the leaf signs");
        let Err(rejected) = preflight_ephemeral_key(&advanced) else {
            panic!("the tree with one spent leaf rejects the preflight");
        };
        assert!(
            rejected.to_string().contains("already spent"),
            "the preflight names the spent tree: {rejected}",
        );
    }

    /// one merkle-Lamport share-signature blob over the given fields
    ///
    /// The test blob carries the depth byte, the leaf byte, and the tail
    /// material the parse reads: the zero-filled digest regions and the
    /// identifier, threshold pair the record keys.
    fn share_material(depth: u8, leaf: u8, identifier: u8, threshold: u8) -> Vec<u8> {
        let bits = LAMPORT_DIGEST_BITS;
        let expected_len = 2
            + 2 * bits * LAMPORT_DIGEST_BYTES
            + depth as usize * LAMPORT_DIGEST_BYTES
            + SHARE_TAIL_BYTES;
        let mut material = vec![0u8; expected_len];
        material[0] = depth;
        material[1] = leaf;
        let tail = &mut material[expected_len - SHARE_TAIL_BYTES..];
        tail[0] = identifier;
        tail[1] = threshold;
        for (index, slot) in tail.iter_mut().enumerate().skip(2) {
            *slot = (index * 7919 % 251) as u8;
        }
        material
    }
}
