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
//!    `t`-of-`n` share set, both of the suite [`SUITE`] names.
//! 2. Make the ephemeral depth-1 merkle-Lamport key. It has two leaves,
//!    leaf 0 and leaf 1, and it signs exactly two signatures.
//! 3. Make the genesis lock: the canonical genesis verifier over the
//!    ephemeral public key. Its purpose is event authorization, and its
//!    transcript checks the VLAD combined commit and the genesis entry
//!    proof over one challenge.
//! 4. Sign the canonical bytes of the genesis lock with leaf 0 of the
//!    ephemeral key, as a combined commit. This is the VLAD, and the
//!    message of the VLAD is the genesis lock.
//! 5. Stage the genesis entry body: the VLAD, the sequence number zero
//!    and the null links, the lock-only `/entry` create op that binds the
//!    standing entry-authorization lock, and the ops that create the
//!    `/keys` folder and the `/keys/primary` and `/keys/recovery` files.
//!    Each of the two files publishes its key and binds the key-publication
//!    lock.
//! 6. Run the key-publication prover of `/keys/primary` and of
//!    `/keys/recovery`, through the build order of the entry. Each proof
//!    rides at `/proofs/keys/<name>`, and each one consumes leaf 0 of its
//!    published key.
//! 7. Run the genesis prover. Its `sign` uses leaf 1 of the ephemeral key
//!    to sign the genesis challenge, and the proof rides at
//!    `/proofs/entry`.
//! 8. Drop the ephemeral secret after the second signature. The advanced
//!    state drops with the ceremony scope, and nothing of the pair is
//!    ever persisted.
//! 9. Validate the entry through the log replay, which runs the genesis
//!    lock as the entry-authorization lock.
//! 10. Publish the VLAD, the genesis entry with its proofs, the advanced
//!     primary state, and the recovery share set as one unit.

use crate::entry::{BuildInputs, Builder as EntryBuilder, Publication};
use crate::error::{Error, GenesisError};
use crate::key::Key;
use crate::node::{LockAddress, NodeKind, NodeUpdate};
use crate::op::Op;
use crate::pairs::{Kvp, OneTimePairs};
use crate::proof::{Multiproof, Purpose};
use crate::provider::guard::LeafViolation;
use crate::provider::{PlogProvider, SignStateGuard};
use crate::transcripts::{genesis_lock, ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use crate::types::SeqNo;
use crate::value::Value;
use crate::Log;
use multi_hash::Multihash;
use multi_key::{Multikey, ViewBuilder as KeyViewBuilder};
use multi_vlad::{Builder as VladBuilder, Vlad};
use rand_core::CryptoRng;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// The suite the ceremony mints its keys over
///
/// The standing key pairs, the ephemeral identity pair, and the recovery
/// share set are all merkle-Lamport keys of one suite at tree depth one:
/// every ceremony signature consumes a one-time leaf of its own key.
pub const SUITE: &str = "lamport-merkle-blake3-256-v1";

/// the published key path of the log's active single-signer key
const PRIMARY_PATH: &str = "/keys/primary";
/// the published key path of the log's threshold recovery key
const RECOVERY_PATH: &str = "/keys/recovery";
/// the folder that carries the published keys of the log
const KEYS_PATH: &str = "/keys";
/// the standing entry-authorization node the ceremony installs
const ENTRY_PATH: &str = "/entry";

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
/// The construction the ceremony returns is complete: the log carries the
/// genesis entry as its only entry, the returned keys are the leaf-1
/// states the callers persist before any later signature of the same key,
/// and the shares are the recovery tier's real material in the holders'
/// possession.
#[derive(Clone, Debug)]
pub struct Genesis {
    /// the assembled log: the VLAD and the genesis entry, which verify
    /// through the genesis lock the VLAD carries
    pub log: Log,
    /// the VLAD the genesis ceremony minted, the log's own identifier
    pub vlad: Vlad,
    /// the genesis entry: seqno zero, null links, the standing `/entry`
    /// binding, and the two standing keys with their publication proofs
    pub genesis_entry: crate::Entry,
    /// the advanced primary secret the ceremony left after its own
    /// publication proof, whose leaf 1 serves the log's next primary
    /// signature
    pub primary_key: Multikey,
    /// the recovery tier's `t`-of-`n` leaf-1 share set, each a secret-key
    /// share whose next signature is the leaf the split carried
    pub recovery_shares: Vec<Multikey>,
}

/// run the canonical genesis ceremony
///
/// The construction mints the standing keys and the ephemeral pair over
/// the caller's entropy source, signs the genesis lock with leaf 0 of the
/// ephemeral key as the VLAD, builds the genesis entry through the build
/// order, which proves possession of both standing keys with leaf 0 and
/// signs the genesis challenge with leaf 1 of the ephemeral key, splits
/// the recovery tier into its `t`-of-`n` shares, drops every ephemeral
/// secret, and validates the assembled set through the log replay before
/// anything returns. The returned set is the one unit a site adopts.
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
    let ephemeral_public = step("key minting", public_key(&ephemeral))?;

    // the genesis lock: the canonical genesis lock over the ephemeral
    // public key, whose message the VLAD commit binds
    let genesis_lock = genesis_lock(&primary_handle_bytes(&ephemeral_public));
    step(
        "genesis container",
        check_authorization_container(&genesis_lock),
    )?;

    // the VLAD: leaf 0 signs the canonical lock bytes combined, so
    // the combined commit embeds the genesis lock it carries. The
    // advanced ephemeral state returns for leaf 1, and after that last
    // signature the state drops with the ceremony scope and nothing of
    // the pair is ever persisted.
    let (vlad, leaf_one) = step(
        "identity commit",
        VladBuilder::default()
            .with_signing_key(&ephemeral)
            .with_message(&genesis_lock.encode())
            .try_build_advance(),
    )?;

    // the entry ops the ceremony fixes: the lock-only `/entry` create
    // op, the `/keys` folder, and the two key files that publish the
    // public keys and bind the key-publication lock
    let standing_address = step(
        "genesis staging",
        LockAddress::of_lock(&ENTRY_AUTHORIZATION_LOCK),
    )?;
    let leaf_address = step(
        "genesis staging",
        LockAddress::of_lock(&KEY_PUBLICATION_LOCK),
    )?;
    let ops = ceremony_ops(
        &standing_address,
        &leaf_address,
        &primary_public,
        &recovery_public,
    )?;

    // the proposed state the build provers and the entry itself play
    // over: the committed state is empty, and the ops of the entry
    // create every node it names
    let staging = crate::entry::Entry::staged(
        crate::types::Version::CURRENT,
        vlad.clone(),
        Vec::from(&Multihash::default()),
        Vec::from(&Multihash::default()),
        SeqNo::FIRST,
        ops.clone(),
        Vec::new(),
    );
    let mut proposed = Kvp::new();
    step("genesis staging", proposed.apply_entry_ops(&staging))?;

    // the producing provider of the ceremony: it holds the two standing
    // secrets and the advanced ephemeral secret, so the build signs every
    // publication proof with leaf 0 and the genesis proof with leaf 1 of
    // the ephemeral key. The persister files every advanced state by its
    // derived public handle, and the ceremony takes only the standing
    // successors out of it: the ephemeral successor drops with the map,
    // and no ephemeral material ever persists.
    let successors: Arc<Mutex<BTreeMap<Vec<u8>, Multikey>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let persister = Arc::clone(&successors);
    let provider = PlogProvider::new(
        Purpose::EventAuthorization,
        vec![primary.clone(), recovery.clone(), leaf_one.clone()],
    )
    .persist_with(move |advanced: &Multikey| {
        if let Ok(public) = public_key(advanced) {
            if let Ok(mut map) = persister.lock() {
                map.insert(Vec::from(&public), advanced.clone());
            }
        }
    });

    // the entry, through the build order: the prover transcripts of the
    // publication locks at the two leaf paths first, and the genesis
    // prover transcript over the entry value that carries the
    // publication proofs last
    let input = BuildInputs {
        authorization_lock: genesis_lock.clone(),
        authorization_signer: primary_handle_bytes(&ephemeral_public),
        publications: vec![
            Publication {
                path: ceremony_key(PRIMARY_PATH)?,
                lock: KEY_PUBLICATION_LOCK.clone(),
                signer: primary_public.clone(),
            },
            Publication {
                path: ceremony_key(RECOVERY_PATH)?,
                lock: KEY_PUBLICATION_LOCK.clone(),
                signer: recovery_public.clone(),
            },
        ],
        genesis: true,
    };
    let genesis_entry = EntryBuilder::new()
        .with_vlad(&vlad)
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

    // the leaf-1 states the publication proofs left: the primary's state
    // serves the next primary signature, and the recovery's state splits
    // into its shares
    let mut states = match successors.lock() {
        Ok(map) => map,
        Err(_) => {
            return Err(GenesisError::CeremonyFailed {
                step: "key publication",
                msg: "the publication successors of the ceremony do not resolve".to_string(),
            }
            .into())
        }
    };
    let primary_advanced = step(
        "key publication",
        states
            .remove(&primary_public)
            .ok_or_else(|| GenesisError::CeremonyFailed {
                step: "key publication",
                msg: "the publication proof of the primary key left no advanced state".to_string(),
            }),
    )?;
    let recovery_advanced = step(
        "key publication",
        states
            .remove(&recovery_public)
            .ok_or_else(|| GenesisError::CeremonyFailed {
                step: "key publication",
                msg: "the publication proof of the recovery key left no advanced state".to_string(),
            }),
    )?;
    drop(states);
    let shares = step(
        "recovery split",
        split_recovery_shares(&recovery_advanced, threshold, share_count),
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
    for item in log.verify() {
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

/// mint one depth-1 stateful key of the ceremony suite
fn mint_stateful_key<R: CryptoRng>(rng: &mut R) -> Result<Multikey, multi_key::Error> {
    multi_key::Builder::new_from_random_bytes_with_depth(
        multi_codec::Codec::LamportMerkleBlake3256Priv,
        1,
        rng,
    )?
    .try_build()
}

/// the public form of one secret the ceremony minted
fn public_key(secret: &Multikey) -> Result<Multikey, multi_key::Error> {
    KeyViewBuilder::new(secret).conv().build()?.to_public_key()
}

/// the canonical public-key bytes the ops pin and the provers sign under
fn public_key_bytes(secret: &Multikey) -> Result<Vec<u8>, multi_key::Error> {
    Ok(Vec::from(public_key(secret)?))
}

/// the handle bytes of one derived public key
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

/// the ops the ceremony installs
fn ceremony_ops(
    standing: &LockAddress,
    leaf: &LockAddress,
    primary_public: &[u8],
    recovery_public: &[u8],
) -> Result<Vec<Op>, Error> {
    Ok(vec![
        Op::Update(
            ceremony_key(ENTRY_PATH)?,
            NodeUpdate {
                kind: None,
                value: None,
                lock: Some(standing.clone()),
            },
        ),
        Op::Update(
            ceremony_key(KEYS_PATH)?,
            NodeUpdate {
                kind: Some(NodeKind::Folder),
                value: None,
                lock: Some(standing.clone()),
            },
        ),
        Op::Update(
            ceremony_key(PRIMARY_PATH)?,
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Data(primary_public.to_vec())),
                lock: Some(leaf.clone()),
            },
        ),
        Op::Update(
            ceremony_key(RECOVERY_PATH)?,
            NodeUpdate {
                kind: Some(NodeKind::File),
                value: Some(Value::Data(recovery_public.to_vec())),
                lock: Some(leaf.clone()),
            },
        ),
    ])
}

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
/// The split runs over the leaf-1 state the publication proof left, so
/// every share's next signature is the leaf the split carried. The
/// shares are real material in the holders' possession, and the crate
/// holds no split copy of the full state beyond the call.
fn split_recovery_shares(
    advanced: &Multikey,
    threshold: usize,
    share_count: usize,
) -> Result<Vec<Multikey>, multi_key::Error> {
    KeyViewBuilder::new(advanced)
        .threshold()
        .build()?
        .split(threshold, share_count)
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
        mint_stateful_key, public_key_bytes, record_recovery_share, run, Genesis,
        LAMPORT_DIGEST_BITS, LAMPORT_DIGEST_BYTES, PRIMARY_PATH, RECOVERY_PATH, SHARE_TAIL_BYTES,
    };
    use crate::entry::Entry;
    use crate::error::{Error, GenesisError};
    use crate::key::Key;
    use crate::node::{LockAddress, NodeKind, NodeUpdate};
    use crate::op::Op;
    use crate::pairs::Kvp;
    use crate::proof::Purpose;
    use crate::provider::{PlogProvider, SignStateGuard};
    use crate::transcripts::{verify_lock, ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
    use crate::types::{CheckCount, SeqNo, Version};
    use crate::value::Value;
    use multi_hash::Multihash;
    use multi_key::Multikey;
    use multi_vlad::Vlad;

    /// one ceremony run, fresh material per call
    fn ceremony() -> Result<Genesis, Error> {
        run(2, 3, &mut rand_010::rng())
    }

    /// the published bytes of one key file op of the genesis entry
    fn published_bytes(entry: &Entry, path: &str) -> Vec<u8> {
        let wanted: Key = path
            .try_into()
            .unwrap_or_else(|_| panic!("the test path {path} parses as a key path"));
        for op in entry.ops() {
            if let Op::Update(key, update) = op {
                if key == &wanted {
                    return match &update.value {
                        Some(Value::Data(bytes)) => bytes.clone(),
                        _ => panic!("the op of {path} carries no key value"),
                    };
                }
            }
        }
        panic!("the entry carries no update op for {path}");
    }

    /// the ceremony publishes a self-verifying one-entry log
    #[test]
    fn test_the_ceremony_publishes_a_self_verifying_genesis_log() {
        let genesis = ceremony().expect("the ceremony runs");

        // the log carries the genesis entry alone, over the null genesis
        // links, and installs the two standing keys
        assert_eq!(genesis.log.entries.len(), 1);
        assert_eq!(genesis.log.head, *genesis.genesis_entry.address());
        assert_eq!(genesis.log.foot, *genesis.genesis_entry.address());
        assert_eq!(genesis.genesis_entry.seqno(), SeqNo::FIRST);
        assert!(genesis.genesis_entry.is_genesis());
        assert_eq!(genesis.genesis_entry.version(), Version::CURRENT);
        let recovery_public = published_bytes(&genesis.genesis_entry, RECOVERY_PATH);
        Multikey::try_from(recovery_public.as_slice())
            .expect("the published recovery key is a multikey");
        let primary_public = published_bytes(&genesis.genesis_entry, PRIMARY_PATH);
        Multikey::try_from(primary_public.as_slice())
            .expect("the published primary key is a multikey");

        // the /entry node binds the standing entry-authorization lock,
        // the key files bind the key-publication lock, and the proofs
        // ride at the reserved names
        let standing = LockAddress::of_lock(&ENTRY_AUTHORIZATION_LOCK).expect("the lock digests");
        let leaf = LockAddress::of_lock(&KEY_PUBLICATION_LOCK).expect("the lock digests");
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
        let entry_key: Key = "/entry".try_into().expect("the path parses");
        let primary_key: Key = "/keys/primary".try_into().expect("the path parses");
        let recovery_key: Key = "/keys/recovery".try_into().expect("the path parses");
        assert_eq!(item.state.node_lock(&entry_key), Some(&standing));
        assert_eq!(item.state.node_lock(&primary_key), Some(&leaf));
        assert_eq!(item.state.node_lock(&recovery_key), Some(&leaf));
        assert!(genesis.genesis_entry.proof("entry").is_some());
        assert!(genesis.genesis_entry.proof("keys/primary").is_some());
        assert!(genesis.genesis_entry.proof("keys/recovery").is_some());

        // the carried lock list is exactly the key-publication lock,
        // which the genesis run re-owns as the replay record
        assert_eq!(genesis.genesis_entry.locks().len(), 1);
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

        // the tampered entry: the VLAD multisig bytes as the entry proof,
        // resealed over the same body so the address matches the wire
        let vlad_bytes = Vec::from(genesis.vlad.clone());
        let mut tampered = Entry::staged(
            Version::CURRENT,
            genesis.vlad.clone(),
            Vec::from(&Multihash::default()),
            Vec::from(&Multihash::default()),
            SeqNo::FIRST,
            genesis.genesis_entry.ops().to_vec(),
            genesis.genesis_entry.locks().to_vec(),
        );
        for (name, bytes) in genesis.genesis_entry.proofs() {
            let replacement = if name == "entry" {
                vlad_bytes.clone()
            } else {
                bytes.to_vec()
            };
            tampered.insert_proof(name.to_string(), replacement);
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

    /// the standing entry-authorization lock returns Success(0) under a
    /// recovery-key proof and Success(1) under a primary-key proof
    ///
    /// The count test plays the standing lock over entries signed with
    /// one key, against committed states that name the keys: a state
    /// whose `/keys/recovery` names the signer's key passes at the first
    /// check, and a state whose recovery slot names a foreign key of the
    /// same suite falls through to the `/keys/primary` check.
    #[test]
    fn test_the_standing_lock_counts_recovery_first() {
        let primary = mint_stateful_key(&mut rand_010::rng()).expect("the primary mints");
        let foreign = mint_stateful_key(&mut rand_010::rng()).expect("the foreign key mints");
        let primary_public = public_key_bytes(&primary).expect("the primary public derives");
        let foreign_public = public_key_bytes(&foreign).expect("the foreign public derives");
        let standing_lock = ENTRY_AUTHORIZATION_LOCK.clone();
        let leaf = LockAddress::of_lock(&KEY_PUBLICATION_LOCK).expect("the lock digests");

        // the committed state the runs resolve over: the key files and
        // the /entry binding, with one substitution per check slot
        let committed = |recovery_is_primary: bool| -> Kvp {
            let standing_addr =
                LockAddress::of_lock(&ENTRY_AUTHORIZATION_LOCK).expect("the lock digests");
            let ops = vec![
                Op::Update(
                    "/keys".try_into().expect("the path parses"),
                    NodeUpdate {
                        kind: Some(NodeKind::Folder),
                        value: None,
                        lock: Some(standing_addr.clone()),
                    },
                ),
                Op::Update(
                    "/keys/primary".try_into().expect("the path parses"),
                    NodeUpdate {
                        kind: Some(NodeKind::File),
                        value: Some(Value::Data(primary_public.clone())),
                        lock: Some(leaf.clone()),
                    },
                ),
                Op::Update(
                    "/keys/recovery".try_into().expect("the path parses"),
                    NodeUpdate {
                        kind: Some(NodeKind::File),
                        value: Some(Value::Data(if recovery_is_primary {
                            primary_public.clone()
                        } else {
                            foreign_public.clone()
                        })),
                        lock: Some(leaf.clone()),
                    },
                ),
                Op::Update(
                    "/entry".try_into().expect("the path parses"),
                    NodeUpdate {
                        kind: None,
                        value: None,
                        lock: Some(standing_addr.clone()),
                    },
                ),
            ];
            let staged = Entry::staged(
                Version::CURRENT,
                Vlad::default(),
                Vec::from(&Multihash::default()),
                Vec::from(&Multihash::default()),
                SeqNo::FIRST,
                ops,
                Vec::new(),
            );
            let mut committed = Kvp::new();
            committed
                .apply_entry_ops(&staged)
                .expect("the fixture state applies");
            committed
        };
        let committed_a = committed(false);
        let committed_b = committed(true);

        // the entry body the challenge derives from, with no entry proof
        let standing = standing_lock.clone();
        let staged = Entry::staged(
            Version::CURRENT,
            Vlad::default(),
            Vec::from(&Multihash::default()),
            Vec::from(&Multihash::default()),
            SeqNo::FIRST,
            Vec::new(),
            vec![standing],
        );
        // the entry proof: the primary signature over the absorbed entry
        // value, signed under the ceremony suite through the provider
        let signer = PlogProvider::new(Purpose::EventAuthorization, vec![primary.clone()])
            .persist_with(|_successor| {});
        let signature = crate::transcripts::prove(
            &ENTRY_AUTHORIZATION_LOCK,
            &committed_a,
            &committed_a.clone(),
            &staged,
            &signer,
            None,
            &primary_public,
        )
        .expect("the EA proof signs");
        let mut entry = staged;
        entry.insert_proof(String::from("entry"), signature);
        let entry = entry.seal().expect("the fixture entry seals");

        // under the foreign recovery key the proof passes the second
        // check alone: Success(1)
        let count = verify_lock(
            &ENTRY_AUTHORIZATION_LOCK,
            &committed_a,
            &committed_a,
            &entry,
            &PlogProvider::new(Purpose::EventAuthorization, Vec::new()),
            None,
        )
        .expect("the standing lock runs");
        assert_eq!(count.map(|pass| pass.count), Some(CheckCount::new(1)));

        // under the substituted recovery slot the same proof passes at
        // the first check: Success(0)
        let count = verify_lock(
            &ENTRY_AUTHORIZATION_LOCK,
            &committed_b,
            &committed_b,
            &entry,
            &PlogProvider::new(Purpose::EventAuthorization, Vec::new()),
            None,
        )
        .expect("the standing lock runs");
        assert_eq!(count.map(|pass| pass.count), Some(CheckCount::new(0)));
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
