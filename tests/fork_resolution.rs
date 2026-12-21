// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the fork-resolution edges of the log
//!
//! The suite covers the rejection edges of `resolve_fork` and
//! `try_replace` over real fixtures: the empty competition, the
//! candidate disagreement, the unresolvable fork, the drop of a
//! leaf-reusing candidate, the stable winner over a second call, the
//! count rung of the recovery proof, the ladder rungs over the public
//! ladder API, the losing and winning replacements, the genesis
//! replacement, the re-entry ban of a discarded entry, the detail-less
//! authorization pass, and the lipmaa-link rules at plain positions.
//!
//! The standing keys of the ceremony carry two leaves each: leaf zero
//! for the publication proof and leaf one for one entry. Every fixture
//! log of more than one entry publishes a fresh key per entry, and the
//! helper flow of the suite runs the whole rotation per append.

#[path = "common/mod.rs"]
mod common;

use common::{
    PRIMARY_PATH, RECOVERY_PATH, Signer, Site, address_of, append_entry, build_appended_entry,
    build_entry, entry_op, file_op, folder_op, links_of, next_seqno, public_bytes, publication,
    published_bytes, stateful_key,
};
use multi_codec::Codec;
use multi_hash::{Builder as MultihashBuilder, Multihash};
use multi_key::{Multikey, ViewBuilder as KeyViewBuilder};
use multi_proof::{CryptoProvider, MpcithInputs};
use multi_sig::{Builder as MultisigBuilder, Multisig, ViewBuilder as SigViewBuilder};
use multi_vlad::Vlad;
use provenance_log::context::EvalError;
use provenance_log::engine::LockInstruction;
use provenance_log::entry::Builder as EntryBuilder;
use provenance_log::error::LogError;
use provenance_log::genesis::Genesis;
use provenance_log::ladder::{Candidate, LadderError, select_winner};
use provenance_log::node::LockAddress;
use provenance_log::pairs::{Kvp, OneTimePairs};
use provenance_log::proof::{Multiproof, Purpose};
use provenance_log::provider::registry::SchemeClass;
use provenance_log::provider::{Check, PlogProvider, ProviderError};
use provenance_log::transcripts::{ENTRY_AUTHORIZATION_LOCK, KEY_PUBLICATION_LOCK};
use provenance_log::types::{CheckCount, SeqNo};
use provenance_log::value::Value;
use provenance_log::{Entry, Error, Log, Op};

/// the shared threshold of the standing recovery tier
const RECOVERY_THRESHOLD: usize = 2;

/// the preimage of the detail-less fixture lock
const DETAIL_LESS_PREIMAGE: &[u8] = b"the detail-less fixture preimage";

/// the shared lock address of the publication locks
fn leaf_lock() -> LockAddress {
    address_of(&KEY_PUBLICATION_LOCK)
}

/// the value op that writes one fixture leaf of the `/fork` tree
fn fork_op(name: &str, bytes: &[u8]) -> Op {
    file_op(name, Value::Data(bytes.to_vec()), &leaf_lock())
}

/// the fixture ops that write one file into the standing `/fork` folder
fn fork_ops(name: &str, bytes: &[u8]) -> Vec<Op> {
    Vec::from([fork_op(name, bytes)])
}

/// the ops of the first appended entry: the folder and its first file
fn opening_ops() -> Vec<Op> {
    vec![
        folder_op("/fork", &address_of(&ENTRY_AUTHORIZATION_LOCK)),
        fork_op("/fork/one", b"one"),
    ]
}

/// the shared opening of most fixtures: the ceremony set, its state,
/// and the published recovery key bytes
///
/// The tuple carries the set, the committed state, and the published
/// byte form of the recovery anchor the recovery fixtures bind.
#[must_use]
fn opened_site() -> (Genesis, Kvp, Vec<u8>) {
    let site = Site::new();
    let recovery_public = published_bytes(&site.set.genesis_entry, RECOVERY_PATH);
    (site.set, site.committed, recovery_public)
}

/// commits one rotation entry: the ops of the round, the publication of
/// the next key at the primary path, and the advanced state of the next
/// key
///
/// The entry rides the remaining leaf of the current key, and its
/// publication proof consumes the first leaf of the next key, so the
/// returned state signs the next entry.
///
/// # Panics
///
/// Panics when a well formed fixture append rejects, and names the
/// rejection.
#[must_use]
fn rotate_log(
    log: &mut Log,
    vlad: &Vlad,
    committed: &mut Kvp,
    current: &Multikey,
    next: &Multikey,
    ops: &[Op],
) -> Multikey {
    let mut signer = Signer::with_keys(Vec::from([current.clone(), next.clone()]));
    let mut round_ops = ops.to_vec();
    round_ops.push(file_op(
        PRIMARY_PATH,
        Value::Data(public_bytes(next)),
        &leaf_lock(),
    ));
    let _appended = append_entry(
        log,
        vlad,
        committed,
        &round_ops,
        Vec::from([publication(PRIMARY_PATH, next)]),
        &mut signer,
    );
    signer.key_of(1).clone()
}

/// the combined recovery signature of one challenge over the tier shares
///
/// The standing tier is `(2, 3)` of the merkle-Lamport suite:
/// [`RECOVERY_THRESHOLD`] shares sign the challenge at the leaf the
/// split carried, the signature shares accumulate on one Multisig, and
/// the threshold view combines them into the object the published
/// recovery key verifies.
///
/// # Errors
///
/// Reports [`ProviderError::Signature`] for every share sign, add, and
/// combine step the views reject.
fn combined_recovery_signature(
    shares: &[Multikey],
    challenge: &[u8],
) -> Result<Multisig, ProviderError> {
    let mut acc = MultisigBuilder::new(Codec::LamportMerkleBlake3256Sig)
        .with_message_bytes(&challenge)
        .try_build()
        .map_err(|why| ProviderError::Signature(why.to_string()))?;
    for share in shares {
        let share_sig = KeyViewBuilder::new(share)
            .sign()
            .build()
            .map_err(|why| ProviderError::Signature(why.to_string()))?
            .sign_advance(challenge, false, None)
            .map_err(|why| ProviderError::Signature(why.to_string()))?
            .0;
        let next = {
            let view = SigViewBuilder::new(&acc)
                .threshold()
                .build()
                .map_err(|why| ProviderError::Signature(why.to_string()))?;
            view.add_share(&share_sig)
                .map_err(|why| ProviderError::Signature(why.to_string()))?
        };
        acc = next;
    }
    let combined = {
        let view = SigViewBuilder::new(&acc)
            .threshold()
            .build()
            .map_err(|why| ProviderError::Signature(why.to_string()))?;
        view.combine()
            .map_err(|why| ProviderError::Signature(why.to_string()))?
    };
    Ok(combined)
}

/// the build provider of one recovery-authorized build
///
/// The provider serves the sign consult of the published recovery
/// handle with the combined signature of the shares over the challenge,
/// and plays every other consult through its inner provider.
struct RecoveryProvider {
    /// the provider of every other consult
    inner: PlogProvider,
    /// the threshold shares of the standing tier
    shares: Vec<Multikey>,
    /// the published recovery key bytes the sign hook serves
    recovery_handle: Vec<u8>,
}
impl RecoveryProvider {
    /// the combined signature bytes of one challenge
    fn recovery_signature(&self, challenge: &[u8]) -> Result<Vec<u8>, ProviderError> {
        combined_recovery_signature(&self.shares, challenge).map(|ms| Vec::<u8>::from(&ms))
    }
}

impl CryptoProvider for RecoveryProvider {
    type Check = Check;
    type Error = ProviderError;

    fn hash(&self, data: &[u8], codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.inner.hash(data, codec)
    }

    fn sign(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        if key_handle == self.recovery_handle {
            return self.recovery_signature(challenge);
        }
        self.inner.sign(context, challenge, key_handle)
    }

    fn encapsulate(&self, plaintext: &[u8], public_key: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.inner.encapsulate(plaintext, public_key)
    }

    fn check_decapsulate(
        &self,
        sealed: &[u8],
        expected: &[u8],
        key_handle: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner.check_decapsulate(sealed, expected, key_handle)
    }

    fn check_combined_signature(
        &self,
        signature: &[u8],
        expected_msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner
            .check_combined_signature(signature, expected_msg, public_key)
    }

    fn check_detached_signature(
        &self,
        context: &[u8],
        signature: &[u8],
        msg: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner
            .check_detached_signature(context, signature, msg, public_key)
    }

    fn check_preimage(&self, preimage: &[u8], digest: &[u8]) -> Result<Self::Check, Self::Error> {
        self.inner.check_preimage(preimage, digest)
    }

    fn check_mpcith(&self, inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
        self.inner.check_mpcith(inputs)
    }

    fn prove_possession(
        &self,
        context: &[u8],
        challenge: &[u8],
        key_handle: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        self.inner.prove_possession(context, challenge, key_handle)
    }

    fn check_possession(
        &self,
        context: &[u8],
        proof: &[u8],
        message: &[u8],
        public_key: &[u8],
    ) -> Result<Self::Check, Self::Error> {
        self.inner
            .check_possession(context, proof, message, public_key)
    }
}

/// builds one recovery-authorized entry over the standing lock, without
/// committing it
///
/// The build mirrors the shared build helper over the recovery
/// provider: the proposed state is the committed state over the ops,
/// the recovery provider signs the entry challenge through the combined
/// share signature, and the ring keys serve the sign steps of the
/// publications the build proves.
///
/// # Panics
///
/// Panics when the op application or the build order rejects a fixture
/// the suite treats as well formed.
#[must_use]
#[allow(clippy::too_many_arguments)]
fn recovery_build(
    vlad: &Vlad,
    committed: &Kvp,
    seqno: SeqNo,
    prev: &Multihash,
    lipmaa: &Multihash,
    ops: &[Op],
    shares: &[Multikey],
    recovery_handle: &[u8],
    keys: &[Multikey],
    publications: Vec<provenance_log::entry::Publication>,
) -> Entry {
    let mut proposed = committed.clone();
    for op in ops {
        proposed
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the op of {} applies: {why}", op.path().as_str()));
    }
    // the ring keys ride a signer provider, so their leaf advances
    // carry the persistence the stateful codecs require
    let inner = if keys.is_empty() {
        PlogProvider::new(Purpose::EventAuthorization, Vec::new())
    } else {
        Signer::with_keys(keys.to_vec()).provider(Purpose::EventAuthorization)
    };
    let provider = RecoveryProvider {
        inner,
        shares: shares.to_vec(),
        recovery_handle: recovery_handle.to_vec(),
    };
    let inputs = provenance_log::entry::BuildInputs {
        authorization_lock: (*ENTRY_AUTHORIZATION_LOCK).clone(),
        authorization_signer: recovery_handle.to_vec(),
        publications,
        genesis: false,
    };
    EntryBuilder::new()
        .with_vlad(vlad)
        .with_prev(prev)
        .with_lipmaa(lipmaa)
        .with_seqno(&seqno)
        .with_ops(ops)
        .try_build(committed, &proposed, &provider, &inputs)
        .expect("the recovery-authorized entry builds")
}

/// the digest of one Blake3 preimage in the served 32-octet form
///
/// The provider serves Blake3 at its fixed 32-octet output, so the
/// fixture digest carries the matching framing the preimage check
/// accepts.
#[must_use]
fn served_digest(preimage: &[u8]) -> Multihash {
    let mut builder = MultihashBuilder::new(Codec::Blake3).expect("the hash codec resolves");
    builder.update(preimage);
    builder.output_len(32);
    builder.try_build().expect("the digest builds")
}

/// the entry-authorization lock whose verifier run ends on the
/// preimage check
///
/// The verifier carries a real preimage check over a pushed value pair
/// first, and two pushed detached checks after it, so the replay pass
/// ends at count zero with no check detail, while the acceptance gate
/// still counts two signer paths. The prover repeats the standing
/// absorb and squeeze shape and signs the challenge over the relative
/// name `signer`.
#[must_use]
fn detail_less_lock() -> Multiproof {
    let digest = served_digest(DETAIL_LESS_PREIMAGE);
    common::custom_lock(
        Purpose::EventAuthorization,
        vec![
            common::reference("/proofs/entry"),
            common::bytes_value(b"entry"),
            common::reference("/entry"),
            common::bytes_value(b"sign-message"),
            common::bytes_value(DETAIL_LESS_PREIMAGE),
            common::bytes_value(&Vec::<u8>::from(&digest)),
            common::reference(PRIMARY_PATH),
            common::reference(PRIMARY_PATH),
            common::reference("signer"),
        ],
        vec![
            common::push(1),
            common::push(2),
            common::push(3),
            LockInstruction::Absorb,
            common::push(4),
            LockInstruction::Squeeze,
            LockInstruction::Over,
            LockInstruction::Over,
            common::push(5),
            common::push(6),
            LockInstruction::CheckPreimage,
            common::push(7),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Pop,
            common::push(8),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            common::push(2),
            common::push(3),
            LockInstruction::Absorb,
            common::push(4),
            LockInstruction::Squeeze,
            common::push(9),
            LockInstruction::Sign,
        ],
    )
}

/// the previous and lipmaa links of one mid-log position
fn mid_links(log: &Log, seqno: SeqNo) -> (Multihash, Multihash) {
    let address_at = |target: u64| -> Multihash {
        log.entries
            .values()
            .find(|entry| entry.seqno().as_u64() == target)
            .map_or_else(Multihash::default, |entry| entry.address().clone())
    };
    let prev = address_at(seqno.as_u64() - 1);
    let lipmaa = if seqno.is_lipmaa() {
        address_at(seqno.lipmaa().as_u64())
    } else {
        Multihash::default()
    };
    (prev, lipmaa)
}

/// the sorted sequence numbers of one log
fn seqnos_of(log: &Log) -> Vec<u64> {
    let mut seqnos: Vec<u64> = log
        .entries
        .values()
        .map(|entry| entry.seqno().as_u64())
        .collect();
    seqnos.sort_unstable();
    seqnos
}

// --- the conformance tests ---

/// the empty candidate list rejects with `NoCompetitor`
#[test]
fn an_empty_competition_reports_no_competitor() {
    let (set, _committed, _recovery_public) = opened_site();
    let Genesis { log, .. } = set;
    let rejected = log.resolve_fork(&[]);
    assert!(
        matches!(rejected, Err(Error::Ladder(LadderError::NoCompetitor))),
        "the empty candidate list rejects with no competitor: {rejected:?}",
    );
}

/// candidates that carry different sequence numbers or previous links
/// reject with the disagreement error
#[test]
fn disagreeing_candidates_reject_the_call() {
    let (set, mut committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = set;
    let current = primary_key;
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &current,
        &stateful_key(),
        &opening_ops(),
    );
    // the valid candidate at the next position, and two candidates whose
    // sequence number and previous link differ from it
    let seqno = next_seqno(&log);
    let (prev, lipmaa) = links_of(&log, seqno);
    let mut valid_signer = Signer::new(advanced.clone());
    let (valid, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/branch", b"valid"),
        Vec::new(),
        &mut valid_signer,
    );
    let mut elsewhere_signer = Signer::new(advanced.clone());
    let (elsewhere, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        SeqNo::new(seqno.as_u64() + 1),
        &prev,
        &lipmaa,
        &fork_ops("/fork/branch", b"elsewhere"),
        Vec::new(),
        &mut elsewhere_signer,
    );
    let mut reconnected_signer = Signer::new(advanced);
    let (reconnected, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &Multihash::default(),
        &lipmaa,
        &fork_ops("/fork/branch", b"reconnected"),
        Vec::new(),
        &mut reconnected_signer,
    );
    let rejected_seqno = log.resolve_fork(&[valid.clone(), elsewhere]);
    assert!(
        matches!(
            rejected_seqno,
            Err(Error::Log(LogError::ForkCandidatesDisagree { .. }))
        ),
        "different sequence numbers reject the call: {rejected_seqno:?}",
    );
    let rejected_prev = log.resolve_fork(&[valid, reconnected]);
    assert!(
        matches!(
            rejected_prev,
            Err(Error::Log(LogError::ForkCandidatesDisagree { .. }))
        ),
        "different previous links reject the call: {rejected_prev:?}",
    );
}

/// a fork whose every candidate leaves the list rejects with
/// `ForkUnresolvable`
///
/// Both candidates ride the pristine state of the rotation key, so each
/// consumes leaf zero, the leaf the rotation's publication proof
/// already recorded, and both leave the candidate list.
#[test]
fn a_fork_of_unverifiable_candidates_rejects_unresolvable() {
    let (set, mut committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = set;
    let fresh = stateful_key();
    let _advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &fresh,
        &opening_ops(),
    );
    let seqno = next_seqno(&log);
    let (prev, lipmaa) = links_of(&log, seqno);
    let mut first_signer = Signer::new(fresh.clone());
    let (first, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/two", b"first"),
        Vec::new(),
        &mut first_signer,
    );
    let mut second_signer = Signer::new(fresh.clone());
    let (second, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/three", b"second"),
        Vec::new(),
        &mut second_signer,
    );
    let rejected = log.resolve_fork(&[first, second]);
    assert!(
        matches!(rejected, Err(Error::Log(LogError::ForkUnresolvable { .. }))),
        "no candidate verifies, and the call rejects: {rejected:?}",
    );
}

/// a candidate whose one-time leaf the record already holds leaves the
/// list, and the call resolves over its valid sibling
///
/// The reusing candidate rides the pristine state of the rotation key,
/// so its proof consumes leaf zero, the leaf the publication proof of
/// the rotation consumed. The sibling rides the advanced state of the
/// same key and stays fresh over the seed.
#[test]
fn a_leaf_reuse_drops_one_candidate_and_the_call_continues() {
    let (set, mut committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = set;
    let fresh = stateful_key();
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &fresh,
        &opening_ops(),
    );
    let seqno = next_seqno(&log);
    let (prev, lipmaa) = links_of(&log, seqno);
    let mut reusing_signer = Signer::new(fresh.clone());
    let (reusing, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/branch", b"reusing"),
        Vec::new(),
        &mut reusing_signer,
    );
    let mut valid_signer = Signer::new(advanced);
    let (valid, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/branch", b"valid"),
        Vec::new(),
        &mut valid_signer,
    );
    let dropped_last = log.resolve_fork(&[reusing.clone(), valid.clone()]);
    assert!(
        matches!(dropped_last, Ok(1)),
        "the valid candidate wins at index one: {dropped_last:?}",
    );
    let dropped_first = log.resolve_fork(&[valid, reusing]);
    assert!(
        matches!(dropped_first, Ok(0)),
        "the valid candidate wins as first: {dropped_first:?}",
    );
}

/// a second call with the same candidates reports the same winner
///
/// Two candidates from clones of the same signer state carry the same
/// rung record: the same count, class, declared key, and one-time leaf,
/// so the full tie keeps the candidate the call gave first.
#[test]
fn a_second_resolve_call_reports_the_same_winner() {
    let (set, mut committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = set;
    let fresh = stateful_key();
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &fresh,
        &opening_ops(),
    );
    let seqno = next_seqno(&log);
    let (prev, lipmaa) = links_of(&log, seqno);
    let mut first_signer = Signer::new(advanced.clone());
    let (first, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/first", b"first"),
        Vec::new(),
        &mut first_signer,
    );
    let mut second_signer = Signer::new(advanced);
    let (second, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/second", b"second"),
        Vec::new(),
        &mut second_signer,
    );
    let first_call = log.resolve_fork(&[first.clone(), second.clone()]);
    let second_call = log.resolve_fork(&[second, first]);
    assert!(
        matches!(
            (&first_call, &second_call),
            (Ok(left), Ok(right)) if left == right
        ),
        "the same rung record resolves to the same winner: {first_call:?} \
         then {second_call:?}",
    );
    assert!(
        matches!(first_call, Ok(0)),
        "the full tie keeps the first candidate: {first_call:?}",
    );
}

/// a recovery proof passes at count zero and outranks a primary proof
/// at the count rung, whatever order the call gives the candidates
#[test]
fn a_recovery_proof_outranks_a_primary_proof_at_the_count_rung() {
    let (set, mut committed, recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        recovery_shares,
        ..
    } = set;
    let shares: Vec<Multikey> = recovery_shares
        .into_iter()
        .take(RECOVERY_THRESHOLD)
        .collect();
    let fresh = stateful_key();
    let primary_state = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &fresh,
        &opening_ops(),
    );
    let seqno = next_seqno(&log);
    let (prev, lipmaa) = links_of(&log, seqno);
    let mut primary_signer = Signer::new(primary_state);
    let (primary, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/branch", b"primary"),
        Vec::new(),
        &mut primary_signer,
    );
    let recovery = recovery_build(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &fork_ops("/fork/branch", b"recovery"),
        &shares,
        &recovery_public,
        &[],
        Vec::new(),
    );
    let later = log.resolve_fork(&[primary.clone(), recovery.clone()]);
    assert!(
        matches!(later, Ok(1)),
        "the recovery proof wins at index one: {later:?}",
    );
    let earlier = log.resolve_fork(&[recovery, primary]);
    assert!(
        matches!(earlier, Ok(0)),
        "the recovery proof wins as first: {earlier:?}",
    );
}

/// a threshold-class proof outranks a single-signer proof at the same
/// check count, over the public ladder API
///
/// The class rung and the key rung rank only at equal counts, so the
/// test builds the candidates directly and calls `select_winner`.
#[test]
fn a_threshold_class_outranks_a_single_signer_at_the_same_count() {
    let record = OneTimePairs::new();
    let single = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: vec![0xAA_u8, 0xEE, 0x04],
        state_position: None,
    };
    let threshold = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::Threshold,
        declared_key: vec![0x11_u8, 0x42, 0x08],
        state_position: None,
    };
    let later = select_winner(&[single.clone(), threshold.clone()], &record);
    assert!(
        matches!(later, Ok(1)),
        "the threshold class wins over the single-signer class: {later:?}",
    );
    let earlier = select_winner(&[threshold, single], &record);
    assert!(
        matches!(earlier, Ok(0)),
        "the threshold class wins as first: {earlier:?}",
    );
}

/// the canonically lower declared key wins at the key rung, over the
/// public ladder API
#[test]
fn a_lower_declared_key_outranks_at_the_key_rung() {
    let record = OneTimePairs::new();
    let high = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: vec![0xF0_u8, 0x0D, 0x00],
        state_position: None,
    };
    let low = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: vec![0x0F_u8, 0x0D, 0x00],
        state_position: None,
    };
    let later = select_winner(&[high.clone(), low.clone()], &record);
    assert!(
        matches!(later, Ok(1)),
        "the lower declared key wins at index one: {later:?}",
    );
    let earlier = select_winner(&[low, high], &record);
    assert!(
        matches!(earlier, Ok(0)),
        "the lower declared key wins as first: {earlier:?}",
    );
}

/// the later one-time leaf wins at the leaf rung, over the public
/// ladder API
///
/// The two candidates share the count, the class, and the declared key,
/// and stay fresh over the empty record, so the leaf rung ranks them.
#[test]
fn a_later_leaf_outranks_at_the_leaf_rung() {
    let record = OneTimePairs::new();
    let earlier_leaf = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: vec![0xBE_u8, 0xEF, 0x05],
        state_position: Some(1),
    };
    let later_leaf = Candidate {
        check_count: CheckCount::new(1),
        scheme_class: SchemeClass::SingleSigner,
        declared_key: vec![0xBE_u8, 0xEF, 0x05],
        state_position: Some(2),
    };
    let later = select_winner(&[earlier_leaf.clone(), later_leaf.clone()], &record);
    assert!(
        matches!(later, Ok(1)),
        "the later leaf wins at index one: {later:?}",
    );
    let earlier = select_winner(&[later_leaf, earlier_leaf], &record);
    assert!(
        matches!(earlier, Ok(0)),
        "the later leaf wins as first: {earlier:?}",
    );
}

/// a replacement that loses the ladder leaves the log and its record
/// unchanged
///
/// The competitor carries no ops and rides a clone of the pristine
/// primary state the appended entry rode, so both carry the same rung
/// record and the full tie keeps the own entry.
#[test]
fn a_losing_replacement_leaves_the_log_unchanged() {
    let (set, mut committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = set;
    let seqno = next_seqno(&log);
    let (prev, lipmaa) = links_of(&log, seqno);
    let mut competitor_signer = Signer::new(primary_key.clone());
    let (competitor, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &[],
        Vec::new(),
        &mut competitor_signer,
    );
    let mut opener = Signer::new(primary_key);
    let _appended = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &opening_ops(),
        Vec::new(),
        &mut opener,
    );
    let before = log.clone();
    let record_before = log.consumed_one_time.clone();
    let replaced = log
        .try_replace(&competitor)
        .expect("the replace call of a valid tie succeeds");
    assert!(
        !replaced,
        "the log's own entry wins the tie and keeps the log",
    );
    assert_eq!(log, before, "the entries and links of the log stay");
    assert_eq!(
        log.consumed_one_time, record_before,
        "the committed record stays",
    );
}

/// a winning replacement takes its position and discards every later
/// entry, and the site record keeps the leaf the discarded entry spent
///
/// The log carries three rotations, and the recovery replacement wins
/// the count rung at position two, so the entry after it discards with
/// the replaced entry.
#[test]
fn a_winning_replacement_discards_the_later_entries() {
    let (set, mut committed, recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        recovery_shares,
        ..
    } = set;
    let shares: Vec<Multikey> = recovery_shares
        .into_iter()
        .take(RECOVERY_THRESHOLD)
        .collect();
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &stateful_key(),
        &opening_ops(),
    );
    let committed_one = committed.clone();
    let fresh_two = stateful_key();
    let advanced_two = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &advanced,
        &fresh_two,
        &fork_ops("/fork/leaf2", b"two"),
    );
    let _advanced_three = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &advanced_two,
        &stateful_key(),
        &fork_ops("/fork/leaf3", b"three"),
    );
    let (prev_two, lipmaa_two) = mid_links(&log, SeqNo::new(2));
    let recovery = recovery_build(
        &vlad,
        &committed_one,
        SeqNo::new(2),
        &prev_two,
        &lipmaa_two,
        &[],
        &shares,
        &recovery_public,
        &[],
        Vec::new(),
    );
    let replaced = log
        .try_replace(&recovery)
        .expect("the replacement call of a valid winner succeeds");
    assert!(replaced, "the recovery proof wins the count rung");
    assert_eq!(
        seqnos_of(&log),
        vec![0, 1, 2],
        "the replacement takes its position and discards the later entry",
    );
    assert_eq!(
        log.head,
        recovery.address().clone(),
        "the head link advances to the replacement",
    );
    let record = OneTimePairs::parse(&log.consumed_one_time).expect("the record parses");
    let discarded_leaf = record
        .positions(&public_bytes(&fresh_two))
        .is_some_and(|consumed| consumed.contains(&1));
    assert!(
        discarded_leaf,
        "the record keeps the leaf the discarded entry spent",
    );
    for walked in log.verify() {
        walked.expect("the log walks after the replacement");
    }
}

/// a recovery replacement at position ten discards the entry after it,
/// over a deep log of ten rotations
#[test]
fn a_recovery_replacement_discards_the_entry_at_position_ten() {
    let (set, mut committed, recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        recovery_shares,
        ..
    } = set;
    let shares: Vec<Multikey> = recovery_shares
        .into_iter()
        .take(RECOVERY_THRESHOLD)
        .collect();
    // one snapshot of the committed state before every append, with the
    // genesis state first
    let mut snapshots: Vec<Kvp> = Vec::from([committed.clone()]);
    let mut current = primary_key;
    for round in 1..=10_u64 {
        let round_ops = if round == 1 {
            opening_ops()
        } else {
            fork_ops(&format!("/fork/leaf{round}"), round.to_string().as_bytes())
        };
        current = rotate_log(
            &mut log,
            &vlad,
            &mut committed,
            &current,
            &stateful_key(),
            &round_ops,
        );
        snapshots.push(committed.clone());
    }
    let (prev_ten, lipmaa_ten) = mid_links(&log, SeqNo::new(10));
    let recovery = recovery_build(
        &vlad,
        &snapshots[9],
        SeqNo::new(10),
        &prev_ten,
        &lipmaa_ten,
        &[],
        &shares,
        &recovery_public,
        &[],
        Vec::new(),
    );
    let replaced = log
        .try_replace(&recovery)
        .expect("the replacement call of a valid winner succeeds");
    assert!(replaced, "the recovery proof wins the count rung");
    assert_eq!(
        seqnos_of(&log),
        (0..=10_u64).collect::<Vec<u64>>(),
        "the entry after the replaced position discards with it",
    );
    assert_eq!(
        log.head,
        recovery.address().clone(),
        "the head link advances to the recovery replacement",
    );
    for walked in log.verify() {
        walked.expect("the log walks after the replacement");
    }
}

/// a competing entry at the genesis sequence number rejects the
/// replacement call
#[test]
fn a_genesis_replacement_rejects() {
    let (set, _committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        genesis_entry,
        ..
    } = set;
    let rejected = log.try_replace(&genesis_entry);
    assert!(
        matches!(rejected, Err(Error::Log(LogError::GenesisReplacement))),
        "no competitor trades the genesis entry away: {rejected:?}",
    );
}

/// a discarded entry cannot enter the log again
///
/// A recovery replacement at position two re-publishes the rotation key
/// the replaced entry published, so the state through the replacement
/// matches the state the discarded entry rode. The re-append of the
/// exact discarded entry fails the chain check over its stale previous
/// link, and the re-entry of a fresh copy at the leaf the discarded
/// entry spent fails the one-time leaf rule.
#[test]
fn a_discarded_entry_cannot_re_enter_the_log() {
    let (set, mut committed, recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        recovery_shares,
        ..
    } = set;
    let shares: Vec<Multikey> = recovery_shares
        .into_iter()
        .take(RECOVERY_THRESHOLD)
        .collect();
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &stateful_key(),
        &opening_ops(),
    );
    let committed_one = committed.clone();
    let fresh_two = stateful_key();
    let advanced_two = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &advanced,
        &fresh_two,
        &fork_ops("/fork/leaf2", b"two"),
    );
    let mut rider = Signer::new(advanced_two.clone());
    let discarded = append_entry(
        &mut log,
        &vlad,
        &mut committed,
        &fork_ops("/fork/leaf3", b"three"),
        Vec::new(),
        &mut rider,
    );
    // the replacement rebinding the primary path to the rotation key
    // the replaced entry published, and no value ops beyond it
    let mut replacement_ops = fork_ops("/fork/leaf2", b"recovery");
    replacement_ops.push(file_op(
        PRIMARY_PATH,
        Value::Data(public_bytes(&fresh_two)),
        &leaf_lock(),
    ));
    let (prev_two, lipmaa_two) = mid_links(&log, SeqNo::new(2));
    let recovery = recovery_build(
        &vlad,
        &committed_one,
        SeqNo::new(2),
        &prev_two,
        &lipmaa_two,
        &replacement_ops,
        &shares,
        &recovery_public,
        std::slice::from_ref(&fresh_two),
        Vec::from([publication(PRIMARY_PATH, &fresh_two)]),
    );
    let replaced = log
        .try_replace(&recovery)
        .expect("the replacement call of a valid winner succeeds");
    assert!(replaced, "the recovery proof wins the count rung");
    assert_eq!(
        seqnos_of(&log),
        vec![0, 1, 2],
        "the replacement discards the entry after its position",
    );
    // the exact discarded entry rides the previous link of the replaced
    // entry, so the chain check fires first
    let stale = log.try_append(&discarded);
    assert!(
        matches!(stale, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the exact discarded entry fails the chain check: {stale:?}",
    );
    // a fresh copy corrects the previous link over the state the
    // replacement replayed, and its proof consumes the leaf the
    // discarded entry spent, so the leaf rule fires
    let (prev_again, lipmaa_again) = mid_links(&log, SeqNo::new(3));
    let mut cloner = Signer::new(advanced_two);
    let (fresh_copy, _proposed) = build_appended_entry(
        &vlad,
        &committed_two_of(&log, &committed_one),
        SeqNo::new(3),
        &prev_again,
        &lipmaa_again,
        &[],
        Vec::new(),
        &mut cloner,
    );
    let reused = log.try_append(&fresh_copy);
    assert!(
        matches!(reused, Err(Error::Eval(EvalError::Provider { .. }))),
        "the fresh copy fails the one-time leaf rule: {reused:?}",
    );
}

/// the committed state through the replacement of one log
///
/// The replacement of the fixture carries the value ops of the replaced
/// entry, so the committed state through position two folds the state
/// through entry one over the replacement's ops.
fn committed_two_of(log: &Log, committed_one: &Kvp) -> Kvp {
    let mut folded = committed_one.clone();
    let replacement = log
        .entries
        .values()
        .find(|entry| entry.seqno().as_u64() == 2)
        .expect("the replacement sits at position two");
    for op in replacement.ops() {
        folded
            .apply_op(op)
            .unwrap_or_else(|why| panic!("the replayed op of the replacement applies: {why}"));
    }
    folded
}

/// an entry whose authorization pass ends without a check detail
/// rejects the append
///
/// The fixture rebinds `/entry` to a lock whose verifier ends on a
/// preimage check, so the pass holds count zero with no check detail,
/// and the append rejects.
#[test]
fn an_entry_authorized_without_check_detail_rejects() {
    let (set, mut committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = set;
    let lock = detail_less_lock();
    let fresh = stateful_key();
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &fresh,
        &[entry_op(&address_of(&lock))],
    );
    let seqno = next_seqno(&log);
    let (prev, lipmaa) = links_of(&log, seqno);
    let mut rider = Signer::new(advanced);
    let inputs = common::inputs_over(lock, rider.public(), Vec::new());
    let (entry, _proposed) = build_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &lipmaa,
        &[],
        &inputs,
        &mut rider,
    );
    let rejected = log.try_append(&entry);
    assert!(
        matches!(
            rejected,
            Err(Error::Log(LogError::AuthorizationDetailMissing { .. }))
        ),
        "the preimage pass carries no detail and rejects the entry: \
         {rejected:?}",
    );
}

/// a lipmaa link at a plain position rejects the append
///
/// Position three is a plain position of the lipmaa rules, so its wire
/// link must carry the null multihash, and a linked candidate rejects.
#[test]
fn a_lipmaa_link_at_a_plain_position_rejects() {
    let (set, mut committed, _recovery_public) = opened_site();
    let Genesis {
        mut log,
        vlad,
        primary_key,
        ..
    } = set;
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &primary_key,
        &stateful_key(),
        &opening_ops(),
    );
    let advanced = rotate_log(
        &mut log,
        &vlad,
        &mut committed,
        &advanced,
        &stateful_key(),
        &fork_ops("/fork/leaf2", b"two"),
    );
    let seqno = next_seqno(&log);
    assert!(
        !seqno.is_lipmaa(),
        "the fixture rides the plain position of the lipmaa rules",
    );
    let (prev, _plain) = links_of(&log, seqno);
    let mut rider = Signer::new(advanced);
    let (entry, _proposed) = build_appended_entry(
        &vlad,
        &committed,
        seqno,
        &prev,
        &prev,
        &fork_ops("/fork/branch", b"linked"),
        Vec::new(),
        &mut rider,
    );
    let rejected = log.try_append(&entry);
    assert!(
        matches!(
            rejected,
            Err(Error::Log(LogError::UnexpectedLipmaaLink { seqno: 3 }))
        ),
        "a lipmaa link at a plain position rejects the entry: {rejected:?}",
    );
}
