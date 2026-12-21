// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the verification flows
//!
//! The suite covers the standing root binding over appended entries and
//! the reported check counts, a foreign signer's rejection, the entry
//! proof erasure, the canonical proof order, key replacement, the root
//! binding that takes effect for the following entries, the published
//! proof names of the genesis entry, the concurrent verification of one
//! log, the entry links, the wire version patch, the direct run of a
//! prover-less lock, the SHA3-512 sigil run of the entry context, the
//! unresolved `signer` reference of a direct prover run, and the
//! full-set rebind of an out-of-set verifier guard.

#[path = "common/mod.rs"]
mod common;

use common::{
    NullProvider, Signer, Site, append_entry_over, append_site_entry, build_entry, bytes_value,
    custom_lock, custom_verifier, data_op, links_of, ml_dsa_key_of, next_seqno, public_bytes, push,
    reference, stage_appended_entry, standing_inputs, stateful_key, value_op,
};
use multi_hash::Multihash;
use multi_proof::{Builder, Context as _, FullSet, PublicValue, Stack};
use multi_trait::EncodeInto as _;
use multi_transcript::{Instruction, TranscriptRole, ValueIndex};
use provenance_log::context::{EntryContext, EvalError, EvalOutcome};
use provenance_log::engine::LockInstruction;
use provenance_log::entry::BuildInputs;
use provenance_log::entry::canonical_address;
use provenance_log::error::{EntryError, Error, LogError, ProposalError};
use provenance_log::lock::{LockBinding, ProofName};
use provenance_log::node::LockAddress;
use provenance_log::pairs::Kvp;
use provenance_log::proof::{Family, Multiproof, Purpose};
use provenance_log::proposal::gate;
use provenance_log::types::{CheckCount, SeqNo, Version};
use provenance_log::value::Value;
use provenance_log::{Entry, Key, PlogEngine};

#[test]
fn a_site_log_verifies_and_reports_its_flows() {
    let mut site = Site::new();
    let bindings = vec![site.root_binding.clone()];
    let entry = append_site_entry(
        &mut site,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        bindings,
        Vec::new(),
    );
    // every check of the standing root binding rides its first check,
    // and the first check of the site lock passes
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(0)],
        "the site root binding checks first and passes first",
    );
    // the last item carries the appended entry, the state its ops leave,
    // and the one-time positions its runs consumed
    let mut items: Vec<_> = site.log.verify().collect();
    assert_eq!(items.len(), 2);
    let last = items
        .pop()
        .expect("two entries")
        .expect("the second entry verifies");
    assert_eq!(last.entry, entry, "the last item is the appended entry");
    assert_eq!(
        last.state
            .get_value(&"/notes/hello".try_into().expect("the path parses")),
        Some(&Value::Str(String::from("hello"))),
        "the state carries the op",
    );
    // the site keys carry no one-time leaves, so the runs of the site
    // consume nothing
    assert!(
        last.consumed.is_empty(),
        "no one-time leaf rides a stateless signer",
    );
    // the entry carries exactly its root binding, and the binding lock
    // is the lock the site bound at the ceremony
    assert_eq!(entry.locks().len(), 1);
    let entry_lock = LockAddress::of_lock(entry.locks()[0].lock()).expect("the lock digests");
    let site_lock = LockAddress::of_lock(&site.root_lock).expect("the site lock digests");
    assert_eq!(entry_lock, site_lock, "the entry carries the site lock");
}

#[test]
fn a_foreign_signer_rejects_the_append() {
    let mut site = Site::new();
    let committed = site.committed.clone();
    // the staged entry signs under a foreign key, and the root binding
    // lock checks the committed site key, so the replay rejects
    let mut foreign = Signer::new(stateful_key());
    let site_governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&foreign, site_governing.clone(), site_governing);
    let entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &committed,
        &[],
        &inputs,
        &mut foreign,
    );
    let before = site.log.entries.len();
    let rejected = site.log.try_append(&entry);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the foreign signature rejects at replay: {rejected:?}",
    );
    assert_eq!(site.log.entries.len(), before, "the log stayed unchanged");
    // the direct verifier run over the root binding lock with a provider
    // that holds no key keeps the foreign proof from any passing check
    let mut stack = Stack::new();
    let run = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        &entry,
        &site.root_lock,
        &provenance_log::provider::PlogProvider::new(Purpose::EventAuthorization, Vec::new()),
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    // the foreign signature rides a codec the committed key pairs not,
    // and the provider reports the pairing before any check passes
    assert!(
        matches!(&run, Err(EvalError::Provider { .. })),
        "the foreign proof passes no check: {run:?}",
    );
}

#[test]
fn the_erased_entry_proof_rejects_the_append() {
    let mut site = Site::new();
    // the staged entry rides the next sequence number without
    // committing, so the replay of the erased variant is the caller's
    // decision
    let site_governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&site.signer, site_governing.clone(), site_governing);
    let entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &inputs,
        &mut site.signer,
    );
    assert!(
        entry.proof(&ProofName::entry()).is_some(),
        "the proof carries"
    );
    // the erased wire drops the entry proof from the proofs map, and the
    // decode of the erased wire loses the entry proof alone
    let erased = entry.encode_without_proof(Some(&ProofName::entry()));
    let decoded = Entry::try_from(erased.as_slice()).expect("the erased wire decodes");
    assert!(
        decoded.proof(&ProofName::entry()).is_none(),
        "the proof erased",
    );
    assert_eq!(
        decoded.proof_names().count(),
        0,
        "the entry carried one proof alone",
    );
    // the exact-proofs rule of the gate rejects the missing entry proof
    let rejected = gate(&decoded, &site.committed, &[site.root_binding.clone()]);
    assert!(
        matches!(
            &rejected,
            Err(Error::Proposal(ProposalError::MissingProof { name }))
                if name == "entry",
        ),
        "the erased proof rejects at the gate: {rejected:?}",
    );
    // and the replay of the log over the erased entry rejects: the
    // verifier transcript reads `/proofs/entry` from an empty proof map
    let rejected = site.log.try_append(&decoded);
    assert!(rejected.is_err(), "the erased entry rejects: {rejected:?}");
}

#[test]
fn the_wire_rejects_an_out_of_order_proof_list() {
    let mut site = Site::new();
    // one entry with the entry proof and one possession proof: the map
    // carries the names in ascending order
    let fresh = ml_dsa_key_of(33);
    let fresh_public = public_bytes(&fresh);
    site.signer.add_key(fresh);
    let bindings = vec![site.root_binding.clone()];
    let entry = append_site_entry(
        &mut site,
        &[data_op("/keys/relay", &fresh_public)],
        bindings,
        Vec::from([Some(fresh_public)]),
    );
    let names: Vec<&str> = entry.proof_names().map(ProofName::as_str).collect();
    assert_eq!(
        names,
        vec!["entry", "op/0/possession"],
        "the ascending map order",
    );
    // the canonical wire digests into the address, and one replay of the
    // wire decodes to the same entry bytes
    let canonical = entry.encode_canonical();
    let replayed = Entry::try_from(canonical.as_slice()).expect("the canonical wire decodes");
    assert_eq!(replayed, entry);
    assert_eq!(
        canonical_address(&canonical).expect("the address digests"),
        *entry.address(),
        "the address digests the canonical bytes",
    );
    // the same two proofs in one reversed wire list reject with the
    // unordered-proofs rule: the wire order is canonical
    let proofs: Vec<(&ProofName, &[u8])> = entry.proofs().collect();
    let mut reversed = entry.encode_body();
    reversed.extend(
        u64::try_from(proofs.len())
            .expect("the count fits")
            .encode_into(),
    );
    for (name, bytes) in proofs.iter().rev() {
        reversed.extend(
            u64::try_from(name.as_str().len())
                .expect("the name length fits")
                .encode_into(),
        );
        reversed.extend_from_slice(name.as_str().as_bytes());
        reversed.extend(
            u64::try_from(bytes.len())
                .expect("the byte length fits")
                .encode_into(),
        );
        reversed.extend_from_slice(bytes);
    }
    let rejected = Entry::try_from(reversed.as_slice());
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::UnorderedProofs))),
        "the reversed proof list rejects: {rejected:?}",
    );
}

#[test]
fn key_replacement_publishes_and_keeps_the_standing_authorization() {
    let mut site = Site::new();
    let fresh = ml_dsa_key_of(33);
    let fresh_public = public_bytes(&fresh);
    // the signer admits the fresh key, so the build proves the
    // possession of the key it publishes
    site.signer.add_key(fresh);
    let bindings = vec![site.root_binding.clone()];
    let _appended = append_site_entry(
        &mut site,
        &[data_op("/keys/primary", &fresh_public.clone())],
        bindings,
        Vec::from([Some(fresh_public.clone())]),
    );
    assert_eq!(
        site.committed
            .get_value(&"/keys/primary".try_into().expect("the path parses")),
        Some(&Value::Data(fresh_public)),
        "the committed primary holds the replacement",
    );
    // a signature of a key the root binding lock knows not fails every
    // check of the verifier, so its append rejects
    let outsider = Signer::new(stateful_key());
    let site_governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&outsider, site_governing.clone(), site_governing);
    let mut staging = Signer::new(outsider.key().clone());
    let rejected_entry = stage_appended_entry(
        &site.log,
        &site.vlad,
        &site.committed,
        &[],
        &inputs,
        &mut staging,
    );
    let rejected = site.log.try_append(&rejected_entry);
    assert!(
        matches!(&rejected, Err(Error::Log(LogError::VerifyFailed { .. }))),
        "the unpublished key's signature rejects: {rejected:?}",
    );
    // the standing authorization of the root binding rides the fixed
    // key bytes the lock carries, so the next appends sign under the
    // site signer's first member over the replaced primary
    let bindings = vec![site.root_binding.clone()];
    let _next = append_site_entry(
        &mut site,
        &[value_op("/notes/after", Value::Str(String::from("after")))],
        bindings,
        Vec::new(),
    );
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(counts, vec![CheckCount::new(0); 3], "the appends verify");
}

/// the event-authorization lock whose two checks read the recovery key
/// first and the primary key second
///
/// The verifier folds the entry proof and the message into the squeeze
/// label the way the standing locks do, copies the challenge for both
/// checks, and checks the detached signature against the state key the
/// reference names. The prover repeats the fold and the squeeze and
/// signs with the key the relative name `signer` names.
#[must_use]
fn two_path_lock() -> Multiproof {
    custom_lock(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/recovery"),
            reference("/keys/primary"),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            LockInstruction::Over,
            LockInstruction::Over,
            push(5),
            LockInstruction::CheckDetachedSignature,
            LockInstruction::Pop,
            push(6),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(7),
            LockInstruction::Sign,
        ],
    )
}

#[test]
fn a_new_root_binding_takes_effect_for_the_following_entries() {
    // the first entry swaps the root binding to the two-path lock and
    // publishes the fresh recovery key, under the genesis root binding
    let mut site = Site::new();
    let fresh_recovery = ml_dsa_key_of(44);
    let fresh_recovery_public = public_bytes(&fresh_recovery);
    site.signer.add_key(fresh_recovery.clone());
    let two_path = two_path_lock();
    let bindings =
        vec![LockBinding::new(Key::default(), two_path.clone()).expect("the root binds")];
    let _swap = append_site_entry(
        &mut site,
        &[data_op("/keys/recovery", &fresh_recovery_public)],
        bindings,
        Vec::from([Some(fresh_recovery_public)]),
    );
    // the swap-entry itself still rides the genesis root binding: one
    // lock, first check, count zero
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![CheckCount::new(0), CheckCount::new(0)],
        "the swap entry rides the genesis root binding",
    );
    // the next entry signs under the primary, whose check the two-path
    // lock reads second: the pass counts the failed first check
    let mut primary = Signer::with_keys(vec![site.signer.key().clone()]);
    let site_governing =
        vec![LockBinding::new(Key::default(), two_path.clone()).expect("the root binds")];
    let inputs = BuildInputs {
        authorization_lock: two_path.clone(),
        authorization_signer: public_bytes(primary.key()),
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        genesis: false,
    };
    let _primary_entry = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &inputs,
        &mut primary,
    );
    // the next entry signs under the fresh recovery, whose check the
    // two-path lock reads first
    let mut recovery = Signer::with_keys(vec![fresh_recovery.clone()]);
    let site_governing =
        vec![LockBinding::new(Key::default(), two_path.clone()).expect("the root binds")];
    let inputs = BuildInputs {
        authorization_lock: two_path,
        authorization_signer: public_bytes(&fresh_recovery),
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        genesis: false,
    };
    let _recovered_entry = append_entry_over(
        &mut site.log,
        &site.vlad,
        &mut site.committed,
        &[],
        &inputs,
        &mut recovery,
    );
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    assert_eq!(
        counts,
        vec![
            CheckCount::new(0),
            CheckCount::new(0),
            CheckCount::new(1),
            CheckCount::new(0),
        ],
        "the two-path lock orders the check counts over the state keys",
    );
}

#[test]
fn the_genesis_entry_carries_exactly_its_published_proofs() {
    let site = Site::new();
    // the genesis runs the VLAD's genesis lock, whose root binding the
    // entry carries at `/`, and the possession proofs of the published
    // keys
    assert!(site.log.entries[&site.log.foot].is_genesis());
    let genesis = &site.log.entries[&site.log.foot];
    assert_eq!(genesis.locks().len(), 1);
    assert_eq!(
        genesis.locks()[0].lock().encode(),
        site.root_lock.encode(),
        "the genesis carries the root binding of the genesis lock",
    );
    let names: Vec<&str> = genesis.proof_names().map(ProofName::as_str).collect();
    assert_eq!(
        names,
        vec!["entry", "op/0/possession", "op/1/possession"],
        "the possession proofs of the published keys ride their op indices",
    );
    // the root binding of the genesis entry is the genesis lock the VLAD
    // carries as its message: the compare the gate holds a genesis
    // binding list to
    assert_eq!(
        genesis.locks()[0].path(),
        &Key::default(),
        "the binding rides the root path",
    );
    // and the committed state publishes both keys
    assert!(
        site.committed
            .get_value(&"/keys/primary".try_into().expect("the path parses"))
            .is_some(),
    );
    assert!(
        site.committed
            .get_value(&"/keys/recovery".try_into().expect("the path parses"))
            .is_some(),
    );
}

#[test]
fn the_concurrent_verification_of_one_log_is_deterministic() {
    let site = Site::new();
    let counts: Vec<CheckCount> = site
        .log
        .verify()
        .map(|item| item.expect("the log verifies").count)
        .collect();
    let shared = std::sync::Arc::new(site.log);
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let log = std::sync::Arc::clone(&shared);
            std::thread::spawn(move || {
                log.verify()
                    .map(|item| item.expect("the concurrent pass verifies").count)
                    .collect::<Vec<CheckCount>>()
            })
        })
        .collect();
    for handle in handles {
        assert_eq!(
            handle.join().expect("the thread runs"),
            counts,
            "every concurrent pass agrees",
        );
    }
}

#[test]
fn an_appended_entry_links_the_head_and_advances_it() {
    let site = Site::new();
    let seqno = next_seqno(&site.log);
    let links = links_of(&site.log, seqno);
    let prev_wire = Vec::from(&links.0);
    let lipmaa_wire = Vec::from(&links.1);
    let null_wire = Vec::from(&Multihash::default());
    let governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&site.signer, governing.clone(), governing);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        seqno,
        &links.0,
        &links.1,
        &[value_op("/notes/hello", Value::Str(String::from("hello")))],
        &inputs,
        &mut site.signer.clone(),
    );
    // the previous link is the head of the log before the append
    assert_eq!(entry.prev_bytes(), prev_wire.as_slice(), "the head link");
    // the lipmaa link rides the lipmaa position of the sequence number,
    // and stays null elsewhere
    if seqno.is_lipmaa() {
        assert_eq!(entry.lipmaa_bytes(), lipmaa_wire.as_slice(), "the backlink");
    } else {
        assert_eq!(entry.lipmaa_bytes(), null_wire.as_slice(), "the null link");
    }
    let mut log = site.log;
    log.try_append(&entry).expect("the entry appends");
    assert_eq!(log.head, *entry.address(), "the head advanced");
    assert_eq!(&log.foot, log.iter().next().expect("one entry").address());
}

#[test]
fn the_wire_version_patch_of_one_entry_rejects() {
    let site = Site::new();
    let governing = vec![site.root_binding.clone()];
    let inputs = standing_inputs(&site.signer, governing.clone(), governing);
    let (entry, _proposed) = build_entry(
        &site.vlad,
        &site.committed,
        SeqNo::FIRST,
        &Multihash::default(),
        &Multihash::default(),
        &[],
        &inputs,
        &mut site.signer.clone(),
    );
    assert_eq!(entry.version(), Version::CURRENT);
    // the version field of the wire sits behind the two-byte sigil
    // varuint of 0x1209, so one patched byte makes an unsupported version
    let mut wired = entry.encode_canonical();
    wired[2] = 2;
    let rejected = Entry::try_from(wired.as_slice());
    assert!(
        matches!(rejected, Err(Error::Entry(EntryError::InvalidVersion(2)))),
        "the patched version rejects: {rejected:?}",
    );
}

#[test]
fn a_lock_without_a_prover_rejects_the_proof_run() {
    let mut site = Site::new();
    // the verifier-only container is a valid lock: the direct verifier
    // run over the genesis entry checks the proof at the committed
    // state key and passes
    let lock = custom_verifier(
        Purpose::EventAuthorization,
        vec![
            reference("/proofs/entry"),
            bytes_value(b"entry"),
            reference("/entry"),
            bytes_value(b"sign-message"),
            reference("/keys/primary"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::Absorb,
            push(4),
            LockInstruction::Squeeze,
            push(5),
            LockInstruction::CheckDetachedSignature,
        ],
    );
    let genesis = &site.log.entries[&site.log.foot];
    let committed = site.committed.clone();
    let provider = site.signer.provider(Purpose::EventAuthorization);
    let mut stack = Stack::new();
    let checked = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        genesis,
        &lock,
        &provider,
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    // the check passes at its first check, and the pass rides the
    // detail of the check: read the count over the full pass
    let checked = checked.expect("the verifier-only lock verifies");
    let EvalOutcome::Verified(pass) = checked else {
        panic!("the verifier-only lock verifies: {checked:?}");
    };
    assert_eq!(
        pass.map(|item| item.count),
        Some(CheckCount::new(0)),
        "the verifier-only lock is a valid checking container",
    );
    // the proof run of the same container rejects: the container carries
    // no prover transcript, and the named error reports it
    let mut stack = Stack::new();
    let failed = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        genesis,
        &lock,
        &provider,
        TranscriptRole::Prover,
        Some(public_bytes(site.signer.key())),
    )
    .and_then(|mut context| context.evaluate());
    assert!(
        matches!(failed, Err(EvalError::MissingProver)),
        "the empty prover transcript rejects the proof run: {failed:?}",
    );
    // and the build over the same container rejects at its authorization
    // run, before the seal
    let site_governing = vec![site.root_binding.clone()];
    let inputs = BuildInputs {
        authorization_lock: lock,
        authorization_signer: site.signer.public(),
        bindings: site_governing.clone(),
        governing: site_governing,
        op_signers: Vec::new(),
        change_signers: std::collections::BTreeMap::new(),
        genesis: false,
    };
    drop(provider);
    site.signer.absorb();
    let staging_signer = Signer::new(site.signer.key().clone());
    let rejected = provenance_log::entry::Builder::new()
        .with_vlad(&site.vlad)
        .with_prev(&Multihash::default())
        .with_lipmaa(&Multihash::default())
        .with_seqno(&SeqNo::FIRST)
        .with_ops(&[])
        .try_build(
            &committed,
            &committed,
            &staging_signer.provider(Purpose::EventAuthorization),
            &inputs,
        );
    // the staging provider holds the site key, whose handle the caller
    // carries into the run: the rejection stays the prover shape
    drop(staging_signer);
    assert!(
        matches!(&rejected, Err(Error::Eval(EvalError::MissingProver))),
        "the build over the prover-less lock rejects: {rejected:?}",
    );
}

/// the provider that passes every check, and its verdict
///
/// The check-answer provider of the SHA3-512 sigil run of the default
/// build: the one plain check of the verifier transcript passes, so the
/// default-build run proves the sigil. The `fips` build rejects the
/// sigil before any provider call, so the twin carries no cfg twin of
/// its own.
#[cfg(not(feature = "fips"))]
mod passing {
    use multi_proof::{CryptoProvider, MpcithInputs, Verdict};
    use provenance_log::provider::{PassDetail, PassDetailled};

    /// the provider whose every check passes
    #[derive(Debug)]
    pub struct PassProvider;

    /// the error of the passing provider, which no method raises
    #[derive(Debug)]
    pub struct PassError;

    impl core::fmt::Display for PassError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "the passing provider does no work")
        }
    }

    impl std::error::Error for PassError {}

    /// the check verdict of the passing provider, always passed
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PassVerdict;

    impl Verdict for PassVerdict {
        fn passed(&self) -> bool {
            true
        }
    }

    impl PassDetailled for PassVerdict {
        fn pass_detail(&self) -> Option<&PassDetail> {
            None
        }
    }

    impl CryptoProvider for PassProvider {
        type Check = PassVerdict;
        type Error = PassError;

        fn hash(&self, data: &[u8], _codec: &[u8]) -> Result<Vec<u8>, Self::Error> {
            Ok(data.to_vec())
        }

        fn sign(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok([0x11, 0x22].to_vec())
        }

        fn encapsulate(
            &self,
            _plaintext: &[u8],
            _public_key: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok([0x33, 0x44].to_vec())
        }

        fn check_decapsulate(
            &self,
            _sealed: &[u8],
            _expected: &[u8],
            _key_handle: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_combined_signature(
            &self,
            _signature: &[u8],
            _expected_msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_detached_signature(
            &self,
            _context: &[u8],
            _signature: &[u8],
            _msg: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_preimage(
            &self,
            _preimage: &[u8],
            _digest: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn check_mpcith(&self, _inputs: &MpcithInputs) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }

        fn prove_possession(
            &self,
            _context: &[u8],
            _challenge: &[u8],
            _key_handle: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(b"possession-proof".to_vec())
        }

        fn check_possession(
            &self,
            _context: &[u8],
            _proof: &[u8],
            _message: &[u8],
            _public_key: &[u8],
        ) -> Result<Self::Check, Self::Error> {
            Ok(PassVerdict)
        }
    }
}

/// the event-authorization lock whose public value 0 carries the sigil
/// of SHA3-512
///
/// The builder owns public value 0, so the caller's three byte values
/// take the positions `1..=3` of the table, and the verifier checks one
/// detached signature over them. Every check-answer provider passes that
/// check.
#[must_use]
fn sha3_sigil_lock() -> Multiproof {
    Builder::<Purpose, Family, PlogEngine>::engine(Purpose::EventAuthorization, Family::Signature)
        .public_values(vec![
            PublicValue::Bytes(b"proof-bytes".to_vec()),
            PublicValue::Bytes(b"message-bytes".to_vec()),
            PublicValue::Bytes(b"public-key-bytes".to_vec()),
        ])
        .hash(multi_codec::Codec::Sha3512)
        .verifier(vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::CheckDetachedSignature,
        ])
        .try_build()
        .expect("the SHA3-512 lock builds")
}

/// the lock with the sigil of SHA3-512 in public value 0 runs in a
/// default build: the one plain check passes, so the run reports the
/// pass at count zero
#[cfg(not(feature = "fips"))]
#[test]
fn the_sha3_sigil_lock_runs_in_the_default_build() {
    let site = Site::new();
    let genesis = &site.log.entries[&site.log.foot];
    // the interpreter builds its transcript state from public value 0,
    // and the SHA3-512 sigil starts one multi-sponge run of the default
    // build, so the check-answer provider carries the pass through
    let lock = sha3_sigil_lock();
    let committed = site.committed.clone();
    let mut stack = Stack::new();
    let checked = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        genesis,
        &lock,
        &passing::PassProvider,
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    let checked = checked.expect("the SHA3-512 lock runs");
    let EvalOutcome::Verified(pass) = checked else {
        panic!("the SHA3-512 sigil runs: {checked:?}");
    };
    assert_eq!(
        pass.map(|item| item.count),
        Some(CheckCount::new(0)),
        "the SHA3-512 sigil runs in the default build",
    );
}

/// the lock with the sigil of SHA3-512 in public value 0 fails in a
/// `fips` build with `EvalError::UnsupportedHash { code: 0x14 }`
///
/// The `fips` build accepts only the sigil of SHA2-512 at the run start,
/// so the rejection happens before the first instruction, and the run
/// makes no provider call: the null provider is a stand-in for one.
#[cfg(feature = "fips")]
#[test]
fn the_sha3_sigil_lock_rejects_in_the_fips_build() {
    let site = Site::new();
    let genesis = &site.log.entries[&site.log.foot];
    let lock = sha3_sigil_lock();
    let committed = site.committed.clone();
    let mut stack = Stack::new();
    let rejected = EntryContext::new(
        &mut stack,
        &committed,
        &committed,
        genesis,
        &lock,
        &NullProvider,
        TranscriptRole::Verifier,
        None,
    )
    .and_then(|mut context| context.evaluate());
    assert!(
        matches!(&rejected, Err(EvalError::UnsupportedHash { code }) if *code == 0x14),
        "the SHA3-512 sigil rejects in the fips build: {rejected:?}",
    );
}

/// a prover run with no `signer` binding fails with
/// `EvalError::UnresolvedReference`, naming `signer`
///
/// The public build order always binds the relative name `signer`, so
/// the test drives the entry context directly: with the signer name left
/// unbound, the prover run of a lock whose transcript pushes the
/// `signer` reference rejects at the push.
#[test]
fn a_prover_run_without_a_signer_binding_rejects() {
    let site = Site::new();
    let genesis = &site.log.entries[&site.log.foot];
    // the verifier transcript satisfies the one-check rule of the
    // builder and stays unread: the run below opens the prover
    // transcript alone, whose absorb and squeeze steps fold the fixed
    // byte values and whose last push resolves relative name `signer`
    let lock = custom_lock(
        Purpose::EventAuthorization,
        vec![
            bytes_value(b"absorb-label"),
            bytes_value(b"absorb-data"),
            bytes_value(b"squeeze-label"),
            reference("signer"),
        ],
        vec![
            push(1),
            push(2),
            push(3),
            LockInstruction::CheckDetachedSignature,
        ],
        vec![
            push(1),
            push(2),
            LockInstruction::Absorb,
            push(3),
            LockInstruction::Squeeze,
            push(4),
            LockInstruction::Sign,
        ],
    );
    // the run start passes for the empty stack and the SHA2-512 sigil,
    // and the instructions behind the push call no provider, so the
    // rejection of the run is the push of the unbound reference alone
    let committed = Kvp::new();
    let proposed = Kvp::new();
    let mut stack = Stack::new();
    let rejected = EntryContext::new(
        &mut stack,
        &committed,
        &proposed,
        genesis,
        &lock,
        &NullProvider,
        TranscriptRole::Prover,
        None,
    )
    .and_then(|mut context| context.evaluate());
    assert!(
        matches!(&rejected, Err(EvalError::UnresolvedReference { name }) if name == "signer"),
        "the unbound signer reference rejects: {rejected:?}",
    );
}

/// a `FullSet` container with an out-of-set instruction fails
/// `rebind::<PlogEngine>` with `InstructionNotInSet { tag: 21 }`
///
/// The container wire of the log carries the lock-engine instruction
/// set, so the rebind to the lock engine converts each transcript
/// instruction through the set: the verifier `check_ne_verify` guard of
/// tag 21 is one CHECK and rides the verifier transcript, and the set of
/// the log carries no such guard.
#[test]
fn a_full_set_container_with_an_out_of_set_instruction_fails_the_rebind() {
    let container =
        Builder::<Purpose, Family, FullSet>::new(Purpose::EventAuthorization, Family::Signature)
            .public_values(vec![
                PublicValue::Bytes(b"one".to_vec()),
                PublicValue::Bytes(b"two".to_vec()),
            ])
            .verifier(vec![
                Instruction::Push(ValueIndex::new(1)),
                Instruction::Push(ValueIndex::new(2)),
                Instruction::CheckNeVerify,
            ])
            .try_build()
            .expect("the full-table container builds");
    // the rebind of the container to the lock engine rejects the guard
    // of the verifier transcript before the empty prover transcript runs
    let rejected = container.rebind::<PlogEngine>();
    assert!(
        matches!(
            &rejected,
            Err(multi_proof::Error::Transcript(
                multi_transcript::Error::InstructionNotInSet { tag: 21 }
            ))
        ),
        "the out-of-set guard rejects the rebind: {rejected:?}",
    );
}
