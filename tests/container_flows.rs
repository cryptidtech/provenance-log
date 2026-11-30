// SPDX-License-Identifier: Apache-2.0
//! Integration tests of the pairing flows the container module serves
//!
//! The suite drives the deposit handoff, the `/locks/<n>` view, the
//! standing root authorization ladder, and the declared pin rule at two
//! levels. The pairing probes run one two-stage pairing at the host
//! context level, and the log-level flow runs the standing-root genesis
//! the ceremony assembles: the vlad seals the standing-root container as
//! its identity commit, the genesis entry publishes both root keys, and
//! the unlock's mint signs the ladder's challenge over the state mirrors
//! the entry view serves the pairing.
//!
//! The resolution rules the flows rest on: the prover run's pushed
//! material deposits under the pairing namespace, the verifier run opens
//! the table, and every id resolves over the program block, statement,
//! position, pair, supplied, and deposit classes in that order.

mod common;

use common::{get_key_update_op, test_key, SUITE};
use multi_hash::Multihash;
use multi_key::{Multikey, ViewBuilder};
use multi_proof::{
    transcript::{DOMAIN as GENESIS_DOMAIN, PROTOCOL_VERSION as STATEMENT_PROTOCOL_VERSION},
    KvpValue, Multiproof, ScriptContext, SuppliedValues,
};
use multi_sponge::SpongeMode;
use multi_trait::Null as _;
use multi_transcript::{public_input_id, Instruction, Program, ProgramRole};
use multi_util::Varuint;
use multi_vlad::{vlad, Vlad};
use provenance_log::container::{
    build_unlock, decode_prover_payload, decode_verifier_payload, run_two_stage, seal_lock,
    standing_root_program, unlock_prover_program, StandingRootPosition, ENTRY_PROOF_NAME,
    RUN_NAMESPACE,
};
use provenance_log::proposal_position;
use provenance_log::types::SeqNo;
use provenance_log::{entry, log, Key, Op, Value};
use std::collections::BTreeMap;

/// the canonical public-key bytes of one fixture key
///
/// The standing root's block pins the keys the run state publishes, and
/// every flow mirrors the same encoding the key update ops store.
fn public_key_bytes(key: &Multikey) -> Vec<u8> {
    let kcv = ViewBuilder::new(key).conv().build().unwrap();
    let public: Multikey = kcv.to_public_key().unwrap();
    Vec::from(public)
}

/// the supply mirror the mint traces over the standing root's ids
fn standing_supply(
    recovery_public_key: &[u8],
    primary_public_key: &[u8],
    ops_view: &[u8],
    lock_view: &[u8],
) -> SuppliedValues {
    let mut supplied = SuppliedValues::new();
    supplied.insert(Vec::from(b"/keys/recovery"), recovery_public_key.to_vec());
    supplied.insert(Vec::from(b"/keys/primary"), primary_public_key.to_vec());
    supplied.insert(Vec::from(b"/entry/ops"), ops_view.to_vec());
    supplied.insert(Vec::from(b"/locks/0"), lock_view.to_vec());
    supplied
}

/// the canonical ops view of one staged op list
///
/// The staged build composes over the null unlock, whose region the
/// position's content bytes exclude, so the view is the same encoding the
/// replay's pair view serves.
fn staged_ops_view(ops: &[Op], vlad: &Vlad) -> Vec<u8> {
    let staged = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(ops)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    match staged
        .get_value(&Key::try_from("/entry/ops").unwrap())
        .unwrap()
    {
        Value::Data(bytes) => bytes,
        _ => panic!("the staged ops view carries the canonical ops bytes"),
    }
}

/// the standing-root fixture of one pairing probe
///
/// The fixture stages the genesis entry over the null genesis link, seals
/// the standing-root container over its position, and mints the unlock
/// whose signing key names the ladder side the probe asks for.
struct StandingFixture {
    /// the sealed standing-root container the pairing runs
    lock: Multiproof,
    /// the pending entry's position record
    update: multi_proof::UpdateContext,
    /// the minted unlock carrier the entry's unlock field carries
    carrier: Multiproof,
    /// the minted authorization material at the `/proofs/entry/` name
    material: Vec<u8>,
    /// the canonical ops view the pairing's pair view serves
    ops_view: Vec<u8>,
    /// the recovery key's canonical bytes the block pins
    recovery_public_key: Vec<u8>,
    /// the primary key's canonical bytes the block pins
    primary_public_key: Vec<u8>,
}

impl StandingFixture {
    /// the pair view of the fixture's pairing, material included
    ///
    /// The view mirrors the log's own pair maps: the entry material rides
    /// the entries' proof-name view, so the paired stages resolve the
    /// pushed id before the deposit the prover run records.
    fn pairs(&self) -> BTreeMap<String, KvpValue> {
        let mut pairs = Self::state_pairs(
            &self.recovery_public_key,
            &self.primary_public_key,
            &self.ops_view,
            &Vec::from(self.lock.clone()),
        );
        pairs.insert(
            String::from_utf8_lossy(ENTRY_PROOF_NAME).into_owned(),
            KvpValue::Bin(self.material.clone()),
        );
        pairs
    }

    /// the state pairs of a standing-root pairing
    ///
    /// The ids are the ones the standing root's absorb list resolves: the
    /// published keys, the entry's ops view, and the entry's lock view.
    /// `material` rides the same view in the log's own flows, whose pair
    /// maps carry the entry's proof names; the deposit-handoff probe
    /// deliberately serves a view without it.
    fn state_pairs(
        recovery_public_key: &[u8],
        primary_public_key: &[u8],
        ops_view: &[u8],
        lock_view: &[u8],
    ) -> BTreeMap<String, KvpValue> {
        BTreeMap::from([
            (
                String::from_utf8_lossy(b"/keys/recovery").into_owned(),
                KvpValue::Bin(recovery_public_key.to_vec()),
            ),
            (
                String::from_utf8_lossy(b"/keys/primary").into_owned(),
                KvpValue::Bin(primary_public_key.to_vec()),
            ),
            (
                String::from_utf8_lossy(b"/entry/ops").into_owned(),
                KvpValue::Bin(ops_view.to_vec()),
            ),
            (String::from("/locks/0"), KvpValue::Bin(lock_view.to_vec())),
        ])
    }

    /// the host context of the fixture's pairing
    fn host(&self, vlad: &Vlad) -> ScriptContext {
        ScriptContext::new(
            BTreeMap::new(),
            self.pairs(),
            String::from("/"),
            Vec::from(vlad.clone()),
            self.update.update_content.clone(),
        )
    }
}

/// the standing-root fixture of one pairing probe
fn standing_fixture(
    vlad: &Vlad,
    recovery: &Multikey,
    primary: &Multikey,
    signer: &Multikey,
) -> StandingFixture {
    let ops = [
        get_key_update_op("/keys/recovery", recovery),
        get_key_update_op("/keys/primary", primary),
    ];
    let staged = entry::Builder::default()
        .with_vlad(vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    let update = proposal_position(&staged, vlad, &Multihash::default()).unwrap();
    let null_link = Vec::from(Multihash::default());
    let lock = seal_lock(
        &standing_root_program(
            &StandingRootPosition {
                seqno: 0,
                prev_link: &null_link,
                lipmaa_link: &null_link,
                foot_link: &[],
            },
            &public_key_bytes(recovery),
            &public_key_bytes(primary),
            &[],
            1,
        ),
        SUITE,
        &update.position(),
        None,
        None,
    )
    .unwrap();
    let ops_view = staged_ops_view(&ops, vlad);
    let unlock = build_unlock(
        signer,
        &lock,
        &update,
        &standing_supply(
            &public_key_bytes(recovery),
            &public_key_bytes(primary),
            &ops_view,
            &Vec::from(lock.clone()),
        ),
    )
    .unwrap();
    StandingFixture {
        lock,
        update,
        carrier: unlock.unlock,
        material: unlock.material,
        ops_view,
        recovery_public_key: public_key_bytes(recovery),
        primary_public_key: public_key_bytes(primary),
    }
}

// The entry locks view
// ---------------------------------------------------------------

/// The entry serves every carried lock container at its `/locks/<n>` id.
///
/// The view is the canonical byte encoding of the lock, so the pairing's
/// absorb list and the run-state resolvers read the same bytes the
/// entry's locks array carries.
#[test]
fn test_the_locks_view_serves_the_entrys_lock_containers() {
    let first = Multiproof::null();
    let second = seal_lock(
        &provenance_log::container::canonical_verifier_program(),
        SUITE,
        &throwaway_position(),
        None,
        None,
    )
    .unwrap();
    let staged = entry::Builder::default()
        .with_vlad(&Vlad::null())
        .with_seqno(SeqNo::FIRST)
        .with_ops(&[])
        .with_locks(&[first.clone(), second.clone()])
        .with_unlock(&Multiproof::null())
        .try_build(|_| {
            Ok(BTreeMap::from([(
                String::from("entry/"),
                b"the entry material".to_vec(),
            )]))
        })
        .unwrap();

    let zero: Key = Key::try_from("/locks/0").unwrap();
    let one: Key = Key::try_from("/locks/1").unwrap();
    assert_eq!(
        staged.get_value(&zero).unwrap(),
        Value::Data(Vec::from(first))
    );
    assert_eq!(
        staged.get_value(&one).unwrap(),
        Value::Data(Vec::from(second))
    );
    assert!(
        staged
            .get_value(&Key::try_from("/locks/2").unwrap())
            .is_none(),
        "the view names no lock past the container count"
    );
    assert!(
        staged
            .get_value(&Key::try_from("/locks/x").unwrap())
            .is_none(),
        "the view reads no lock id whose index does not parse"
    );
    assert!(
        staged
            .get_value(&Key::try_from("/proofs/absent").unwrap())
            .is_none(),
        "the proofs view reads the entry's own proof map"
    );
    let named = staged
        .get_value(&Key::try_from("/proofs/entry/").unwrap())
        .unwrap();
    assert_eq!(named, Value::Data(b"the entry material".to_vec()));
}

/// the throwaway position of the view probes
fn throwaway_position() -> multi_proof::PositionContext {
    let staged = entry::Builder::default()
        .with_vlad(&Vlad::null())
        .with_seqno(SeqNo::FIRST)
        .with_ops(&[])
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    proposal_position(&staged, &Vlad::null(), &Multihash::default())
        .unwrap()
        .position()
}

// The deposit handoff
// ------------------------------------------------------------

/// The pairing's entry material hands off through the deposit table.
///
/// The prover run pushes the entry material and deposits it under the
/// pairing namespace, the verifier run opens the table, and the pushed id
/// resolves through the deposit alone: the host pairs carry the standing
/// root's state ids and carry no entry material at all. The mate run
/// through the pairs' own entry view verifies the same pairing, and a
/// pairing that serves the material nowhere resolves nothing and rejects
/// closed.
#[test]
fn test_the_deposit_handoff_serves_the_pushed_material() {
    let vlad = Vlad::null();
    let recovery = test_key(0x72);
    let primary = test_key(0x73);
    let fixture = standing_fixture(&vlad, &recovery, &primary, &primary);

    // the pairing's programs decode from their framed family payloads
    let prover_program = decode_prover_payload(fixture.carrier.payload()).unwrap();
    assert!(matches!(
        prover_program.instructions().first(),
        Some(Instruction::Push { data_id }) if data_id == &Vec::from(ENTRY_PROOF_NAME),
    ));
    let lock_program = decode_verifier_payload(fixture.lock.payload()).unwrap();

    // the paired run the log's own pair view serves: the entry material
    // rides the pairs' entry view, so both stages resolve it before the
    // deposit the prover recorded
    let mut host = fixture.host(&vlad);
    let guard = run_two_stage(
        &fixture.carrier,
        &fixture.lock,
        &fixture.update,
        &mut host,
        None,
    );
    assert!(
        guard.is_ok(),
        "the paired run verifies over the pairs' view: {guard:?}"
    );

    // the deposit handoff: the pairs carry no entry material, so the
    // prover's push resolves through the supplied bytes alone, and the
    // verifier's push resolves through the opened deposit alone
    let handoff_pairs = StandingFixture::state_pairs(
        &public_key_bytes(&recovery),
        &public_key_bytes(&primary),
        &fixture.ops_view,
        &Vec::from(fixture.lock.clone()),
    );
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        handoff_pairs,
        String::from("/"),
        Vec::from(vlad.clone()),
        fixture.update.update_content.clone(),
    );
    let mut supplied = SuppliedValues::new();
    supplied.insert(Vec::from(ENTRY_PROOF_NAME), fixture.material.clone());
    host.run_prover_program(
        RUN_NAMESPACE,
        &prover_program,
        Some(&fixture.carrier),
        Some(&fixture.update),
        &supplied,
    )
    .expect("the prover run deposits the entry material");
    host.run_verifier_program(
        RUN_NAMESPACE,
        &lock_program,
        Some(&fixture.carrier),
        &fixture.update,
        &SuppliedValues::new(),
        Some(&Vec::from(fixture.lock.clone())),
        None,
    )
    .expect("the verifier run resolves the pushed material through the deposit");

    // the fail-closed mate: a pairing that serves the material nowhere
    // resolves nothing and rejects
    let bare_pairs = StandingFixture::state_pairs(
        &public_key_bytes(&recovery),
        &public_key_bytes(&primary),
        &fixture.ops_view,
        &Vec::from(fixture.lock.clone()),
    );
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        bare_pairs,
        String::from("/"),
        Vec::from(vlad),
        fixture.update.update_content.clone(),
    );
    let bare = host.run_prover_program(
        RUN_NAMESPACE,
        &prover_program,
        Some(&fixture.carrier),
        Some(&fixture.update),
        &SuppliedValues::new(),
    );
    assert!(
        bare.is_err(),
        "a pairing whose entry material serves nowhere rejects"
    );
}

/// The verifier run opens the pairing namespace's deposit table first, and
/// an open against a namespace that carries no table rejects fail-closed.
#[test]
fn test_the_deposit_open_rejects_a_namespace_with_no_table() {
    let vlad = Vlad::null();
    let recovery = test_key(0x82);
    let primary = test_key(0x83);
    let fixture = standing_fixture(&vlad, &recovery, &primary, &primary);
    let lock_program = decode_verifier_payload(fixture.lock.payload()).unwrap();

    let mut host = ScriptContext::new(
        BTreeMap::new(),
        BTreeMap::new(),
        String::from("/"),
        Vec::from(vlad),
        fixture.update.update_content.clone(),
    );
    let outcome = host.run_verifier_program(
        RUN_NAMESPACE,
        &lock_program,
        Some(&fixture.carrier),
        &fixture.update,
        &SuppliedValues::new(),
        Some(&Vec::from(fixture.lock.clone())),
        None,
    );
    assert!(
        outcome
            .expect_err("a namespace with no deposit table rejects")
            .contains("deposit table"),
        "the open names the missing deposit table",
    );
}

// The standing root authorization ladder
// ---------------------------------------------------------------

/// The standing root accepts both ladder sides: a threshold-signer entry
/// succeeds at the recovery check, and a single-signer entry succeeds
/// through the recovery check's failed position and the primary check.
#[test]
fn test_the_standing_root_accepts_both_ladder_sides() {
    let vlad = Vlad::null();
    let recovery = test_key(0x72);
    let primary = test_key(0x73);

    // the threshold side: the recovery key's material satisfies the
    // recovery check, and the run's verdict succeeds
    let threshold = standing_fixture(&vlad, &recovery, &primary, &recovery);
    let mut host = threshold.host(&vlad);
    let prover_program = decode_prover_payload(threshold.carrier.payload()).unwrap();
    let lock_program = decode_verifier_payload(threshold.lock.payload()).unwrap();
    host.run_prover_program(
        RUN_NAMESPACE,
        &prover_program,
        Some(&threshold.carrier),
        Some(&threshold.update),
        &SuppliedValues::new(),
    )
    .expect("the threshold side's prover stage");
    host.run_verifier_program(
        RUN_NAMESPACE,
        &lock_program,
        Some(&threshold.carrier),
        &threshold.update,
        &SuppliedValues::new(),
        Some(&Vec::from(threshold.lock.clone())),
        None,
    )
    .expect("the threshold side's verifier stage");
    let outcome = run_two_stage(
        &threshold.carrier,
        &threshold.lock,
        &threshold.update,
        &mut host,
        None,
    );
    assert!(
        outcome.is_ok(),
        "the threshold side's pairing verifies: {outcome:?}"
    );
    assert_eq!(
        host.declared_check_position(),
        0,
        "the threshold material satisfies the ladder's first check"
    );

    // the single-signer side: the primary key's material fails the
    // recovery check, which returns the consumed material, and the
    // primary check succeeds over the same material
    let single = standing_fixture(&vlad, &recovery, &primary, &primary);
    let mut host = single.host(&vlad);
    let outcome = run_two_stage(
        &single.carrier,
        &single.lock,
        &single.update,
        &mut host,
        None,
    );
    assert!(
        outcome.is_ok(),
        "the single-signer side's pairing verifies: {outcome:?}"
    );
    assert_eq!(
        host.declared_check_position(),
        1,
        "the single-signer material satisfies the recovery check's failed \
        position and the primary check"
    );

    // the push-only program of the pairing is the carrier's framing
    let prover = decode_prover_payload(threshold.carrier.payload()).unwrap();
    assert_eq!(prover.role(), ProgramRole::Prover);
    assert_eq!(
        prover.instructions(),
        unlock_prover_program().instructions(),
    );
}

/// A signer whose material satisfies neither ladder check rejects closed.
#[test]
fn test_the_standing_root_rejects_a_foreign_signer() {
    let vlad = Vlad::null();
    let recovery = test_key(0x72);
    let primary = test_key(0x73);
    let stranger = test_key(0x99);
    let fixture = standing_fixture(&vlad, &recovery, &primary, &stranger);
    let mut host = fixture.host(&vlad);
    let outcome = run_two_stage(
        &fixture.carrier,
        &fixture.lock,
        &fixture.update,
        &mut host,
        None,
    );
    assert!(
        outcome.is_err(),
        "the stranger's material satisfies neither check: {outcome:?}"
    );
}

// The standing root through the log
// ---------------------------------------------------------------

/// The standing-root genesis authorizes through the whole log flow.
///
/// The vlad seals the standing-root container as its identity commit, the
/// log's first lock reads the same container back, and the genesis entry's
/// mint verifies through the deposit handoff the log's own pair view
/// serves.
#[test]
fn test_the_root_genesis_authorizes_through_the_log() {
    let recovery = test_key(0x92);
    let primary = test_key(0x93);
    let vlad_key = test_key(0x91);

    // the ceremony's container: the standing root seals over a throwaway
    // seqno-0 position and the vlad signs it as its message
    let staged = entry::Builder::default()
        .with_vlad(&Vlad::null())
        .with_seqno(SeqNo::FIRST)
        .with_ops(&[])
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    let throwaway = proposal_position(&staged, &Vlad::null(), &Multihash::default()).unwrap();
    let null_link = Vec::from(Multihash::default());
    let lock = seal_lock(
        &standing_root_program(
            &StandingRootPosition {
                seqno: 0,
                prev_link: &null_link,
                lipmaa_link: &null_link,
                foot_link: &[],
            },
            &public_key_bytes(&recovery),
            &public_key_bytes(&primary),
            &[],
            1,
        ),
        SUITE,
        &throwaway.position(),
        None,
        None,
    )
    .unwrap();
    let vlad = vlad::Builder::default()
        .with_signing_key(&vlad_key)
        .with_message(&Vec::from(lock.clone()))
        .try_build()
        .unwrap();
    let first_lock = provenance_log::container::first_lock(&vlad).unwrap();
    // the genesis entry: both root keys publish, the single-signer side
    // mints the unlock, and the entry's proofs map carries the material
    assert_eq!(Vec::from(first_lock.clone()), Vec::from(lock));

    // the genesis entry: both root keys publish, the single-signer side
    // mints the unlock, and the entry's proofs map carries the material
    let ops = [
        get_key_update_op("/keys/recovery", &recovery),
        get_key_update_op("/keys/primary", &primary),
    ];
    let genesis_staged = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    let update = proposal_position(&genesis_staged, &vlad, &Multihash::default()).unwrap();
    let ops_view = staged_ops_view(&ops, &vlad);
    let unlock = build_unlock(
        &primary,
        &first_lock,
        &update,
        &standing_supply(
            &public_key_bytes(&recovery),
            &public_key_bytes(&primary),
            &ops_view,
            &Vec::from(first_lock.clone()),
        ),
    )
    .unwrap();
    let genesis = entry::Builder::default()
        .with_vlad(&vlad)
        .with_seqno(SeqNo::FIRST)
        .with_ops(&ops)
        .with_locks(std::slice::from_ref(&first_lock))
        .with_unlock(&unlock.unlock)
        .try_build(|_| {
            Ok(BTreeMap::from([(
                String::from("entry/"),
                unlock.material.clone(),
            )]))
        })
        .unwrap();

    let log = log::Builder::new()
        .with_vlad(&vlad)
        .append_entry(&genesis)
        .try_build()
        .unwrap();
    let mut results = log.verify();
    let result = results.next().unwrap();
    let (count, verified, _) = result.expect("the single-signer genesis verifies");
    assert_eq!(count, 1, "the genesis pairs through its one governing lock");
    assert_eq!(verified.address(), genesis.address());
    assert!(results.next().is_none());
}

// The declared pin rule
// ------------------------------------------------------------

/// The declared pin binds the check's resolved state key.
///
/// A program that carries a public-input block accepts a check whose
/// resolved key the block declares, and rejects a check whose resolved
/// key the block does not declare even when the key material itself
/// verifies.
#[test]
fn test_the_declared_pin_binds_the_state_key() {
    let primary = test_key(0x94);
    let recovery = test_key(0x95);
    let primary_public = public_key_bytes(&primary);
    let recovery_public = public_key_bytes(&recovery);

    // the pin program: the state key's signature check over a block that
    // opens with the canonical context prefix and closes with the pin
    // value the check's key resolution must equal
    let pin_program = |pin: Vec<u8>| {
        Program::new_with_public_inputs(
            ProgramRole::Verifier,
            vec![
                Instruction::Open,
                Instruction::Absorb {
                    data_id: public_input_id(0),
                },
                Instruction::Absorb {
                    data_id: public_input_id(1),
                },
                Instruction::Absorb {
                    data_id: public_input_id(2),
                },
                Instruction::Challenge {
                    label: Vec::from(multi_proof::SIGN_MESSAGE_LABEL),
                    out_len: 32,
                },
                Instruction::PushProof {
                    path: Vec::from(ENTRY_PROOF_NAME),
                    expected_type: Vec::from(b"multisig"),
                },
                Instruction::CheckSignature {
                    key_id: Vec::from(b"keys/primary"),
                    label: Vec::from(multi_proof::SIGN_MESSAGE_LABEL),
                },
            ],
            vec![
                Vec::from(GENESIS_DOMAIN),
                Vec::from(Varuint(STATEMENT_PROTOCOL_VERSION)),
                Vec::from(Varuint(u64::from(SpongeMode::ACTIVE.as_u8()))),
                pin,
            ],
        )
        .unwrap()
    };

    // the accept probe: the resolved key is the block's declared pin
    let accepted = pin_program(primary_public.clone());
    let accepted_lock = seal_lock(&accepted, SUITE, &throwaway_position(), None, None).unwrap();
    let staged = entry::Builder::default()
        .with_vlad(&Vlad::null())
        .with_seqno(SeqNo::FIRST)
        .with_ops(&[get_key_update_op("/keys/primary", &primary)])
        .with_unlock(&Multiproof::null())
        .try_build(|_| Ok(BTreeMap::new()))
        .unwrap();
    let update = proposal_position(&staged, &Vlad::null(), &Multihash::default()).unwrap();
    let material = {
        let unlock =
            build_unlock(&primary, &accepted_lock, &update, &SuppliedValues::new()).unwrap();
        (unlock.unlock, unlock.material)
    };
    let pairs = BTreeMap::from([
        (
            String::from("/keys/primary"),
            KvpValue::Bin(primary_public.clone()),
        ),
        (
            String::from_utf8_lossy(ENTRY_PROOF_NAME).into_owned(),
            KvpValue::Bin(material.1.clone()),
        ),
    ]);
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        pairs,
        String::from("/"),
        Vec::from(Vlad::null()),
        update.update_content.clone(),
    );
    let outcome = run_two_stage(&material.0, &accepted_lock, &update, &mut host, None);
    assert!(
        outcome.is_ok(),
        "the declared pin accepts its resolved key: {outcome:?}"
    );

    // the reject probe: the resolved key verifies but the block declares
    // another key, so the pin rule rejects the check
    let rejected = pin_program(recovery_public);
    let rejected_lock = seal_lock(&rejected, SUITE, &throwaway_position(), None, None).unwrap();
    let pairs = BTreeMap::from([
        (String::from("/keys/primary"), KvpValue::Bin(primary_public)),
        (
            String::from_utf8_lossy(ENTRY_PROOF_NAME).into_owned(),
            KvpValue::Bin(material.1),
        ),
    ]);
    let mut host = ScriptContext::new(
        BTreeMap::new(),
        pairs,
        String::from("/"),
        Vec::from(Vlad::null()),
        update.update_content.clone(),
    );
    let outcome = run_two_stage(&material.0, &rejected_lock, &update, &mut host, None);
    assert!(
        outcome.is_err(),
        "the pin rule rejects an undeclared key: {outcome:?}"
    );
}
