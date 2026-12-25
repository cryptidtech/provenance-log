// SPDX-License-Identifier: Apache-2.0

//! The human-readable serde form tests of the multiformats wire
//!
//! The JSON, TOML, and YAML round trips pin the readable form: the named
//! struct of the value, the op, the binding, the entry, and the log,
//! whose byte strings ride multibase strings under base58btc. The
//! rejects cover the wire rules the readable form carries: a path that
//! carries no root separator, a binding list out of its ascending order,
//! and a data member that is not a multibase string.

#![allow(clippy::pedantic, clippy::restriction)]

use common::{Site, kv_entry, value_op};
use multi_base::Base;
use multi_base::encode as encode_multibase;
use provenance_log::key::Key;
use provenance_log::lock::{LockBinding, ProofName};
use provenance_log::op::Op;
use provenance_log::value::Value;
use provenance_log::{Entry, Log};

mod common;

/// the JSON vector of one store-only entry over the null links: the
/// genesis link CIDs, whose readable form rides the `cid` struct. The
/// entry proof carries the fixed multisig frame the null provider
/// signs, whose readable form is one base58btc string.
#[cfg(not(feature = "fips"))]
const EXPECTED_ENTRY_JSON: &str = r##"{"version":9,"vlad":{"message":"bp2aybqigiiaaacaaaejqcdjpobzg633gomxwk3tuoj4qablfnz2he6ibayxwk3tuoj4qaddtnftw4llnmvzxgylhmuaq4l3lmv4xgl3smvrw65tfoj4qcdjpnnsxs4zpobzgs3lboj4qcbttnftw4zlsbuaacaacaabqkaaeaybqgaafbyaqabqoa4aaeaadauaaibqaa4ea","commit":{"codec":"blake3","hash":"f400989fc5af39b179fc8c86f1cb21f289c8e696b82c1ef1be612942d52241d1f37ee65b7588e5b5340f2ae31839e5fddcd06975a96350e6a38611c8860dc0d7347"}},"prev":{"version":1,"encoding":"identity","hash":{"codec":"identity","hash":"f00"}},"lipmaa":{"version":1,"encoding":"identity","hash":{"codec":"identity","hash":"f00"}},"seqno":0,"ops":[{"Update":{"path":"/one","value":{"Str":"one"}}}],"locks":[{"path":"/","container":{"purpose":"event-authorization","family":"signature","public_values":[{"bytes":"zL"},{"reference":"/proofs/entry"},{"bytes":"zCSjSaz4"},{"reference":"/entry"},{"bytes":"z3BKX6hjk68ubGCCo6"},{"reference":"/keys/recovery"},{"reference":"/keys/primary"},{"reference":"signer"}],"verifier":"zBWG8w7iLK824QZdWfDLE6xT1AJq","prover":"z8fNdhVVgxKqRiK83"}}],"proofs":{"entry":"z2HVrfCHw7nz4PiwxxM1E45sgib9UY58NW6E"}}"##;

/// the same vector under `fips`
///
/// The fixture vlad rides the SHA2-512 signature row of the build,
/// whose row and bytes differ from the standard build.
#[cfg(feature = "fips")]
const EXPECTED_ENTRY_JSON: &str = r##"{"version":9,"vlad":{"message":"bp2aybqigiiaaacaaaejqcdjpobzg633gomxwk3tuoj4qablfnz2he6ibayxwk3tuoj4qaddtnftw4llnmvzxgylhmuaq4l3lmv4xgl3smvrw65tfoj4qcdjpnnsxs4zpobzgs3lboj4qcbttnftw4zlsbuaacaacaabqkaaeaybqgaafbyaqabqoa4aaeaadauaaibqaa4ea","commit":{"codec":"blake3","hash":"f40f0aa3abb4f2618c14cbe4372c87179c7febcfa16afee52d32921c33e8dcbe9a44c88a657b668395a1225cecde43f809198bc215d09460808de9e284add11498d"}},"prev":{"version":1,"encoding":"identity","hash":{"codec":"identity","hash":"f00"}},"lipmaa":{"version":1,"encoding":"identity","hash":{"codec":"identity","hash":"f00"}},"seqno":0,"ops":[{"Update":{"path":"/one","value":{"Str":"one"}}}],"locks":[{"path":"/","container":{"purpose":"event-authorization","family":"signature","public_values":[{"bytes":"zL"},{"reference":"/proofs/entry"},{"bytes":"zCSjSaz4"},{"reference":"/entry"},{"bytes":"z3BKX6hjk68ubGCCo6"},{"reference":"/keys/recovery"},{"reference":"/keys/primary"},{"reference":"signer"}],"verifier":"zBWG8w7iLK824QZdWfDLE6xT1AJq","prover":"z8fNdhVVgxKqRiK83"}}],"proofs":{"entry":"z2HVrfCHw7nz4PiwxxM1E45sgib9UY58NW6E"}}"##;

#[test]
fn test_the_value_round_trips_json() {
    for value in [
        Value::Nil,
        Value::Str("one".to_string()),
        Value::Data(vec![0x01, 0x02]),
    ] {
        let text = serde_json::to_string(&value).expect("the value serializes");
        let decoded: Value = serde_json::from_str(&text).expect("the value deserializes");
        assert_eq!(decoded, value);
    }
}

#[test]
fn test_the_value_data_member_carries_one_multibase_string() {
    let text = serde_json::to_string(&Value::Data(vec![0x01, 0x02])).expect("the value serializes");
    // the byte string of the data member rides one base58btc string
    let encoded =
        encode_multibase(Base::Base58Btc, [0x01, 0x02]).expect("base58btc encoding is valid");
    assert_eq!(text, format!("{{\"Data\":\"{encoded}\"}}"));
}

#[test]
fn test_the_op_round_trips_json() {
    let path = Key::try_from("/one".to_string()).expect("the path builds");
    let ops = [
        Op::Update(path.clone(), Value::Str("one".to_string())),
        Op::Delete(path),
    ];
    for op in &ops {
        let text = serde_json::to_string(op).expect("the op serializes");
        let decoded: Op = serde_json::from_str(&text).expect("the op deserializes");
        assert_eq!(&decoded, op);
    }
}

#[test]
fn test_the_op_delete_member_names_the_path() {
    let op = Op::Delete(Key::try_from("/one".to_string()).expect("the path builds"));
    let text = serde_json::to_string(&op).expect("the op serializes");
    assert_eq!(text, "{\"Delete\":{\"path\":\"/one\"}}");
}

#[test]
fn test_the_lock_binding_round_trips_json() {
    let path = Key::try_from("/one".to_string()).expect("the path builds");
    let binding = LockBinding::new(
        path,
        (*provenance_log::transcripts::ENTRY_AUTHORIZATION_LOCK).clone(),
    )
    .expect("the binding builds");
    let text = serde_json::to_string(&binding).expect("the binding serializes");
    let decoded: LockBinding = serde_json::from_str(&text).expect("the binding deserializes");
    assert_eq!(decoded, binding);
}

#[test]
fn test_the_entry_round_trips_json() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = serde_json::to_string(&entry).expect("the entry serializes");
    let decoded: Entry = serde_json::from_str(&text).expect("the entry deserializes");
    assert_eq!(decoded, entry);
}

/// the readable JSON vector of one store-only entry
///
/// The vector pins the readable form: the version, the VLAD, the
/// CID-form links, the sequence number, the ops, the bindings, and
/// the proofs. The links of the genesis fixture are the null CID,
/// whose readable form is one `cid` struct of the version codec, the
/// target encoding, and the hash.
#[test]
fn test_the_readable_entry_pins_the_json_vector() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = serde_json::to_string(&entry).expect("the entry serializes");
    assert_eq!(text, EXPECTED_ENTRY_JSON);
}

/// the readable entry rejects an invalid proof name
///
/// Every key of the readable proofs map is one validated proof-name
/// form: a name that names no form of the set rejects, a name whose
/// index breaks the decimal-count rule rejects, and the empty name
/// rejects. The three crafted names ride the entry JSON of the fixture
/// entry, whose possession proof carries the name each of them replaces.
#[test]
fn test_the_readable_entry_rejects_an_invalid_proof_name() {
    // the genesis entry of the fixture carries the entry proof and the
    // run proofs of its published keys
    let site = Site::new();
    let genesis = site.log.iter().next().expect("the genesis entry");
    assert!(
        genesis
            .proof_names()
            .any(|name| *name == ProofName::op_lock(0, 1)),
        "the genesis entry carries the run proof",
    );
    let text = serde_json::to_string(genesis).expect("the entry serializes");
    assert!(
        text.contains("\"op/0/lock/1\""),
        "the run proof name rides the entry JSON: {text}",
    );
    for (broken, rule) in [
        ("op/0/LOCK/1", "invalid proof name"),
        ("op/00/lock/1", "invalid proof name"),
        ("", "invalid proof name"),
    ] {
        let patched = text.replace("op/0/lock/1", broken);
        assert_ne!(patched, text, "the name of the rule {broken:?} patches");
        let error = serde_json::from_str::<Entry>(&patched).expect_err(&format!(
            "the proof name {broken:?} of the readable entry rejects"
        ));
        let shown = error.to_string();
        assert!(
            shown.contains(rule),
            "the readable rejection carries the proof-name rule {rule:?}: {shown}",
        );
    }
}

/// the readable entry rejects a repeated proof name
///
/// The proofs map of the readable entry carries one entry per name: an
/// object whose names repeat folds the pairs into one map entry under
/// the plain map decode only, so the decode of the readable form holds
/// every name to one occurrence, and the map whose name rides twice
/// rejects. The decode runs from the string form, whose pairs stay
/// pairs: the value form drops the duplicates ahead of the decode.
#[test]
fn test_the_readable_entry_rejects_a_repeated_proof_name() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = serde_json::to_string(&entry).expect("the entry serializes");
    // the repeated name rides the proofs map first, whose pair carries
    // the value the map keeps: the repeat names the name, not the proof
    let encoded = encode_multibase(
        Base::Base58Btc,
        entry
            .proof(&ProofName::entry())
            .expect("the entry carries the entry proof"),
    )
    .expect("base58btc encoding is valid");
    let patched = text.replace(
        "\"proofs\":{",
        &format!("\"proofs\":{{\"entry\":\"{encoded}\","),
    );
    assert_ne!(patched, text, "the repeated name patches the proofs map");
    let error = serde_json::from_str::<Entry>(&patched)
        .expect_err("the repeated proof name of the readable entry rejects");
    assert!(
        error
            .to_string()
            .contains("the entry carries the same proof name twice"),
        "the readable rejection names the repeated proof: {error}",
    );
}

/// the readable entry rejects a repeated proofs field
///
/// The readable entry carries one proofs field: an object whose proofs
/// field rides twice replaces the first map with the second under the
/// plain field decode only, so the decode holds every field to one
/// occurrence, and the entry whose proofs field rides twice rejects.
/// The decode runs from the string form, whose fields stay fields: the
/// value form drops the duplicates ahead of the decode.
#[test]
fn test_the_readable_entry_rejects_a_repeated_proofs_field() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = serde_json::to_string(&entry).expect("the entry serializes");
    let encoded = encode_multibase(
        Base::Base58Btc,
        entry
            .proof(&ProofName::entry())
            .expect("the entry carries the entry proof"),
    )
    .expect("base58btc encoding is valid");
    // the second proofs field rides the entry tail, whose map carries
    // one valid proof: the repeat names the field, and the map of the
    // second field stays the map the first field carries
    let patched = format!(
        "{},\"proofs\":{{\"entry\":\"{encoded}\"}}}}",
        &text[..text.len() - 1],
    );
    assert_ne!(patched, text, "the repeated field patches the entry");
    let error = serde_json::from_str::<Entry>(&patched)
        .expect_err("the repeated proofs field of the readable entry rejects");
    assert!(
        error.to_string().contains("duplicate field `proofs`"),
        "the readable rejection names the repeated field: {error}",
    );
}

#[test]
fn test_the_log_round_trips_json() {
    let site = Site::new();
    let log = &site.log;
    let text = serde_json::to_string(log).expect("the log serializes");
    let decoded: Log = serde_json::from_str(&text).expect("the log deserializes");
    assert_eq!(&decoded, log);
}

/// the readable entry holds the KEM rule at the decode: a KEM public
/// key under /kem/ round-trips, and a private KEM key or a string under
/// /kem/ rejects at the typed decode of the reading
#[test]
fn test_the_readable_entry_holds_the_kem_ingest() {
    let kem = multi_key::Builder::new(multi_codec::Codec::Mlkem768Priv)
        .with_key_bytes(&[0x55; 64])
        .try_build()
        .expect("the ML-KEM key mints");
    let kem_public = multi_key::ViewBuilder::new(&kem)
        .conv()
        .build()
        .expect("the public key view dispatches")
        .to_public_key()
        .expect("the public key derives");
    let public_wire = Vec::<u8>::from(&kem_public);
    let entry = kv_entry(&[value_op(
        "/kem/encryption",
        Value::Data(public_wire.clone()),
    )]);
    let text = serde_json::to_string(&entry).expect("the KEM publication serializes");
    let decoded: Entry = serde_json::from_str(&text).expect("the KEM publication decodes");
    assert_eq!(decoded, entry);
    // the private KEM key under /kem/ rejects at the readable decode
    let public_string =
        encode_multibase(Base::Base58Btc, &public_wire).expect("the public key encodes");
    assert!(
        text.contains(&public_string),
        "the public key rides the JSON"
    );
    let private_string =
        encode_multibase(Base::Base58Btc, Vec::<u8>::from(&kem)).expect("the private key encodes");
    let patched = text.replace(&public_string, &private_string);
    let error = serde_json::from_str::<Entry>(&patched).expect_err("the private KEM key rejects");
    assert!(
        error.to_string().contains("carries private key material"),
        "the private KEM key rejects: {error}",
    );
    // a string under /kem/ rejects at the readable decode
    let patched = text.replace(
        &format!("{{\"Data\":\"{public_string}\"}}"),
        "{\"Str\":\"a note\"}",
    );
    assert_ne!(patched, text, "the value patches");
    let error =
        serde_json::from_str::<Entry>(&patched).expect_err("the string under /kem/ rejects");
    assert!(
        error.to_string().contains("no public multikey"),
        "the string under /kem/ rejects: {error}",
    );
}

#[test]
fn test_the_readable_entry_rejects_the_wire_rules() {
    // a path with no root separator rejects
    let text = "{\"Update\":{\"path\":\"one\",\"value\":\"Nil\"}}";
    assert!(serde_json::from_str::<Op>(text).is_err());
    // a data member that is not one multibase string rejects
    let text = "{\"Str\":\"one\"}";
    assert!(serde_json::from_str::<Value>(text).is_ok());
    let text = "{\"Data\":\"!!no-base58\"}";
    assert!(serde_json::from_str::<Value>(text).is_err());
}

#[test]
fn test_the_readable_binary_forms_differ() {
    // the readable form of one name path reads as text, and the binary
    // form reads as the multiformats op frame
    let op = Op::Delete(Key::try_from("/one".to_string()).expect("the path builds"));
    let text = serde_json::to_string(&op).expect("the op serializes");
    let binary = postcard::to_allocvec(&op).expect("the op serializes");
    let decoded: Op = postcard::from_bytes(&binary).expect("the op deserializes");
    assert_eq!(decoded, op);
    assert_ne!(text.as_bytes(), binary);
}

#[test]
fn test_the_entry_and_value_round_trips_toml() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = toml::to_string(&entry).expect("the entry serializes");
    let decoded: Entry = toml::from_str(&text).expect("the entry deserializes");
    assert_eq!(decoded, entry);
    let value = Value::Data(vec![0x07]);
    let text = toml::to_string(&value).expect("the value serializes");
    let decoded: Value = toml::from_str(&text).expect("the value deserializes");
    assert_eq!(decoded, value);
}

#[test]
fn test_the_entry_and_value_round_trips_yaml() {
    let entry = kv_entry(&[value_op("/one", Value::Str("one".to_string()))]);
    let text = yaml_serde::to_string(&entry).expect("the entry serializes");
    let decoded: Entry = yaml_serde::from_str(&text).expect("the entry deserializes");
    assert_eq!(decoded, entry);
    let value = Value::Data(vec![0x07]);
    let text = yaml_serde::to_string(&value).expect("the value serializes");
    let decoded: Value = yaml_serde::from_str(&text).expect("the value deserializes");
    assert_eq!(decoded, value);
}
