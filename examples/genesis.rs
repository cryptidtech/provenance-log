// SPDX-License-Identifier: Apache-2.0

//! The canonical genesis ceremony over one complete log walk.
//!
//! The ceremony mints the whole genesis set as one unit: the two-leaf
//! stateful standing keys, the ephemeral two-leaf pair of the genesis
//! binding, the genesis lock whose bytes value is the ephemeral public
//! key, the VLAD whose combined commit is leaf 0 of that pair, the t-of-n
//! recovery share set, the possession proofs of the two published keys,
//! the genesis proof at `/proofs/entry`, and the genesis entry. An aborted
//! ceremony publishes nothing, and the entry point returns the set only
//! after its own replay validated the assembled log.
//!
//! The walk prints the adopted set and replays the log from a fresh
//! verifier. The replay carries no one-time record, because the genesis
//! binding re-verifies fresh in every pass, and the set stays the
//! caller's to persist.

use multi_base::Base;
use multi_key::ViewBuilder as KeyViewBuilder;
use provenance_log::genesis;
use provenance_log::key::Key;
use provenance_log::log::ReportedEntry;
use provenance_log::value::Value;

/// the recovery tier the example splits: two of three shares
const THRESHOLD: usize = 2;
const SHARE_COUNT: usize = 3;

fn main() {
    // the ceremony: the whole set builds in memory, validates, and only
    // then returns as one unit
    let set =
        genesis::run(THRESHOLD, SHARE_COUNT, &mut rand_010::rng()).expect("the ceremony runs");

    // the foot: the framed address bytes, whose codec varuint, digest
    // length varuint, and digest bytes the multiformats module frames
    // and the other form reproduces by hand under the same framing
    #[cfg(feature = "multiformats")]
    let foot_bytes = Vec::from(&set.log.foot);
    #[cfg(not(feature = "multiformats"))]
    let foot_bytes = {
        use multi_trait::EncodeIntoBuffer as _;
        use multi_util::CodecInfo as _;
        let digest = set.log.foot.as_ref();
        let mut bytes = Vec::with_capacity(4 + digest.len());
        u64::from(set.log.foot.codec()).encode_into_buffer(&mut bytes);
        u64::try_from(digest.len())
            .unwrap_or(u64::MAX)
            .encode_into_buffer(&mut bytes);
        bytes.extend_from_slice(digest);
        bytes
    };

    // the adoption: the log the site pins carries the VLAD, the genesis
    // entry, the leaf-1 primary state, and the recovery shares
    println!("=== the adopted genesis set ===");
    println!(
        "identity: the VLAD carries a genesis lock of {} octets",
        set.vlad.message().len()
    );
    println!(
        "foot: the genesis entry address {}",
        Base::Base16Lower.encode(foot_bytes)
    );
    println!(
        "recovery tier: {} shares of the {}-of-{} split",
        set.recovery_shares.len(),
        THRESHOLD,
        SHARE_COUNT,
    );

    // the replay: a fresh verifier walks the log from the pinned foot,
    // and each entry reports its pass over a fresh one-time record
    println!("=== the replay from the pinned foot ===");
    for result in set.log.verify() {
        match result {
            Ok(report) => {
                println!(
                    "replay: entry #{}, {} check(s), {}",
                    report.entry.seqno().as_u64(),
                    report.count.as_u32(),
                    install_summary(&report)
                );
            }
            Err(err) => {
                eprintln!("replay: the genesis failed verification ({err})");
                std::process::exit(1);
            }
        }
    }

    // the set stays the caller's to persist: the primary's next
    // signature is its leaf 1, and after it spends that leaf the log's
    // key rotation entry renews the budget
    let state = KeyViewBuilder::new(&set.primary_key)
        .merkle_state()
        .build()
        .expect("the state view builds");
    println!(
        "budget: the primary's next signature is its leaf {}",
        state.next_index().expect("the state reads")
    );
}

/// the installed values the replayed state carries at the standing keys
///
/// The two files the genesis ops create sit at `/keys/primary` and
/// `/keys/recovery`, so the summary names the value kind the replay
/// state carries at each path.
fn install_summary(report: &ReportedEntry) -> String {
    let mut parts = Vec::new();
    for path in ["/keys/primary", "/keys/recovery"] {
        let key = Key::try_from(path).expect("the path builds");
        let kind = match report.state.get_value(&key) {
            Some(Value::Data(bytes)) => format!("{} octets of key material", bytes.len()),
            Some(Value::Str(text)) => format!("the text {text:?}"),
            _ => "no value".to_string(),
        };
        parts.push(format!("{path} holds {kind}"));
    }
    parts.join(", ")
}
