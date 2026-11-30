// SPDX-License-Identifier: Apache-2.0

//! The canonical genesis ceremony over one complete log walk.
//!
//! The ceremony mints the whole genesis set as one unit: the two-leaf
//! stateful standing keys, the ephemeral two-leaf pair of the genesis
//! binding, the canonical genesis verifier container over the throwaway
//! position, the VLAD whose identity commit is leaf 0, the t-of-n
//! recovery share set, the leaf-1 detached authorization, the genesis
//! entry, and the site-side acceptance record. An aborted ceremony
//! publishes nothing, and the entry point returns the set only after its
//! own structural gate and first-lock run validated it.
//!
//! The walk prints the adopted set and replays the log from a fresh
//! verifier: the log's first entry pairs over the first lock the VLAD
//! signed, the standing keys install, and the replay state carries the
//! installed key values.

use provenance_log::genesis;

/// the recovery tier the example splits: two of three shares
const THRESHOLD: usize = 2;
const SHARE_COUNT: usize = 3;

fn main() {
    // the ceremony: the whole set builds in memory, validates, and only
    // then returns as one unit
    let set =
        genesis::run(THRESHOLD, SHARE_COUNT, &mut rand_010::rng()).expect("the ceremony runs");

    // the adoption: the log the site pins carries the VLAD, the first
    // lock, the genesis entry, and the leaves the publication evidence
    // consumed in its acceptance record
    println!("=== the adopted genesis set ===");
    println!(
        "identity: the VLAD signs a verifier container of {} octets",
        set.vlad.message().len()
    );
    println!(
        "first lock: a verifier container of {} octets, framing the canonical genesis program",
        Vec::from(set.first_lock.clone()).len(),
    );
    println!(
        "recovery tier: {} shares of the {}-of-{} split",
        set.recovery_shares.len(),
        THRESHOLD,
        SHARE_COUNT,
    );

    // the replay: a fresh verifier walks the log from the foot the genesis
    // set pins, and each entry reports its pairing verdict
    println!("=== the replay from the pinned foot ===");
    for result in set.log.verify() {
        match result {
            Ok((runs, entry, _kvp)) => {
                println!(
                    "replay: entry #{}, verified under {} pairing run(s), with {} installed key value(s)",
                    entry.seqno().as_u64(),
                    runs,
                    entry.ops().count(),
                );
            }
            Err(err) => {
                eprintln!("replay: the genesis failed verification ({err})");
                std::process::exit(1);
            }
        }
    }

    // the set stays the caller's to persist: the primary's advanced state
    // signs the log's next primary signature at its leaf 1, and the
    // recovery shares stay each holder's own material
}
