[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)](https://cryptid.tech/)
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)](https://github.com/cryptidtech/provenance-specifications/)

[![Build Status](https://github.com/cryptidtech/provenance-log/actions/workflows/rust.yml/badge.svg)](https://github.com/cryptidtech/provenance-log/actions)
[![License](https://img.shields.io/crates/l/provenance-log?style=flat-square)](LICENSE)
[![Crates.io](https://img.shields.io/crates/v/provenance-log?style=flat-square)](https://crates.io/crates/provenance-log)
[![Documentation](https://docs.rs/provenance-log/badge.svg?style=flat-square)](https://docs.rs/provenance-log)

# provenance-log

Programmable cryptographic provenance logs. A tamper-evident, cryptographically verifiable log system for tracking state changes over time.

Each entry in the log represents a state transition whose authorization
its lock bindings prove: the entry carries the bindings list that names
the lock container each namespace position answers to, the possession
proofs each published key rides, the binding runs each delegated
position rides, and the proofs map that carries the evidence those runs
check, alongside links to its predecessor and its lipmaa ancestors as
CIDs. Lipmaa links provide O(log n) random access to
historical entries.

## Features

- Cryptographic verification: each entry is linked via a content-addressed CID, and the replay evaluates every entry's locks as verifier programs over the committed and proposed states.
- Programmable authorization: lock containers frame verifier programs through the multi-proof container model.
- Efficient traversal: Lipmaa links provide O(log n) random access.
- Virtual key-value store: entries contain operations that modify a virtual key-value store, and the entry's bindings list carries the lock each operation's position answers to.
- Delegation support: fine-grained authority delegation through bindings added to, removed from, or replaced in the entry's bindings list, each gated over the governing list the entry before it landed.
- Forking support: multiple logs can share history via VLAD identifiers.
- Compact log identifiers: the VLAD wire carries the combined commit
  of the genesis ceremony alone, the genesis entry's slot carries the
  full VLAD, and every later entry's slot carries the CID of the log
  VLAD under the entry-address digest rule.
- Fail-closed slot decode: the VLAD-CID slot decode reads its leading
  codec — a `Codec::Vlad` lead decodes the VLAD path and reports the
  VLAD rejection on failure, and every other lead decodes the CID
  path — so a corrupted genesis slot no longer falls back to the CID
  path, and the accepted set does not change.
- Duplicate-proof rejection: the readable decode rejects a repeated
  proof name with `EntryError::DuplicateProof` and a repeated entry
  or log field, and the version rejections
  (`EntryError::InvalidVersion`, `LogError::InvalidVersion`) carry
  the rejected version as `u64`.

## Install

```toml
[dependencies]
provenance-log = "12"
```

MSRV: Rust 1.99.

## Examples

Each example is one example target of the crate, and each walk runs against the
provenance-log crate by path:

- `genesis`: the canonical genesis ceremony and its replay walk. The ceremony
  mints the published set, the adopted set prints, and a fresh verifier replays
  the log from the pinned foot.
- `update_flow`: one authorized update appended behind a site genesis. The
  example mints `ML-DSA` standing keys over fixed seeds, runs the ceremony
  shape of the canonical genesis — the ephemeral `Lamport²` identity key
  mints the VLAD commit over the canonical genesis container, and the
  genesis entry binds the standing entry-authorization and key-publication
  locks and publishes both keys with their possession proofs — and the
  update entry whose slot carries the CID of the log VLAD joins through
  `Log::try_append`, whose replay re-verifies the whole log over the
  committed record.

```sh
cargo run --example genesis
cargo run --example update_flow
```

## Genesis ceremony

The `genesis` module carries the canonical genesis ceremony. One call to
`provenance_log::genesis::run(threshold, share_count, rng)` mints the
canonical genesis as one construction: the two-leaf standing keys of the
`lamport-merkle-blake3-256-v1` suite, the ephemeral two-leaf binding pair, the
VLAD whose combined commit signs the genesis lock, the t-of-n recovery share
set, and the genesis entry the log's own replay validates before anything
returns. An aborted ceremony publishes nothing, and the published `Genesis`
set returns as one unit — the log, the VLAD, the genesis entry, the advanced
primary key, and the recovery shares. Each standing key spends leaf 0 on its
own possession proof, so the returned key states carry the leaves their
proofs left for the log's later signatures. The ceremony seeds the log's
committed ledger with the leaves the published proofs consumed, so a replayed
leaf rejects at the first append. Recovery holders record each consumed share
leaf through `genesis::record_recovery_share`, which rejects a repeated leaf
position.

See [`docs/genesis.md`](docs/genesis.md) for the ceremony steps, the
leaf-budget cadence, and the ledger and record semantics, and the
specification's "The Canonical Genesis Construction" section for the
normative text.

## Key trees

Every `Multikey` value a log carries sits in one of two reserved trees,
and a key value anywhere else rejects:

- `/keys/`: the signing keys. A publication under `/keys/` carries one
  public key whose codec names a signing suite of the build, the entry
  proves its possession through the standing key-publication binding at
  `/keys`, and no delete lands under the prefix. `/keys/primary` and
  `/keys/recovery` are the anchors the rotation rules read.
- `/kem/`: the encryption keys. A publication under `/kem/` carries one
  public key whose codec sits in the KEM list of the build, the list the
  provider's encapsulation gate seals to: ML-KEM, FrodoKEM, sntrup, and
  HQC in every build, and the X25519 hybrids outside the `pqc` profile. The
  write rides the bindings that cover its path like any op and owes no
  possession proof, so an embedder keeps its encryption key in the log
  beside its signing keys, and a site that wants its own gate on the
  tree binds a signature lock at `/kem/`. A delete under `/kem/` is
  allowed and retires an encryption key, and a KEM key a past entry
  replaced or deleted cannot return at any path of either tree, like a
  rotated-away signing key; the rule compares key material, so a changed
  comment does not make a retired key new. A private key, a signing key,
  a plain X25519 key, a non-`Multikey` value, or a KEM codec the active
  profile leaves out rejects, at the gate and at the decode of the wire.

The KEM list follows the build profile, and the decode runs the rule, so
a log whose `/kem/` tree carries an X25519 hybrid key written by a
classic build does not decode under a `pqc` verifier (the default build).
Build every writer and verifier of one log over the same profile.

## Pass details and fork resolution

The pass of an authorization run carries the check count of the run and
the detail of the check that passed, and the fork resolution lets a
site resolve two entries for one sequence number. The public calls are
`Log::resolve_fork(candidates: &[Entry]) -> Result<usize, Error>`,
which verifies each candidate against the committed state before the
sequence number, drops the candidates that fail, and reports the index
of the winner, and `Log::try_replace(entry: &Entry) -> Result<bool,
Error>`, which replaces the log's own entry at the sequence number of
the entry and discards every later entry when the entry wins the
ladder, and reports `false` when the log's own entry wins.

No step of this plan changes the fork rule.

- The recovery key of a provenance log is a threshold key held by a secret cohort.
- A fork candidate is verified against the key state of the entry before the fork.
- A recovery key that the owner replaced stays valid for a fork below that replacement. The owner accepts this risk.
- The recovery key is a threshold key, and a cohort member destroys the share when the cohort changes.
- The authorization run of an entry must pass on a signature check or a threshold check. A pass with no check detail fails the verification of the entry.

## License

Licensed under the Apache License, Version 2.0 (`Apache-2.0`). See [`LICENSE`](LICENSE) for the full text.
