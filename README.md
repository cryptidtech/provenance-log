[![](https://img.shields.io/badge/made%20by-Cryptid%20Technologies-gold.svg?style=flat-square)](https://cryptid.tech/)
[![](https://img.shields.io/badge/project-provenance-purple.svg?style=flat-square)](https://github.com/cryptidtech/provenance-specifications/)

[![Build Status](https://github.com/cryptidtech/provenance-log/actions/workflows/rust.yml/badge.svg)](https://github.com/cryptidtech/provenance-log/actions)
[![License](https://img.shields.io/crates/l/provenance-log?style=flat-square)](LICENSE)
[![Crates.io](https://img.shields.io/crates/v/provenance-log?style=flat-square)](https://crates.io/crates/provenance-log)
[![Documentation](https://docs.rs/provenance-log/badge.svg?style=flat-square)](https://docs.rs/provenance-log)

# provenance-log

Programmable cryptographic provenance logs. A tamper-evident, cryptographically verifiable log system for tracking state changes over time.

Each entry in the log represents a state transition whose authorization the log's containers prove: the entry carries verifier lock containers that frame the acceptance checks, a prover unlock container that carries the author's signature evidence, and links to its predecessor and its lipmaa ancestors as plain multihashes. Lipmaa links provide O(log n) random access to historical entries.

## Features

- Cryptographic verification: each entry is linked via a content-addressed plain multihash, and the replay checks every entry's unlock container against a governing lock container.
- Programmable authorization: lock containers frame verifier programs through the multi-proof container model.
- Efficient traversal: Lipmaa links provide O(log n) random access.
- Virtual key-value store: entries contain operations that modify a virtual namespace.
- Delegation support: fine-grained authority delegation via hierarchical key paths.
- Forking support: multiple logs can share history via VLAD identifiers.

## Install

```toml
[dependencies]
provenance-log = "2.0"
```

MSRV: Rust 1.99.

## Examples

Each example is one example target of the crate, and each walk runs against the
provenance-log crate by path:

- `log_foot`: log-foot genesis over a verifier container. A VLAD whose message
  carries the verifier container form serves as the log identity, the
  identity's message seeds the genesis entry's first lock, and the seeded foot
  verifies through the replay.
- `unlock_run`: the pre-log pairing. The explicit prover container the author
  seals prepares the run state under the pairing's namespace, and the lock
  container's framed verifier program opens that state and executes over it.
- `update_flow`: an update appended through the structural gate. The appended
  entry carries the two-purpose evidence the affected path's duties demand, and
  the engine's verify iterator replays the whole log and reads the rotated
  authorization key back.
- `genesis`: the canonical genesis ceremony and its replay walk. The ceremony
  mints the published set, the adopted set prints, and a fresh verifier replays
  the log from the pinned foot.

```sh
cargo run --example log_foot
cargo run --example unlock_run
cargo run --example update_flow
cargo run --example genesis
```

## Genesis ceremony

The `genesis` module carries the canonical genesis ceremony. One call to
`provenance_log::genesis::run(threshold, share_count, rng)` mints the
log-foot genesis as one construction: the two-leaf standing keys of the
`lamport-merkle-blake3-256-v1` suite, the ephemeral two-leaf binding pair, the
VLAD identity commit over the canonical genesis verifier container, the t-of-n
recovery share set, and the genesis entry the structural gate and the
first-lock run validate before anything returns. An aborted ceremony publishes
nothing, and the published `Genesis` set returns as one unit — the log, the
VLAD, the first lock, the genesis entry, the advanced primary key, and the
recovery shares. Each standing key spends leaf 0 on its own key-publication
proof, so the returned key states carry the leaves their proofs left for the
log's later signatures. The site's acceptance record pins the leaves the
publication evidence consumed at adoption, while every replay re-verifies the
genesis binding's leaves fresh. Recovery holders record each consumed share
leaf through `genesis::record_recovery_share`, which rejects a repeated leaf
position.

See [`docs/genesis.md`](docs/genesis.md) for the ceremony steps, the
leaf-budget cadence, and the pairing and record semantics, and the
specification's "The Canonical Genesis Construction" section for the
normative text.

## License

Licensed under the Apache License, Version 2.0 (`Apache-2.0`). See [`LICENSE`](LICENSE) for the full text.